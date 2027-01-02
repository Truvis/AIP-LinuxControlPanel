// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! `ctrlpanel net connections`: the live list of connections as text or JSON, and `watch`, a line as
//! each opens and closes.
//!
//! The list comes from [`crate::sys::conns`]; here it is only picked from and printed. `watch --json`
//! writes a line per event with the names of the Elastic Common Schema
//! (<https://www.elastic.co/docs/reference/ecs>), what that has no name for under `ctrlpanel`.
//!
//! Only `watch` looks closer, and only when told to: `packets` reads packets, `hook` has the kernel note who
//! makes each socket ([`Look`]). Both end with it.

use std::collections::{HashMap, HashSet};
use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use crate::paint;
use crate::sys::connfilter::Filter;
use crate::sys::conns::{Change, Conn, End, Engine, Look, Looking, NO_PROCESS, ROWS_MAX, Snapshot, State, Status, Try, Want};
use crate::sys::decode::NameBy;
use crate::sys::sockdiag::UDP;
use crate::sys::who::{How, Who};
use crate::sys::{geo, netcap, sshpairs};
use crate::util::{ellipsize, fmt_bytes, fmt_duration, iso_utc, plain_io, sanitize, short_addr};

const USAGE: &str = "usage: ctrlpanel net connections [all] [filter WORDS...] [--json]\n       ctrlpanel net connections watch [all] [seconds N] [packets [IFACE]] [hook] [filter WORDS...] [--json]\n(words: process: pid: unit: user: container: port: sport: dport: host: src: dst: state: proto: is: where:, and with packets app: name: iface: vlan:, or any text; `not` before one turns it round)";

/// The version of the Elastic Common Schema the names of `watch --json` are from.
const ECS: &str = "9.6.0";
/// How long the first look may take, and then the second with its rates and programs.
const FIRST_LOOK: Duration = Duration::from_secs(10);
const SECOND_LOOK: Duration = Duration::from_secs(8);
/// How long the list waits at most, from its start, for the names of containers.
const NAMES: Duration = Duration::from_secs(3);
/// How long a watch that ends waits at most for what happened until then, and how long (in
/// milliseconds) a change is held back while its program is looked up.
const LAST_LOOK: Duration = Duration::from_millis(if cfg!(test) { 700 } else { 5_000 });
const HELD: i64 = 3_000;
/// The kernel's message that a socket closed is heard up to so many milliseconds later: that is the time
/// a close gets.
const HEARD: i64 = 100;
/// A reader that takes nothing for this long once the watch is over doesn't get the rest.
const STALLED: Duration = Duration::from_secs(1);
/// Changes that wait to be printed; a reader slower than that is told that some were lost.
const WAITING: usize = 10_000;
/// How often connections are forgotten whose end nobody told.
const FORGET_EVERY: Duration = Duration::from_secs(60);

/// What was asked for.
#[derive(Debug, Default, PartialEq)]
struct Ask {
    watch: bool,
    /// Those between this machine's own programs too.
    all: bool,
    /// How long to watch; 0 until Ctrl-C.
    seconds: u64,
    /// `packets [IFACE]` and `hook`.
    look: Look,
    filter: Filter,
    /// The filter asks for what only packets tell.
    of_packets: bool,
}

/// The words that stand for themselves: an interface after `packets` is none of them.
const KEYWORDS: [&str; 6] = ["watch", "all", "seconds", "packets", "hook", "filter"];

/// The command, after `net connections`.
pub fn run(rest: &[String], json: bool) -> ExitCode {
    let r = read(&rest.iter().map(String::as_str).collect::<Vec<_>>()).and_then(|ask| if ask.watch { watch(ask, json) } else { list(&ask, json) });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = note(&e);
            ExitCode::from(1)
        }
    }
}

/// Read the words after `net connections`.
fn read(words: &[&str]) -> Result<Ask, String> {
    let mut a = Ask::default();
    let mut w = words;
    if let ["watch", rest @ ..] = w {
        (a.watch, w) = (true, rest);
    }
    loop {
        w = match w {
            [] => return Ok(a),
            // an empty variable in a script isn't the wish for everything
            ["filter", rest @ ..] if rest.iter().all(|w| w.trim().is_empty()) => return Err(format!("filter needs words after it\n{USAGE}")),
            ["filter", rest @ ..] => {
                // those that belong before it would only be texts to look for
                if let Some(w) = rest.iter().find(|w| a.watch && matches!(**w, "packets" | "hook")) {
                    return Err(format!("{w} goes before filter: ctrlpanel net connections watch {w} filter ... (to look for that text itself, quote it twice: '\"{w}\"')"));
                }
                a.filter = Filter::parse(&rest.join(" ")).map_err(|e| format!("filter: {e}"))?;
                a.all |= a.filter.wants_local();
                a.of_packets = asks_packets(&rest.join(" "));
                return Ok(a);
            }
            ["all", rest @ ..] => {
                a.all = true;
                rest
            }
            ["seconds", rest @ ..] if a.watch => {
                let n = rest.first().ok_or_else(|| format!("seconds needs a number\n{USAGE}"))?;
                a.seconds = n.parse().ok().filter(|n| *n <= 86_400).ok_or_else(|| format!("seconds {}: a number from 0 (until Ctrl-C) to 86400", ellipsize(&sanitize(n), 40)))?;
                &rest[1..]
            }
            ["packets", rest @ ..] if a.watch => {
                a.look.packets = true;
                match rest {
                    [name, more @ ..] if !KEYWORDS.contains(name) => {
                        a.look.iface = Some(name.to_string()).filter(|n| n != "any");
                        more
                    }
                    _ => rest,
                }
            }
            ["hook", rest @ ..] if a.watch => {
                a.look.makers = true;
                rest
            }
            [w @ ("seconds" | "packets" | "hook"), ..] => return Err(format!("{w} goes with watch: ctrlpanel net connections watch {w}\n{USAGE}")),
            ["watch", ..] if !a.watch => return Err(format!("watch comes first: ctrlpanel net connections watch\n{USAGE}")),
            [name, "packets", ..] => return Err(format!("{}: an interface goes after packets: packets {0}\n{USAGE}", ellipsize(&sanitize(name), 40))),
            [other, ..] => return Err(format!("{}: not a word this takes{}\n{USAGE}", ellipsize(&sanitize(other), 40), if other.contains(':') { "; the words that pick connections go after `filter`" } else { "" })),
        };
    }
}

/// Whether a word of the filter asks for what only packets tell: the protocol, the name, the interface.
pub(crate) fn asks_packets(filter: &str) -> bool {
    filter.split_whitespace().filter_map(|w| w.trim_start_matches(['-', '!']).split_once(':')).any(|(k, v)| match k.to_ascii_lowercase().as_str() {
        "app" | "name" | "sni" | "domain" | "iface" | "vlan" => true,
        "proto" => v.split(',').any(|v| !matches!(v.trim_start_matches('=').to_ascii_lowercase().as_str(), "tcp" | "udp")),
        _ => false,
    })
}

// ------------------------------------------------------------------------------- the list

/// Two looks, a second apart for the rates, then the list.
fn list(ask: &Ask, json: bool) -> Result<(), String> {
    let engine = Engine::start(Want { once: true, ..Default::default() });
    let mut labels = geo::Labels::default();
    let mut place = |c: &Conn| labels.of(&c.remote.to_string());
    let bases = Bases::here(&ask.filter);
    let s = two_looks(&|seen| engine.snapshot(seen), &mut |s| pick(s, ask, bases, &mut place).unnamed, FIRST_LOOK, SECOND_LOOK, NAMES).ok_or_else(|| format!("no list of connections came within {} seconds", FIRST_LOOK.as_secs()))?;
    let p = pick(&s, ask, bases, &mut place);
    let text = if json {
        serde_json::to_string_pretty(&list_json(&s, &p)).unwrap_or_default()
    } else {
        let width = io::stdout().is_terminal().then(|| ratatui::crossterm::terminal::size().ok()).flatten().map(|(w, _)| usize::from(w)).filter(|w| *w > 0);
        let (mut v, narrow) = table(&p.rows, s.at, width);
        v.push(last_line(&s, &p, !ask.filter.is_empty(), &narrow));
        v.join("\n")
    };
    match say(&mut io::stdout().lock(), &text) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(format!("can't write the list: {}", plain_io(&e.to_string()))),
        _ => Ok(()),
    }
}

/// The list after its second look: a rate needs two, and so may a program. `next` gives the newest list
/// unless its number is the one given; `unnamed` says whether a container's name is wanted there that an
/// engine is still asked for.
fn two_looks(next: &dyn Fn(u64) -> Option<Arc<Snapshot>>, unnamed: &mut dyn FnMut(&Snapshot) -> bool, first_within: Duration, second_within: Duration, names_within: Duration) -> Option<Arc<Snapshot>> {
    let begun = Instant::now();
    let mut first: Option<(Instant, Arc<Snapshot>)> = None;
    let mut last: Option<Arc<Snapshot>> = None;
    let mut naming = false;
    loop {
        // no list has the number u64::MAX: the first call gives whatever is there
        if let Some(s) = next(last.as_ref().map_or(u64::MAX, |s| s.seq)) {
            first.get_or_insert_with(|| (Instant::now(), s.clone()));
            naming = s.status.naming && unnamed(&s);
            last = Some(s);
        }
        match (&first, &last) {
            (Some((_, f)), Some(l)) if rated(f, l) && !(naming && begun.elapsed() < names_within) => return last,
            (Some((t, _)), _) if t.elapsed() >= second_within => return last,
            (None, _) if begun.elapsed() >= first_within => return None,
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Whether the second look is in: the connections of the first have rates now, and programs.
fn rated(first: &Snapshot, now: &Snapshot) -> bool {
    let old: HashSet<u64> = first.rows.iter().map(|c| c.id).collect();
    let mut both = now.rows.iter().filter(|c| c.l4 != UDP && c.state == State::Open && old.contains(&c.id)).peekable();
    now.at - first.at >= 900 && (now.status.no_diag.is_some() || both.peek().is_none() || both.any(|c| c.rx_rate.is_some())) && !now.rows.iter().any(|c| c.who.how == How::NotYet)
}

/// The GeoIP databases there are, as far as `where:` needs to know.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) enum Bases {
    /// None, or no word asks for one.
    #[default]
    None,
    /// Of networks (AS) only, or of countries only.
    Networks,
    Countries,
    Both,
}

impl Bases {
    /// Those here, when the filter needs them.
    pub(crate) fn here(f: &Filter) -> Bases {
        if f.wants_where() == (false, false) {
            return Bases::None;
        }
        let g = geo::shared();
        // one of IPinfo has both
        let has = |of: fn(&str) -> bool| g.used().iter().any(|(_, f)| of(f.kind));
        match (has(|k| matches!(k, "asn" | "both")), has(|k| k != "asn")) {
            (false, false) => Bases::None,
            (true, false) => Bases::Networks,
            (false, true) => Bases::Countries,
            (true, true) => Bases::Both,
        }
    }

    /// Why `where:` can't find an address with this place; None when it can, or no word asks.
    pub(crate) fn lack(self, f: &Filter, place: &str) -> Option<&'static str> {
        let (country, name) = f.wants_where();
        // only of an address on the Internet: its text is empty, or the half that one database has
        match self {
            Bases::None if (country || name) && place.is_empty() => Some("places: no GeoIP database here, so where: knows only private, loopback and the like"),
            Bases::Networks if country && (place.is_empty() || place.starts_with("AS")) => Some("places: no GeoIP database of countries here, so where: finds none by its two letters"),
            Bases::Countries if name && (place.is_empty() || place.len() == 2) => Some("places: no GeoIP database of networks here, so where: finds none by its name or AS number"),
            _ => None,
        }
    }
}

/// The rows to print.
#[derive(Default)]
struct Picked<'a> {
    /// With the text of the WHERE column, "" when it isn't known or wasn't looked up.
    rows: Vec<(&'a Conn, String)>,
    /// Rows the filter was asked about.
    of: usize,
    /// Rows that pass, left out because both ends are on this machine.
    local: usize,
    /// Rows that don't pass only because what a word asks for isn't known.
    unsure: usize,
    /// Of these and of `rows`: those whose process can't be looked into.
    unseen: usize,
    /// A container has no name yet that a row here or the filter needs.
    unnamed: bool,
    /// Why `where:` can't find some.
    unplaced: Option<&'static str>,
    /// The filter asks for what only packets tell.
    of_packets: bool,
}

fn pick<'a>(s: &'a Snapshot, ask: &Ask, bases: Bases, place: &mut dyn FnMut(&Conn) -> String) -> Picked<'a> {
    let mut p = Picked { of_packets: ask.of_packets, ..Default::default() };
    for c in &s.rows {
        let left_out = !ask.all && c.local_only();
        let at = place(c);
        let passes = ask.filter.matches(c, &at);
        p.unnamed |= unnamed(&c.who) && (passes && !left_out || ask.filter.wants_container());
        if left_out {
            p.local += usize::from(passes);
            continue;
        }
        let unsure = !passes && ask.filter.unsure(c, &at);
        p.of += 1;
        p.unsure += usize::from(unsure);
        p.unseen += usize::from((passes || unsure) && c.who.how == How::Unseen);
        p.unplaced = p.unplaced.or(bases.lack(&ask.filter, &at));
        if passes {
            p.rows.push((c, at));
        }
    }
    p
}

/// Whether it is in a container that has only its ID for a name so far.
fn unnamed(w: &Who) -> bool {
    let p = &w.place;
    in_container(w) && (p.name.is_empty() || p.name.len() < p.id.len() && p.id.starts_with(&p.name))
}

/// `1 connection`, `2 connections`.
fn many(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// What may be missing from a list or a watch, each with the reason.
fn missing(st: &Status) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(why) = &st.no_diag {
        v.push(format!("bytes, rates, round trips and connections soon over: the kernel can't be asked over netlink ({})", sanitize(why)));
    }
    // without the one there is no other, for the same reason
    if let Some(why) = st.no_closes.as_ref().filter(|_| st.no_diag.is_none()) {
        v.push(format!("what opens and closes between two looks: the kernel's messages about closed sockets can't be read: {}", sanitize(why)));
    }
    if let Some(at) = st.lost_at {
        v.push(format!("connections soon over: the kernel dropped messages, last at {}", clock(at)));
    }
    if st.not_root {
        v.push("the programs of other users, and connections inside containers: this runs without root".into());
    }
    if st.spaces_missed > 0 {
        v.push(format!("the connections of {} (containers) that couldn't be read", many(st.spaces_missed, "network namespace")));
    }
    if st.refused > 0 {
        v.push(format!("{} process{} may not be looked into: connections of other network namespaces may be missing", st.refused, if st.refused == 1 { "" } else { "es" }));
    }
    if st.deaf > 0 {
        v.push(format!("what opens and closes between two looks in {} (containers): the kernel doesn't report closed sockets from there", many(st.deaf, "network namespace")));
    }
    if st.no_udp {
        v.push("UDP inside containers: this kernel's udp_diag isn't there".into());
    }
    if st.left_out > 0 {
        v.push(format!("{} more than the {ROWS_MAX} kept", many(st.left_out, "open connection")));
    }
    v.extend(st.closer.as_ref().map(missing_closer).unwrap_or_default());
    v
}

/// What a closer look couldn't do, or not wholly.
fn missing_closer(l: &Looking) -> Vec<String> {
    let because = |e: &String| sanitize(e).trim_end_matches('.').to_string();
    let count = |n: u64, what| many(usize::try_from(n).unwrap_or(usize::MAX), what);
    let mut v = Vec::new();
    v.extend(l.no_packets.as_ref().filter(|_| l.look.packets).map(|e| format!("protocols, names and the bytes of UDP: no packets are read: {}", because(e))));
    v.extend(l.no_makers.as_ref().filter(|_| l.look.makers).map(|e| format!("the programs of connections soon over: the kernel doesn't note who makes each socket: {}", because(e))));
    v.extend(l.no_tracks.as_ref().map(|e| format!("which addresses are translated, so a connection to a container's published port can be told of twice: {}", because(e))));
    if let Some(t) = l.forgot_at {
        v.push(format!("the programs of some connections soon over: so many sockets were opened at once that the kernel forgot who had made others, last at {}", hms(t)));
    }
    if l.dropped > 0 {
        v.push(format!("some names, protocols and bytes of UDP: the kernel dropped {} before they were read", count(l.dropped, "packet")));
    }
    if l.left_out > 0 {
        v.push(format!("{} seen in packets, for which there was no room", count(l.left_out, "connection")));
    }
    v
}

const NAMING: &str = "the names of containers: their engine hasn't answered yet";

/// The program of so many isn't known, as their processes can't be looked into.
fn unseen(st: &Status, n: usize) -> Option<String> {
    (n > 0).then(|| format!("the program of {}: {}", many(n, "connection"), st.unseen.unwrap_or("its process can't be looked into from here")))
}

/// So many a filter left out only because it can't tell; `of_packets`: it asks for what only packets tell, and
/// whether they are read.
pub(crate) fn unsure(n: usize, of_packets: Option<bool>) -> Option<String> {
    (n > 0).then(|| match of_packets {
        None => format!("{n} more whose program, user, port or direction isn't known: leave that word out to see them"),
        Some(true) => format!("{n} more whose protocol, name, program, user, port or direction isn't known: leave that word out to see them"),
        Some(false) => format!("{n} more whose protocol, name and interface aren't known, as only packets tell them and none are read"),
    })
}

/// The same for a list, with what its own rows lack.
fn missing_here(s: &Snapshot, p: &Picked) -> Vec<String> {
    let mut v = missing(&s.status);
    v.extend(p.unplaced.map(String::from));
    if s.status.naming && p.unnamed {
        v.push(NAMING.into());
    }
    v.extend(unseen(&s.status, p.unseen));
    let count = |h: How| p.rows.iter().filter(|(c, _)| c.who.how == h).count();
    for (n, why) in [(count(How::Gone), "gone before it could be looked up"), (count(How::NotYet), "not found yet")] {
        if n > 0 {
            v.push(format!("the program of {}: {why}", many(n, "connection")));
        }
    }
    v.extend(unsure(p.unsure, p.of_packets.then_some(false)));
    let mut counted = p.rows.iter().filter(|(c, _)| c.l4 != UDP && c.state == State::Open).peekable();
    if s.status.no_diag.is_none() && counted.peek().is_some() && counted.all(|(c, _)| c.rx_rate.is_none()) {
        v.push("the rates: no second look came in time".into());
    }
    v
}

/// That as the end of a line; nothing when nothing is missing.
fn missing_text(v: &[String]) -> String {
    if v.is_empty() { String::new() } else { paint(&format!(" May be missing: {}.", v.join("; ")), "33") }
}

/// Under the table: how many, what was left out or cut, what may be missing.
fn last_line(s: &Snapshot, p: &Picked, filtered: bool, narrow: &Narrow) -> String {
    let n = p.rows.len();
    let open = p.rows.iter().filter(|(c, _)| !c.state.over()).count();
    let mut l = if filtered { format!("{n} of {} pass the filter", many(p.of, "connection")) } else { many(n, "connection") };
    if open < n {
        l.push_str(&format!(", {open} still there"));
    }
    l.push('.');
    if p.local > 0 {
        l.push_str(&format!(" {} more between this machine's own programs: ctrlpanel net connections all.", p.local));
    }
    if !narrow.less.is_empty() {
        l.push_str(&format!(" Too narrow here for {}.", narrow.less.join(", ")));
    }
    if narrow.cut {
        l.push_str(" Addresses with … are cut: they are whole in a pipe and with --json.");
    }
    l + &missing_text(&missing_here(s, p))
}

/// A column of the table.
struct Column {
    head: &'static str,
    cells: Vec<String>,
    /// Numbers stand to the right.
    right: bool,
    /// How narrow it may get; 0 when its cells can't be cut.
    min: usize,
    width: usize,
}

/// The columns that go, first to last, when the terminal is too narrow for all.
const LESS: [&str; 8] = ["WHERE", "ROUND TRIP", "AGE", "CONTAINER", "OUT/S", "IN/S", "PID", "DIR"];

/// What a terminal had no room for: columns, and the middle of addresses.
#[derive(Default)]
struct Narrow {
    less: Vec<&'static str>,
    cut: bool,
}

/// The rows as lines under their headings, and what there was no room for. With no width everything is
/// there, whole: for a pipe.
fn table(rows: &[(&Conn, String)], at: i64, width: Option<usize>) -> (Vec<String>, Narrow) {
    if rows.is_empty() {
        return Default::default();
    }
    let col = |head: &'static str, right, min, cell: &dyn Fn(&Conn) -> String| {
        let cells: Vec<String> = rows.iter().map(|r| cell(r.0)).collect();
        let width = cells.iter().map(|x| wide(x)).max().unwrap_or(0).max(head.len());
        Column { head, cells, right, min, width }
    };
    let mut cols = vec![
        col("AGE", true, 0, &|c| age(c, at).map_or("-".into(), fmt_duration)),
        col("PROGRAM", false, 10, &|c| program(&c.who)),
        col("PID", true, 0, &|c| c.who.pid.map_or("-".into(), |p| p.to_string())),
        col("DIR", false, 0, &direction),
        col("REMOTE", false, if width.is_some() { rows.iter().map(|r| least(&remote(r.0))).max().unwrap_or(0).max(21) } else { 0 }, &remote),
        col("STATE", false, 0, &|c| c.state.word().into()),
        col("IN/S", true, 0, &|c| rate(c.rx_rate)),
        col("OUT/S", true, 0, &|c| rate(c.tx_rate)),
        col("ROUND TRIP", true, 0, &|c| c.rtt_us.map_or("-".into(), rtt)),
        col("CONTAINER", false, 9, &|c| container(&c.who)),
    ];
    // where the other ends are, when a database here says it of any ("IETF protocol" is no country)
    if rows.iter().filter_map(|r| r.1.split(' ').next()).any(|w| w.starts_with("AS") || w.len() == 2 && w.bytes().all(|b| b.is_ascii_uppercase())) {
        let most = if width.is_some() { 40 } else { usize::MAX };
        let cells: Vec<String> = rows.iter().map(|r| if r.1.is_empty() { "-".into() } else { ellipsize(&r.1, most) }).collect();
        cols.push(Column { head: "WHERE", right: false, min: 12, width: cells.iter().map(|x| wide(x)).max().unwrap_or(0).max(5), cells });
    }
    let gap = if width.is_some_and(|w| w < 100) { 1 } else { 2 };
    let narrow = width.map(|w| fit(&mut cols, w, gap)).unwrap_or_default();
    let line = |cell: &dyn Fn(&Column) -> &str, colour: &dyn Fn(&str) -> &'static str| {
        let mut l = String::new();
        for (i, c) in cols.iter().enumerate() {
            let t = cell(c);
            let fill = " ".repeat(c.width.saturating_sub(wide(t)));
            let t = match (c.right, i + 1 == cols.len()) {
                (true, _) => format!("{fill}{t}"),
                (false, true) => t.to_string(),
                (false, false) => format!("{t}{fill}"),
            };
            let code = colour(c.head);
            l.push_str(&" ".repeat(if i > 0 { gap } else { 0 }));
            l.push_str(&if code.is_empty() { t } else { paint(&t, code) });
        }
        l.trim_end().to_string()
    };
    let mut out = vec![line(&|c| c.head, &|_| "1")];
    for (i, r) in rows.iter().enumerate() {
        out.push(line(&|c| &c.cells[i], &|head| match (head, r.0.state) {
            ("STATE", State::New) => "33",
            ("STATE", State::Failed) => "31",
            ("STATE", State::Ending | State::Closed) => "2",
            ("PROGRAM", _) if r.0.who.pid.is_some() => "36",
            _ => "",
        }));
    }
    (out, narrow)
}

/// Make the columns fit: those that say nothing go first, then others until the long ones, cut, leave
/// room for the rest. Gives back which of the others went, and whether addresses were cut.
fn fit(cols: &mut Vec<Column>, width: usize, gap: usize) -> Narrow {
    let sum = |cols: &[Column], w: &dyn Fn(&Column) -> usize| cols.iter().map(w).sum::<usize>() + gap * cols.len().saturating_sub(1);
    let mut narrow = Narrow::default();
    if sum(cols, &|c| c.width) <= width {
        return narrow;
    }
    cols.retain(|c| !LESS.contains(&c.head) || c.cells.iter().any(|x| !x.is_empty() && x != "-"));
    for less in LESS {
        if sum(cols, &|c| if c.min > 0 { c.width.min(c.min) } else { c.width }) <= width {
            break;
        }
        if cols.iter().any(|c| c.head == less) {
            cols.retain(|c| c.head != less);
            narrow.less.push(less);
        }
    }
    // the widest gives way first
    while sum(cols, &|c| c.width) > width
        && let Some(c) = cols.iter_mut().filter(|c| c.min > 0 && c.width > c.min).max_by_key(|c| c.width)
    {
        c.width -= 1;
    }
    for c in cols.iter_mut().filter(|c| c.min > 0) {
        let (end, width) = (c.head == "REMOTE", c.width);
        for x in c.cells.iter_mut().filter(|x| wide(x) > width) {
            narrow.cut |= end;
            *x = if end { short_addr(x, width) } else { ellipsize(x, width) };
        }
    }
    narrow
}

/// Seconds a connection has lasted. One first seen as it closed was over before anybody looked: how long
/// it took isn't known, and 0 would say otherwise.
fn age(c: &Conn, now: i64) -> Option<u64> {
    c.age(now).filter(|_| c.closed.is_none() || c.closed != c.opened)
}

/// The other end; TCP goes without saying.
fn remote(c: &Conn) -> String {
    c.remote_text() + if c.l4 == UDP { "/udp" } else { "" }
}

/// An end's address and port, each as far as it is known; `sure`: port 0 is one too.
fn known_end(s: SocketAddr, sure: bool) -> (Option<IpAddr>, Option<u16>) {
    (Some(s.ip()).filter(|a| !a.is_unspecified()), Some(s.port()).filter(|p| *p > 0 || sure))
}

/// The cells a text takes on the screen.
fn wide(s: &str) -> usize {
    if s.is_ascii() { s.len() } else { ratatui::text::Span::raw(s).width() }
}

/// The columns an end needs at least: an IPv4 address whole, of an IPv6 one its first and its last group.
/// The port is always there.
fn least(end: &str) -> usize {
    let whole = end.chars().count();
    if !end.starts_with('[') {
        return whole;
    }
    (21..whole).find(|w| !short_addr(end, *w).ends_with('…')).unwrap_or(whole)
}

/// A name with one blank for several: blanks tell the columns apart, and nobody else is to write any. Nor
/// letters that draw nothing: Braille's empty cell, the Hangul fillers.
fn one(s: &str) -> String {
    s.split(|c: char| c.is_whitespace() || matches!(c, '\u{2800}' | '\u{3164}' | '\u{ffa0}' | '\u{115f}' | '\u{1160}')).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// The program as the table names it: its name, with the script of an interpreter; "-" when it isn't
/// known, with the user where that is.
fn program(w: &Who) -> String {
    let name = one(&sanitize(&w.name));
    match w.how {
        // the kernel's own are root's: whose any other is says the most about it
        How::Nobody => w.uid.filter(|u| *u != 0).map_or(NO_PROCESS.into(), |u| format!("{NO_PROCESS} (user {u})")),
        _ if name.is_empty() => match (w.how, w.uid) {
            (How::NeedsRoot | How::Unseen, Some(u)) => format!("- (user {u})"),
            _ => "-".into(),
        },
        // its own process was gone: this one listens on the port it came in on
        How::Listener => format!("{name} (listener)"),
        // the kernel noted it, and it was gone before anybody could look: it is only what it called itself
        How::Maker if w.program.is_empty() => self_given(&name),
        _ => match executable(&w.program).script {
            Some(s) => {
                let s = one(s.rsplit('/').next().unwrap_or(&s));
                if s == name { name } else { format!("{name} {}", ellipsize(&s, 40)) }
            }
            None => name,
        },
    }
}

/// How a protocol's word is written: "TLS"; "" for one that isn't known.
pub(crate) fn label(word: &str) -> &'static str {
    crate::sys::proto::APPS.iter().find(|a| a.word == word).map_or("", |a| a.label)
}

/// The protocol its packets said: "TLS", or "QUIC?" when only its port is that one's; "" when they said none.
pub(crate) fn protocol(c: &Conn) -> String {
    let Some(s) = c.seen.as_deref() else { return String::new() };
    match label(s.app) {
        "" => String::new(),
        l => format!("{l}{}", if s.sure { "" } else { "?" }),
    }
}

/// Whether what is known of a protocol says that a login went unencrypted (the words of sys::proto).
pub(crate) fn in_the_clear(note: &str) -> bool {
    note.contains("in the clear")
}

/// Whether it is a DNS connection, whose name is the one it asks for and not that of its other end.
pub(crate) fn asks_names(app: &str) -> bool {
    matches!(app, "dns" | "mdns" | "llmnr")
}

/// What its packets said, for a line: "TLS www.example.com". Of a long name the end counts: it says whose it is.
fn said(c: &Conn) -> String {
    let name = c.seen.as_deref().map(|s| one(&sanitize(&s.name))).unwrap_or_default();
    let skip = name.chars().count().saturating_sub(NAME_MAX);
    let name = if skip > 0 { format!("…{}", name.chars().skip(skip + 1).collect::<String>()) } else { name };
    let said = [protocol(c), name].into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
    if c.seen.as_deref().is_some_and(|s| in_the_clear(&s.note)) { format!("{said}, login in the clear") } else { said }
}

/// Characters of a name in a line.
const NAME_MAX: usize = 60;

/// What a process that was gone before anybody could look called itself, in quotes: a name of its own choice; or
/// what one of its threads did (then who.rs says so after it).
pub(crate) fn self_given(name: &str) -> String {
    match name.strip_suffix(" (thread)") {
        Some(n) => format!("\"{n}\" (thread)"),
        None => format!("\"{name}\""),
    }
}

/// "out" or "in" with the port of this machine: for one that came in it says more than the other end's, and
/// of several from one program to one place it is all that tells them apart.
fn direction(c: &Conn) -> String {
    let word = match c.out {
        Some(true) => "out",
        Some(false) => "in",
        None => return "-".into(),
    };
    if c.local.port() == 0 { word.into() } else { format!("{word} :{}", c.local.port()) }
}

fn container(w: &Who) -> String {
    let p = &w.place;
    match (p.engine, p.name.as_str()) {
        ("", _) if p.ns == 0 => "-".into(),
        ("", _) => String::new(),
        (_, "") => format!("namespace {}", p.ns),
        (_, n) => one(&sanitize(n)),
    }
}

fn rate(r: Option<f64>) -> String {
    match r {
        None => "-".into(),
        Some(r) if r < 1.0 => "0".into(),
        Some(r) => format!("{}/s", fmt_bytes(r as u64)),
    }
}

fn rtt(us: u32) -> String {
    let ms = f64::from(us) / 1000.0;
    match ms {
        m if m < 1.0 => format!("{m:.2} ms"),
        m if m < 100.0 => format!("{m:.1} ms"),
        m => format!("{m:.0} ms"),
    }
}

/// What a program text says ([`Who::program`]): the file, whether it was deleted since it started, and
/// the script an interpreter runs.
#[derive(Debug, Default, PartialEq)]
struct Exe {
    path: Option<String>,
    deleted: bool,
    script: Option<String>,
}

fn executable(program: &str) -> Exe {
    // the interpreters netegress::identify knows; a blank in another program's path is part of it
    const INTERPRETERS: [&str; 15] = ["python", "platform-python", "pypy", "perl", "ruby", "node", "nodejs", "php", "bash", "sh", "dash", "zsh", "ksh", "java", "pwsh"];
    let p = sanitize(program);
    let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
    if let Some((exe, rest)) = p.split_once(' ') {
        let base = exe.rsplit('/').next().unwrap_or("");
        if INTERPRETERS.iter().any(|i| base.strip_prefix(i).is_some_and(|v| v.trim_end_matches('m').chars().all(|c| c.is_ascii_digit() || c == '.'))) {
            let script = rest.strip_prefix("(deleted)");
            return Exe { path: some(exe), deleted: script.is_some(), script: some(script.unwrap_or(rest).trim()) };
        }
    }
    let path = p.strip_suffix(" (deleted)");
    Exe { path: some(path.unwrap_or(&p)), deleted: path.is_some(), script: None }
}

// ------------------------------------------------------------------------------- the list as JSON

/// A time as JSON: ISO 8601 with milliseconds, in UTC.
fn iso(ms: i64) -> String {
    let ms = ms.max(0) as u64;
    format!("{}.{:03}Z", iso_utc(ms / 1000).trim_end_matches('Z'), ms % 1000)
}

/// A text as JSON; null when it isn't known.
fn known(s: &str) -> Value {
    if s.is_empty() { Value::Null } else { Value::String(sanitize(s)) }
}

/// How the program is known, as a word that stays the same.
fn how(h: How) -> &'static str {
    match h {
        How::Holder => "holder",
        How::Maker => "maker",
        How::Listener => "listener",
        How::Gone => "gone",
        How::NeedsRoot => "needs-root",
        How::NotYet => "not-yet",
        How::Nobody => "no-process",
        How::Unseen => "unseen",
    }
}

/// A UDP socket that isn't connected, with one of those it exchanges packets with: only these tell of that one.
pub(crate) fn by_packets(c: &Conn) -> bool {
    c.l4 == UDP && matches!(c.kernel_state, "" | "UNCONN")
}

/// Over only because no more packets of it came, or were read: UDP has no end of its own, and its socket can still be
/// open, with packets going.
pub(crate) fn unheard(c: &Conn) -> bool {
    by_packets(c) && c.state.over() && c.end == End::Missed
}

/// How its end is known.
fn end(c: &Conn) -> Option<&'static str> {
    match c.end {
        _ if unheard(c) => Some("silent"),
        End::Not => None,
        End::Told => Some("told"),
        End::Reset => Some("reset"),
        End::Missed => Some("missed"),
    }
}

/// Only what an engine made is a container.
fn in_container(w: &Who) -> bool {
    !matches!(w.place.engine, "" | "namespace")
}

/// The network namespace, with a name when it is no container's and not this machine's own. Of one that
/// only a close message told of, the kernel's number for it is known and not its inode.
fn namespace(w: &Who) -> Option<(Option<u64>, Value)> {
    let p = &w.place;
    let other = p.engine == "namespace";
    (p.ns > 0 || other).then(|| (Some(p.ns).filter(|n| *n > 0), if other { known(&p.name) } else { Value::Null }))
}

/// `net connections --json`. The names stay: docs/OPTIONS.md, "JSON of net connections". What isn't
/// known is null.
fn list_json(s: &Snapshot, p: &Picked) -> Value {
    let st = &s.status;
    let rows: Vec<Value> = p.rows.iter().map(|(c, place)| conn_json(c, place, s.at)).collect();
    json!({
        "at": iso(s.at),
        "status": {
            "root": !st.not_root,
            "open": st.open,
            "closed": st.closed,
            "local_left_out": p.local,
            "over_the_limit": st.left_out,
            "namespaces": st.spaces,
            "namespaces_missed": st.spaces_missed,
            "no_netlink": st.no_diag.as_deref().map(sanitize),
            "no_close_messages": st.no_closes.as_deref().map(sanitize),
            "messages_lost_at": st.lost_at.map(iso),
            "missing": missing_here(s, p),
        },
        "connections": rows,
    })
}

fn conn_json(c: &Conn, place: &str, at: i64) -> Value {
    let (w, x) = (&c.who, executable(&c.who.program));
    let per_second = |r: Option<f64>| r.map(|r| r.max(0.0).round() as u64);
    let end_json = |s, sure| {
        let (ip, port) = known_end(s, sure);
        json!({"ip": ip, "port": port})
    };
    json!({
        "protocol": if c.l4 == UDP { "udp" } else { "tcp" },
        "direction": c.out.map(|o| if o { "out" } else { "in" }),
        "local": end_json(c.local, false),
        "remote": end_json(c.remote, c.port_known()),
        "local_only": c.local_only(),
        "where": known(place),
        "community_id": community_id(c.l4, c.local, c.remote),
        "state": c.state.word(),
        "kernel_state": known(c.kernel_state),
        "opened": c.opened.map(iso),
        "closed": c.closed.map(iso),
        "end": end(c),
        "seconds": age(c, at),
        "bytes_in": c.rx,
        "bytes_out": c.tx,
        "bytes_in_per_second": per_second(c.rx_rate),
        "bytes_out_per_second": per_second(c.tx_rate),
        "rtt_ms": c.rtt_us.map(|u| f64::from(u) / 1000.0),
        "segments_resent": c.resent,
        "process": {
            "pid": w.pid,
            "name": known(&w.name),
            "deleted": x.path.is_some().then_some(x.deleted),
            "executable": x.path,
            "script": x.script,
            "unit": known(&w.unit),
            "uid": w.uid,
            "known_by": how(w.how),
        },
        "container": in_container(w).then(|| json!({"engine": w.place.engine, "id": known(&w.place.id), "name": known(&w.place.name)})),
        "network_namespace": namespace(w).map(|(ns, name)| json!({"inode": ns, "name": name})),
    })
}

/// The Community ID of a connection, the same in Zeek, Suricata and others whichever end is named
/// first: version 1, seed 0, <https://github.com/corelight/community-id-spec>. None when one of its parts
/// isn't known.
fn community_id(l4: u8, a: SocketAddr, b: SocketAddr) -> Option<String> {
    use sha1::Digest;
    if [a, b].iter().any(|s| s.port() == 0 || s.ip().is_unspecified()) {
        return None;
    }
    let bytes = |s: SocketAddr| match s.ip() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let (mut a, mut b) = ((bytes(a), a.port()), (bytes(b), b.port()));
    if b < a {
        std::mem::swap(&mut a, &mut b);
    }
    let mut h = sha1::Sha1::new();
    h.update([0, 0]);
    h.update(&a.0);
    h.update(&b.0);
    h.update([l4, 0]);
    h.update(a.1.to_be_bytes());
    h.update(b.1.to_be_bytes());
    Some(format!("1:{}", sshpairs::b64_padded(&h.finalize())))
}

// ------------------------------------------------------------------------------- watch

/// Why a watch ended.
#[derive(Debug, PartialEq)]
enum Ended {
    Stopped,
    Time,
    /// Nobody reads any more (`| head`).
    Pipe,
    /// Nothing comes any more.
    Engine,
    Write(String),
}

/// A line as each connection opens and closes, then a sum.
fn watch(ask: Ask, json: bool) -> Result<(), String> {
    let look = Some(ask.look.clone()).filter(|l| l.packets || l.makers);
    if let Some(l) = &look {
        may_look(l, crate::util::is_root(), &crate::sys::pktsock::links().unwrap_or_default().into_iter().map(|l| l.name).collect::<Vec<_>>())?;
        if crate::util::dry_run() {
            let _ = crate::dry(&format!("watch connections open and close, {}", doing(l)));
            return Ok(());
        }
    }
    // a closer look has its end in the system log, also when somebody else ends it or the terminal goes
    end_on(if look.is_some() { &[libc::SIGINT, libc::SIGTERM, libc::SIGHUP] } else { &[libc::SIGINT] });
    let (tx, rx) = sync_channel(WAITING);
    let engine = Engine::start(Want { changes: Some(tx), look: look.clone(), ..Default::default() });
    let seconds = ask.seconds;
    if !json {
        let _ = note(&format!("watching connections open and close{}{} (Ctrl-C stops)", if seconds > 0 { format!(" for {seconds} s") } else { String::new() }, look.map(|l| format!(", {}", doing(&l))).unwrap_or_default()));
    }
    let mut w = Watch::new(ask, json);
    let look = || engine.snapshot(u64::MAX);
    let mut out = Out { fd: libc::STDOUT_FILENO, stop: &crate::CAPTURE_STOP, end: (seconds > 0).then(|| Instant::now() + Duration::from_secs(seconds)) };
    let look_now = || {
        // what comes now starts on a line of its own, after the terminal's ^C
        if crate::CAPTURE_STOP.load(Ordering::Relaxed) && io::stderr().is_terminal() {
            let _ = note("");
        }
        engine.look_now();
    };
    let why = w.follow(&rx, &look, &look_now, &crate::CAPTURE_STOP, &mut out, &pipe_closed);
    let line = w.last_line(&why, look().as_deref());
    let failed = |e: String| Err(format!("can't write the sum: {e}"));
    let aside = || note(&line).or_else(|e| failed(plain_io(&e.to_string())));
    match why {
        Ended::Pipe => Ok(()),
        Ended::Write(e) => Err(format!("can't write: {e}")),
        Ended::Engine => Err(format!("{line}\nthe list of connections ended by itself")),
        // the lines of --json stay events only
        _ if json || w.stalled => aside(),
        _ => match say(&mut out, &format!("\n{line}")).map_err(|e| ended(&e)) {
            Ok(()) | Err(Ended::Pipe) => Ok(()),
            Err(Ended::Write(e)) => failed(e),
            Err(_) => aside(),
        },
    }
}

/// What a closer look does, in words.
fn doing(l: &Look) -> String {
    let packets = l.packets.then(|| format!("reading packets on {}", l.iface.as_deref().map_or("every interface".into(), sanitize)));
    let makers = l.makers.then(|| "having the kernel note who makes each socket".to_string());
    packets.into_iter().chain(makers).collect::<Vec<_>>().join(", ")
}

/// Whether that can begin: only as root, and on an interface there is (`ifaces`; none: not known).
fn may_look(l: &Look, root: bool, ifaces: &[String]) -> Result<(), String> {
    if !root {
        let words = [l.packets.then_some("packets"), l.makers.then_some("hook")].into_iter().flatten().collect::<Vec<_>>();
        let what = match (l.packets, l.makers) {
            (true, false) => "reading packets needs",
            (false, _) => "loading the eBPF program that notes who makes each socket needs",
            (true, true) => "reading packets, and loading the eBPF program that notes who makes each socket, need",
        };
        return Err(format!("{what} root: sudo ctrlpanel net connections watch {}\nwithout {} it runs as anyone", words.join(" "), words.join(" and ")));
    }
    match &l.iface {
        Some(i) if !ifaces.is_empty() && !ifaces.contains(i) => Err(format!("packets {}: no interface here has that name; there are {}", ellipsize(&sanitize(i), 40), ifaces.iter().map(|i| sanitize(i)).collect::<Vec<_>>().join(", "))),
        _ => Ok(()),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Ctrl-C asks for the end, once: another one doesn't wait for it. A write that the first one interrupts
/// isn't taken up again (no SA_RESTART). The other signals do the same, unless whoever started this ignores them
/// (nohup).
fn end_on(signals: &[libc::c_int]) {
    for sig in signals {
        // SAFETY: sigaction with pointers to initialized structs; the handler only stores to an atomic.
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            if *sig != libc::SIGINT && (libc::sigaction(*sig, std::ptr::null(), &mut old) != 0 || old.sa_sigaction != libc::SIG_DFL) {
                continue;
            }
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = crate::capture_sigint as *const () as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESETHAND;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(*sig, &sa, std::ptr::null_mut());
        }
    }
}

/// Whether nobody reads standard output any more. A pipe that closed is noticed by the next write, which
/// may be hours away on a quiet machine.
fn pipe_closed() -> bool {
    let mut p = libc::pollfd { fd: libc::STDOUT_FILENO, events: 0, revents: 0 };
    // SAFETY: one valid pollfd, and no waiting.
    unsafe { libc::poll(&mut p, 1, 0) == 1 && p.revents & (libc::POLLERR | libc::POLLHUP) != 0 }
}

/// A line on standard error. Unlike eprintln! it doesn't panic when that can't be written.
fn note(line: &str) -> io::Result<()> {
    io::stderr().write_all(format!("{line}\n").as_bytes())
}

/// A whole line in one write, so that two writers to one file don't mix theirs. An interrupted one is an
/// error: Ctrl-C.
fn say(out: &mut dyn Write, line: &str) -> io::Result<()> {
    let text = format!("{line}\n");
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        match out.write(rest)? {
            0 => return Err(io::ErrorKind::WriteZero.into()),
            n => rest = &rest[n..],
        }
    }
    out.flush()
}

/// Where a watch writes: straight to the descriptor, since std's own output takes an interrupted write up
/// again. It waits for a slow reader; once the watch is over a stalled one is given up on, with
/// `Interrupted` after Ctrl-C and `TimedOut` when the time is up.
struct Out<'a> {
    fd: libc::c_int,
    stop: &'a AtomicBool,
    end: Option<Instant>,
}

impl Write for Out<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut stalled: Option<Instant> = None;
        loop {
            let mut p = libc::pollfd { fd: self.fd, events: libc::POLLOUT, revents: 0 };
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut p, 1, 100) } > 0 {
                // SAFETY: `b` is valid for its length.
                let n = unsafe { libc::write(self.fd, b.as_ptr().cast(), b.len()) };
                let e = io::Error::last_os_error();
                match usize::try_from(n) {
                    Ok(n) => return Ok(n),
                    // somebody set it to not block, and another writer took the room
                    Err(_) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err(e),
                }
            }
            let why = if self.stop.load(Ordering::Relaxed) {
                io::ErrorKind::Interrupted
            } else if self.end.is_some_and(|e| Instant::now() >= e) {
                io::ErrorKind::TimedOut
            } else {
                continue;
            };
            if stalled.get_or_insert_with(Instant::now).elapsed() >= STALLED {
                return Err(why.into());
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether changes until then may still be held back, for want of a program's name; `began`: when the
/// watch did. One that went out and is over without a name never gets one, and isn't held.
fn held_back(s: &Snapshot, began: i64, until: i64) -> bool {
    s.rows.iter().any(|c| {
        let since = match c.who.how {
            How::Gone if c.closed.is_some() => c.closed.filter(|_| c.out == Some(false) || c.who.place.ns == 0),
            // those there before are told of by the first look
            How::NotYet | How::Gone => Some(c.opened.unwrap_or(began + 500)),
            _ => None,
        };
        since.is_some_and(|t| t > s.at - HELD && t <= until)
    })
}

/// What a watch has last told of a connection that isn't over.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Told {
    /// It was asked for, without an answer.
    Asked,
    /// It is open, or was there when the watch began.
    Open,
}

struct Watch {
    ask: Ask,
    json: bool,
    host: String,
    /// When this watch began: with a connection's number, its name in every line about it.
    run: i64,
    bases: Bases,
    /// Where the other end is, for the filter and the events; and the name of a user of this machine.
    place: Box<dyn FnMut(&Conn) -> geo::Place>,
    user: Box<dyn FnMut(u32) -> String>,
    told: HashMap<u64, Told>,
    /// Those there when the watch began, whether the filter picks them or not.
    before: HashSet<u64>,
    /// Those only asked for that the filter didn't pick: `state:open` can, once they are answered.
    passed: HashSet<u64>,
    /// Those that the filter can't tell yet, as their packets are still to be read.
    waits: HashSet<u64>,
    /// Of all those, the ones that the list didn't have when it was asked last, and when that was.
    absent: HashSet<u64>,
    swept: Instant,
    /// The number of the list that was last asked for answers; 0 when there is somebody new to ask for.
    asked_of: u64,
    /// Once it is over: when that was, how long it had watched, and when the first look after it was. What
    /// happened later is left out.
    until: Option<i64>,
    took: Duration,
    last_look: Option<i64>,
    /// What its looks lacked, from the first to the last: what couldn't be heard for a minute is missing
    /// from the sum all the same.
    lacked: Status,
    /// The reader took nothing any more, before it had everything.
    stalled: bool,
    /// What was said already of a closer look: its eBPF program, what it can't do.
    said: HashSet<String>,
    /// What the end is missing.
    cut: Option<String>,
    unplaced: Option<&'static str>,
    sum: Sum,
}

impl Watch {
    fn new(ask: Ask, json: bool) -> Watch {
        let bases = Bases::here(&ask.filter);
        Watch { ask, json, host: sanitize(crate::util::read_trim("/proc/sys/kernel/hostname").as_str()), run: now_ms(), bases, place: Box::new(|c| geo::shared().lookup(c.remote.ip())), user: Box::new(account_names()), told: HashMap::new(), before: HashSet::new(), passed: HashSet::new(), waits: HashSet::new(), absent: HashSet::new(), swept: Instant::now(), asked_of: 0, until: None, took: Duration::ZERO, last_look: None, lacked: Status::default(), stalled: false, said: HashSet::new(), cut: None, unplaced: None, sum: Sum::default() }
    }

    /// Print what comes until it is stopped, the time is up or nobody reads. A change comes with the look
    /// after it, or a little later while its program is looked up: at the end a last look is asked for
    /// (`look_now`), and waited for.
    fn follow(&mut self, rx: &Receiver<Change>, look: &dyn Fn() -> Option<Arc<Snapshot>>, look_now: &dyn Fn(), stop: &AtomicBool, out: &mut dyn Write, closed: &dyn Fn() -> bool) -> Ended {
        let begun = Instant::now();
        let end = (self.ask.seconds > 0).then(|| begun + Duration::from_secs(self.ask.seconds));
        let mut over: Option<(Ended, Instant)> = None;
        let (mut told, mut quiet, mut last) = (false, false, false);
        let why = loop {
            let now = Instant::now();
            if over.is_none() {
                let why = if stop.load(Ordering::Relaxed) { Some((Ended::Stopped, now)) } else { end.filter(|e| now >= *e).map(|e| (Ended::Time, e)) };
                if let Some((why, at)) = why {
                    self.took = at - begun;
                    self.until = Some(now_ms() - (now - at).as_millis() as i64);
                    look_now();
                    over = Some((why, now));
                }
            }
            if let Some((why, since)) = &over {
                // a look's changes come right after its list: by then there was a tick without one
                let late = since.elapsed() >= LAST_LOOK || *why == Ended::Time && stop.load(Ordering::Relaxed);
                if last && quiet || late {
                    if !last {
                        // nothing is held back for longer
                        let from = look().map_or(self.run, |s| if self.last_look.is_some() { s.at - HELD } else { s.at });
                        self.cut = Some(format!("what changed after {}: no last look came in time", hms(from)));
                    }
                    break over.map_or(Ended::Time, |o| o.0);
                }
                last = look().is_some_and(|s| self.is_last(&s) && !held_back(&s, self.run, self.last_look.unwrap_or(s.at)));
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(c) => {
                    quiet = false;
                    if self.last_look.is_none()
                        && self.until.is_some()
                        && let Some(s) = look()
                    {
                        self.is_last(&s);
                    }
                    if let Err(e) = self.change(&c, out) {
                        return self.broken(&e, &c, begun);
                    }
                }
                Err(RecvTimeoutError::Timeout) if closed() => return Ended::Pipe,
                Err(RecvTimeoutError::Timeout) => {
                    quiet = true;
                    if let Some(s) = look() {
                        if let Err(e) = self.answers(&s, false, out) {
                            return self.broken(&e, &Change::Lost, begun);
                        }
                        if self.swept.elapsed() >= FORGET_EVERY {
                            self.forget(&s);
                        }
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.took = begun.elapsed();
                    break Ended::Engine;
                }
            }
            let Some(s) = look() else { continue };
            self.keep(&s.status);
            // what can't be seen is said at the start: a watch may run for days
            if !told {
                told = true;
                let v = self.lacks(&s, false);
                if !v.is_empty() {
                    let _ = note(&format!("may be missing: {}", v.join("; ")));
                }
                self.said.extend(v);
            }
            for l in self.news(&s.status) {
                let _ = note(&l);
            }
        };
        // what had come by then, but not what comes meanwhile
        for c in rx.try_iter().take(WAITING) {
            if let Err(e) = self.change(&c, out) {
                return self.broken(&e, &c, begun);
            }
        }
        if let Some(s) = look()
            && let Err(e) = self.answers(&s, true, out)
        {
            return self.broken(&e, &Change::Lost, begun);
        }
        why
    }

    /// What there is to say of a closer look that hasn't been said: it begins a moment after the watch.
    fn news(&mut self, st: &Status) -> Vec<String> {
        let Some(l) = &st.closer else { return Vec::new() };
        let program = l.program.map(|n| format!("eBPF program {n} notes who makes each socket until this ends (audit keys cp_rootkit_bpf and cpb_rootkit_bpf)"));
        // (how much was dropped or forgotten is said at the end: it goes on)
        let gone = missing_closer(&Looking { dropped: 0, left_out: 0, forgot_at: None, ..l.clone() });
        let mut v: Vec<String> = program.into_iter().filter(|l| self.said.insert(l.clone())).collect();
        v.extend(gone.into_iter().filter(|l| self.said.insert(l.clone())).map(|l| format!("may be missing: {l}")));
        v
    }

    /// Whether packets were dropped: the bytes of UDP are "at least" then.
    fn dropped(&self) -> bool {
        self.lacked.closer.as_ref().is_some_and(|l| l.dropped > 0)
    }

    /// Remember what a look lacked. A look that failed is made up for by the next one, so whether the
    /// kernel can be asked at all is as the last one says.
    fn keep(&mut self, st: &Status) {
        let k = &mut self.lacked;
        k.no_diag.clone_from(&st.no_diag);
        if k.no_closes.is_none() {
            k.no_closes.clone_from(&st.no_closes);
        }
        k.lost_at = k.lost_at.max(st.lost_at);
        k.unseen = k.unseen.or(st.unseen);
        (k.not_root, k.no_udp) = (k.not_root | st.not_root, k.no_udp | st.no_udp);
        for (kept, now) in [(&mut k.spaces_missed, st.spaces_missed), (&mut k.refused, st.refused), (&mut k.deaf, st.deaf), (&mut k.left_out, st.left_out)] {
            *kept = now.max(*kept);
        }
        if let Some(l) = &st.closer {
            let k = k.closer.get_or_insert_with(|| l.clone());
            for (kept, now) in [(&mut k.no_packets, &l.no_packets), (&mut k.no_makers, &l.no_makers), (&mut k.no_tracks, &l.no_tracks)] {
                if kept.is_none() {
                    kept.clone_from(now);
                }
            }
            (k.dropped, k.left_out, k.forgot_at, k.program) = (k.dropped.max(l.dropped), k.left_out.max(l.left_out), k.forgot_at.max(l.forgot_at), k.program.or(l.program));
            if !l.tries.is_empty() {
                k.tries.clone_from(&l.tries);
                k.more_tries = l.more_tries;
            }
        }
    }

    /// Whether the list was made after the end; the first such look is the last that counts.
    fn is_last(&mut self, s: &Snapshot) -> bool {
        let after = self.until.is_some_and(|u| s.at > u);
        if after {
            self.last_look.get_or_insert(s.at);
        }
        after
    }

    /// Whether it happened after the end of the watch. What a look finds has the time of that look: the last one finds
    /// what opened before the end.
    fn later(&self, change: &Change) -> bool {
        let Some(until) = self.until else { return false };
        let (at, found) = match change {
            Change::Opened(c) => (c.opened, c.closed.is_none()),
            Change::Closed(c) => (c.closed, c.end == End::Missed),
            Change::Already(_) | Change::Lost => (None, false),
        };
        at.is_some_and(|at| at > if found { self.last_look.unwrap_or(until) } else { until + HEARD })
    }

    /// The end of a watch whose lines can't be written any more; `c` is the change that couldn't.
    fn broken(&mut self, e: &io::Error, c: &Change, begun: Instant) -> Ended {
        let why = ended(e);
        if matches!(why, Ended::Stopped | Ended::Time) {
            self.stalled = true;
            if self.until.is_none() {
                self.took = if why == Ended::Time { Duration::from_secs(self.ask.seconds) } else { begun.elapsed() };
            }
            let at = match c {
                Change::Opened(c) => c.opened,
                Change::Closed(c) => c.closed,
                Change::Already(_) | Change::Lost => None,
            };
            self.cut = Some(format!("what changed after {}: nobody read on", hms(at.unwrap_or_else(now_ms))));
        }
        why
    }

    /// Print one change, if it is asked for, and add it up. A connection that a line was about is followed
    /// to its end, whatever the filter says of its state by then; and of one that the filter picks only at
    /// its end (its program wasn't known before) the opening is told first. So what the sum says is what
    /// the lines say, and none closes that didn't open.
    fn change(&mut self, change: &Change, out: &mut dyn Write) -> io::Result<()> {
        if self.later(change) {
            return Ok(());
        }
        let now = now_ms();
        let (Change::Already(c) | Change::Opened(c) | Change::Closed(c)) = change else {
            self.write(change, &geo::Place::default(), now, false, out)?;
            self.sum.lost += 1;
            return Ok(());
        };
        let place = if self.json || self.ask.filter.needs_place() { (self.place)(c) } else { geo::Place::default() };
        let label = place.label();
        let over = matches!(change, Change::Closed(_));
        if matches!(change, Change::Already(_)) {
            self.before.insert(c.id);
        }
        let before = over && self.before.remove(&c.id);
        let left_out = !self.ask.all && c.local_only();
        if !left_out {
            self.unplaced = self.unplaced.or(self.bases.lack(&self.ask.filter, &label));
        }
        let told = self.told.get(&c.id).copied();
        self.passed.remove(&c.id);
        self.waits.remove(&c.id);
        if told.is_none() && !self.ask.filter.matches(c, &label) {
            if !over && !left_out && self.may_tell(c, &label) {
                self.waits.insert(c.id);
                self.asked_of = 0;
            }
            if !over && !left_out && c.state == State::New {
                self.passed.insert(c.id);
                self.asked_of = 0;
            }
            // at its end only, or each would count twice
            if over && !left_out && self.ask.filter.unsure(c, &label) {
                self.sum.unsure += 1;
                self.sum.unseen += usize::from(c.who.how == How::Unseen);
            }
            return Ok(());
        }
        if left_out {
            self.sum.local += usize::from(!over);
            return Ok(());
        }
        if over && c.state != State::Failed && if told.is_none() { c.opened.is_some() } else { told == Some(Told::Asked) } {
            self.opened(c, c.closed.filter(|_| told.is_some()), &place, now, out)?;
        }
        self.write(change, &place, now, before, out)?;
        match change {
            Change::Already(_) => {
                self.sum.already += 1;
                self.told.insert(c.id, Told::Open);
            }
            Change::Opened(_) if c.state == State::New => {
                self.told.insert(c.id, Told::Asked);
                self.asked_of = 0;
            }
            Change::Opened(_) => {
                self.sum.opened += 1;
                self.told.insert(c.id, Told::Open);
            }
            _ => {
                self.sum.close(c, self.dropped());
                self.told.remove(&c.id);
            }
        }
        Ok(())
    }

    /// Whether packets that are still to come can say that the filter picks it.
    fn may_tell(&self, c: &Conn, label: &str) -> bool {
        self.ask.of_packets && self.ask.look.packets && self.ask.filter.unsure(c, label)
    }

    /// Tell of those that the filter picks by now, as their packets have said what they are.
    fn waited(&mut self, s: &Snapshot, out: &mut dyn Write) -> io::Result<()> {
        if self.waits.is_empty() {
            return Ok(());
        }
        for c in s.rows.iter().filter(|c| c.closed.is_none()) {
            if !self.waits.contains(&c.id) {
                continue;
            }
            let place = if self.json || self.ask.filter.needs_place() { (self.place)(c) } else { geo::Place::default() };
            if !self.ask.filter.matches(c, &place.label()) {
                continue;
            }
            self.waits.remove(&c.id);
            self.passed.remove(&c.id);
            if self.before.contains(&c.id) {
                self.write(&Change::Already(c.clone()), &place, s.at, false, out)?;
                self.sum.already += 1;
                self.told.insert(c.id, Told::Open);
            } else {
                self.opened(c, None, &place, s.at, out)?;
            }
        }
        Ok(())
    }

    /// Tell that a connection opened which was only asked for (`answered`: when that was known), or that
    /// nothing was said of until now. An event has told of the first already.
    fn opened(&mut self, c: &Arc<Conn>, answered: Option<i64>, place: &geo::Place, now: i64, out: &mut dyn Write) -> io::Result<()> {
        match answered {
            None => self.write(&Change::Opened(c.clone()), place, now, false, out)?,
            Some(at) if !self.json => say(out, &line(at, OPENED, c, ""))?,
            Some(_) => {}
        }
        self.sum.opened += 1;
        self.told.insert(c.id, Told::Open);
        Ok(())
    }

    fn write(&mut self, change: &Change, place: &geo::Place, now: i64, before: bool, out: &mut dyn Write) -> io::Result<()> {
        let line = if self.json {
            let mut e = ecs(change, self.run, &self.host, now);
            if let Change::Already(c) | Change::Opened(c) | Change::Closed(c) = change {
                add_known(&mut e, c, place, &own_uid(&c.who).map(&mut self.user).unwrap_or_default());
                if matches!(change, Change::Closed(_)) && c.l4 == UDP && at_least(c, self.dropped()) {
                    e["ctrlpanel"]["connection"]["bytes_at_least"] = true.into();
                }
            }
            Some(e.to_string())
        } else {
            change_line(change, now, before, self.dropped())
        };
        line.map_or(Ok(()), |l| say(out, &l))
    }

    /// Which of those asked for have an answer by this list: the engine tells of each once, as it finds it.
    /// `end`: also those that closed after the end; the rest had none.
    fn answers(&mut self, s: &Snapshot, end: bool, out: &mut dyn Write) -> io::Result<()> {
        if self.asked_of == s.seq && !end {
            return Ok(());
        }
        self.asked_of = s.seq;
        self.waited(s, out)?;
        if !self.passed.is_empty() || self.told.values().any(|t| *t == Told::Asked) {
            for c in &s.rows {
                let open = match c.state {
                    State::New | State::Failed => false,
                    State::Closed => end,
                    State::Open | State::Idle | State::Ending => true,
                };
                if open && self.told.get(&c.id) == Some(&Told::Asked) {
                    self.opened(c, Some(s.at), &geo::Place::default(), s.at, out)?;
                } else if open && c.closed.is_none() && self.passed.remove(&c.id) {
                    let place = if self.json || self.ask.filter.needs_place() { (self.place)(c) } else { geo::Place::default() };
                    if !self.ask.filter.matches(c, &place.label()) {
                        // (one whose packets can still tell is in `waits` too)
                        continue;
                    }
                    self.waits.remove(&c.id);
                    // asked for before the watch began: open before, as it is without the filter
                    if self.before.contains(&c.id) {
                        self.write(&Change::Already(c.clone()), &place, s.at, false, out)?;
                        self.sum.already += 1;
                        self.told.insert(c.id, Told::Open);
                        continue;
                    }
                    if self.json {
                        let mut e = ecs(&Change::Opened(c.clone()), self.run, &self.host, s.at);
                        // now, not when it was asked for (event.start)
                        e["@timestamp"] = iso(s.at).into();
                        add_known(&mut e, c, &place, &own_uid(&c.who).map(&mut self.user).unwrap_or_default());
                        say(out, &e.to_string())?;
                    }
                    self.opened(c, Some(s.at), &place, s.at, out)?;
                }
            }
        }
        if end {
            self.sum.asked = self.told.values().filter(|t| **t == Told::Asked).count();
        }
        Ok(())
    }

    /// Forget connections whose end is never told: a full list drops those that move the least, and changes are lost when the
    /// reader is slow. A watch can run for days. One that has just closed can have left the list before its change is
    /// here, so it goes when it isn't there the second time.
    fn forget(&mut self, s: &Snapshot) {
        let there: HashSet<u64> = s.rows.iter().map(|c| c.id).collect();
        let all = self.told.keys().chain(&self.before).chain(&self.passed).chain(&self.waits);
        let (gone, absent): (HashSet<u64>, HashSet<u64>) = all.filter(|id| !there.contains(id)).copied().partition(|id| self.absent.contains(id));
        for id in &gone {
            self.told.remove(id);
            for set in [&mut self.before, &mut self.passed, &mut self.waits] {
                set.remove(id);
            }
        }
        (self.absent, self.swept) = (absent, Instant::now());
    }

    /// What may be missing, by this list and what was counted since the start; at the start only what stays
    /// that way.
    fn lacks(&mut self, s: &Snapshot, end: bool) -> Vec<String> {
        self.keep(&s.status);
        let mut v = missing(&self.lacked);
        let (mut hidden, mut open, mut nameless) = (self.sum.unseen, self.sum.unsure, false);
        for c in s.rows.iter().filter(|c| c.closed.is_none() && (self.ask.all || !c.local_only())) {
            let label = if self.ask.filter.needs_place() { (self.place)(c).label() } else { String::new() };
            let passes = self.told.contains_key(&c.id) || self.ask.filter.matches(c, &label);
            let unsure = !passes && self.ask.filter.unsure(c, &label);
            hidden += usize::from((passes || unsure) && c.who.how == How::Unseen);
            open += usize::from(unsure);
            nameless |= unnamed(&c.who) && (passes || self.ask.filter.wants_container());
            self.unplaced = self.unplaced.or(self.bases.lack(&self.ask.filter, &label));
        }
        v.extend(self.unplaced.map(String::from));
        v.extend((end && s.status.naming && nameless).then(|| NAMING.into()));
        v.extend(unseen(&self.lacked, hidden));
        v.extend((end && self.sum.gone > 0).then(|| format!("the program of {}: gone before it could be looked up", many(self.sum.gone, "connection"))));
        v.extend(unsure(open, self.ask.of_packets.then_some(self.ask.look.packets)).filter(|_| end));
        v.extend(self.cut.clone());
        v
    }

    /// The sum, with what may be missing.
    fn last_line(&mut self, why: &Ended, s: Option<&Snapshot>) -> String {
        let v = self.lacks(s.unwrap_or(&Snapshot::default()), true);
        let tries = self.lacked.closer.as_ref().map(|l| tried(&l.tries, l.more_tries)).unwrap_or_default();
        self.sum.line(self.took, why, &tries, &v)
    }
}

/// Who tried ports here without an answer, those with the most ports first: no connections, so the lines say
/// nothing of them. `besides`: so many more did.
fn tried(v: &[Try], besides: usize) -> String {
    const NAMED: usize = 3;
    if v.is_empty() {
        return String::new();
    }
    let more = if v.len() + besides > NAMED { format!(" and {} more", v.len() + besides - NAMED) } else { String::new() };
    format!(" Tried here without an answer: {}{more}.", v.iter().take(NAMED).map(|t| format!("{} ({})", t.from, many(t.ports as usize, "port"))).collect::<Vec<_>>().join(", "))
}

/// Whether more can have gone over it than was counted. TCP is counted by the kernel, UDP by its packets: not
/// those from before they were read, nor those the kernel dropped.
fn at_least(c: &Conn, dropped: bool) -> bool {
    if c.l4 == UDP { c.rx.is_some() && (dropped || c.opened.is_none()) } else { matches!(c.end, End::Reset | End::Missed) }
}

fn ended(e: &io::Error) -> Ended {
    match e.kind() {
        io::ErrorKind::BrokenPipe => Ended::Pipe,
        io::ErrorKind::Interrupted => Ended::Stopped,
        io::ErrorKind::TimedOut => Ended::Time,
        _ => Ended::Write(plain_io(&e.to_string())),
    }
}

/// What a watch saw, added up.
#[derive(Default)]
struct Sum {
    already: usize,
    opened: usize,
    closed: usize,
    failed: usize,
    /// Asked for, and without an answer at the end.
    asked: usize,
    /// Between this machine's own programs, left out.
    local: usize,
    lost: usize,
    /// Closed ones that the filter left out only because it can't tell; and of these and of those told of,
    /// the ones whose process can't be looked into.
    unsure: usize,
    unseen: usize,
    /// Those told of that were over before their program was looked up.
    gone: usize,
    rx: u64,
    tx: u64,
    /// Of those that closed: without any count, and with that of the last look.
    uncounted: usize,
    at_least: usize,
}

impl Sum {
    /// Add one that is over. Nothing went over one that failed.
    fn close(&mut self, c: &Conn, dropped: bool) {
        self.unseen += usize::from(c.who.how == How::Unseen);
        self.gone += usize::from(matches!(c.who.how, How::Gone | How::NotYet));
        if c.state == State::Failed {
            self.failed += 1;
            return;
        }
        self.closed += 1;
        self.rx = self.rx.saturating_add(c.rx.unwrap_or(0));
        self.tx = self.tx.saturating_add(c.tx.unwrap_or(0));
        if c.rx.is_none() && c.tx.is_none() {
            self.uncounted += 1;
        } else if at_least(c, dropped) {
            self.at_least += 1;
        }
    }

    fn line(&self, took: Duration, why: &Ended, tries: &str, missing: &[String]) -> String {
        let mut l = format!("{} {:.1} s{}: {} opened, {} closed, {} failed", paint("Watched", "1"), took.as_secs_f64(), if *why == Ended::Stopped { " (stopped)" } else { "" }, self.opened, self.closed, self.failed);
        if self.asked > 0 {
            l.push_str(&format!(", {} asked for, no answer yet", self.asked));
        }
        if self.closed > self.uncounted {
            let least = if self.uncounted + self.at_least > 0 { "at least " } else { "" };
            l.push_str(&format!("; those that closed received {least}{} and sent {least}{}", fmt_bytes(self.rx), fmt_bytes(self.tx)));
            if self.uncounted > 0 {
                l.push_str(&format!(" ({} of them without a count)", self.uncounted));
            }
        } else if self.closed > 0 {
            l.push_str("; the bytes of those that closed aren't known");
        }
        l.push_str(&format!("; {} open before.", self.already));
        if self.local > 0 {
            l.push_str(&format!(" {} more between this machine's own programs: watch all.", self.local));
        }
        if self.lost > 0 {
            l.push_str(&format!(" Messages were lost {}.", if self.lost == 1 { "once".into() } else { format!("{} times", self.lost) }));
        }
        l + tries + &missing_text(missing)
    }
}

/// The time of day in seconds, for a sentence.
fn hms(ms: i64) -> String {
    clock(ms).chars().take(8).collect()
}

/// The time of day with milliseconds, here.
fn clock(ms: i64) -> String {
    netcap::clock(ms.div_euclid(1000), ms.rem_euclid(1000) as u32 * 1_000_000).chars().take(12).collect()
}

/// A change as a line for people; None for a connection that was there before, which only counts.
/// `before`: the watch has found this one there when it began; `dropped`: some packets were lost.
fn change_line(change: &Change, now: i64, before: bool, dropped: bool) -> Option<String> {
    Some(match change {
        Change::Already(_) => return None,
        Change::Lost => format!("{}  {}  messages were lost: some that closed, and short ones, aren't here", clock(now), paint("lost  ", "33")),
        // it may never open
        Change::Opened(c) if c.state == State::New => line(c.opened.unwrap_or(now), ("new   ", "33"), c, "no answer yet"),
        Change::Opened(c) => line(c.opened.unwrap_or(now), OPENED, c, ""),
        Change::Closed(c) if c.state == State::Failed => line(c.closed.unwrap_or(now), ("failed", "31"), c, &format!("no connection{}", age(c, now).filter(|s| *s > 0).map_or(String::new(), |s| format!(" after {}", fmt_duration(s))))),
        Change::Closed(c) => line(c.closed.unwrap_or(now), (if unheard(c) { "silent" } else { "closed" }, "2"), c, &format!("{}, {}", lasted(c, now, before), totals(c, dropped))),
    })
}

const OPENED: (&str, &str) = ("opened", "32");

/// When, what (a word and its colour), which connection, and what else there is to say.
fn line(at: i64, (word, colour): (&str, &str), c: &Conn, more: &str) -> String {
    let mut l = format!("{}  {}  {:<18} {:>7}  {:<10}  {:<21}", clock(at), paint(word, colour), program(&c.who), c.who.pid.map_or("-".into(), |p| p.to_string()), direction(c), remote(c));
    let more = [said(c).as_str(), more].into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(", ");
    if !more.is_empty() {
        l.push_str(&format!("  {more}"));
    }
    let place = container(&c.who);
    if !matches!(place.as_str(), "" | "-") {
        l.push_str(&format!("  in {place}"));
    }
    l.trim_end().to_string()
}

/// How long a connection that closed had lasted, from the look that found it first: a second or so less
/// than it was; where packets were read, from its first packet. No start is known of one that was there `before`, and of one in a
/// namespace that isn't read or that was left out of the list.
fn lasted(c: &Conn, now: i64, before: bool) -> String {
    match age(c, now) {
        Some(0) if c.seen.is_some() => "lasted less than a second".into(),
        Some(0) => "lasted about 1s".into(),
        Some(s) => format!("lasted {}", fmt_duration(s)),
        None if c.opened.is_some() => "over between two looks".into(),
        None if before => "was open before".into(),
        None => "its start wasn't seen".into(),
    }
}

/// What went over it, as far as that is known.
fn totals(c: &Conn, dropped: bool) -> String {
    let least = if at_least(c, dropped) { "at least " } else { "" };
    match (c.rx, c.tx) {
        (None, None) if c.l4 == UDP => "bytes not counted (UDP)".into(),
        (None, None) if c.end == End::Reset => "reset by its program, bytes not known".into(),
        (None, None) => "bytes not known".into(),
        (rx, tx) => format!("received {least}{}, sent {least}{}", rx.map_or("-".into(), fmt_bytes), tx.map_or("-".into(), fmt_bytes)),
    }
}

/// A change as an event with the names of the Elastic Common Schema. What isn't known is left out.
/// Source is the end that started the connection; this machine where nobody can tell.
fn ecs(change: &Change, run: i64, host: &str, now: i64) -> Value {
    let (at, action, kinds, conn) = match change {
        Change::Already(c) => (now, "connection-open", json!(["connection", "info"]), Some(c)),
        Change::Opened(c) => (c.opened.unwrap_or(now), "connection-opened", json!(["connection", "start"]), Some(c)),
        Change::Closed(c) => (c.closed.unwrap_or(now), "connection-closed", json!(["connection", "end"]), Some(c)),
        Change::Lost => (now, "events-lost", json!(["info"]), None),
    };
    let mut e = json!({
        "@timestamp": iso(at),
        "ecs": {"version": ECS},
        "event": {"kind": "event", "category": ["network"], "type": kinds, "action": action, "module": "ctrlpanel", "dataset": "ctrlpanel.connections"},
        "host": {"name": host},
    });
    let Some(c) = conn else {
        e["message"] = "messages about closed sockets were lost: some connections are missing".into();
        return e;
    };
    let (w, x, over) = (&c.who, executable(&c.who.program), matches!(change, Change::Closed(_)));
    let mine = c.out != Some(false);
    let mut put = |path: &[&str], v: Option<Value>| {
        if let Some(v) = v.filter(|v| !v.is_null()) {
            let mut at = &mut e;
            for k in path {
                at = &mut at[*k];
            }
            *at = v;
        }
    };
    put(&["event", "start"], c.opened.map(|t| iso(t).into()));
    if over {
        put(&["event", "end"], c.closed.map(|t| iso(t).into()));
        put(&["event", "duration"], c.opened.zip(c.closed).filter(|(a, b)| b > a).map(|(a, b)| ((b - a).saturating_mul(1_000_000)).into()));
        put(&["event", "outcome"], (c.state == State::Failed).then(|| "failure".into()));
    }
    put(&["network", "transport"], Some(if c.l4 == UDP { "udp" } else { "tcp" }.into()));
    put(&["network", "type"], Some(if c.remote.is_ipv6() { "ipv6" } else { "ipv4" }.into()));
    put(&["network", "direction"], Some(c.out.map_or("unknown", |o| if o { "egress" } else { "ingress" }).into()));
    put(&["network", "community_id"], community_id(c.l4, c.local, c.remote).map(Value::from));
    let ((from, sent), (to, received)) = if mine { ((c.local, c.tx), (c.remote, c.rx)) } else { ((c.remote, c.rx), (c.local, c.tx)) };
    for (side, end, bytes) in [("source", from, sent), ("destination", to, received)] {
        let (ip, port) = known_end(end, end == c.remote && c.port_known());
        put(&[side, "ip"], Some(json!(ip)));
        put(&[side, "port"], Some(json!(port)));
        // at the end only: a sum over all lines counts each byte once
        put(&[side, "bytes"], bytes.filter(|_| over).map(Value::from));
    }
    if let Some(s) = c.seen.as_deref() {
        let app = Some(s.app).filter(|a| !a.is_empty());
        // what only the port says is no protocol that was seen
        put(&["network", "protocol"], app.filter(|_| s.sure).map(Value::from));
        put(&["ctrlpanel", "protocol", "by_port"], app.filter(|_| !s.sure).map(Value::from));
        put(&["ctrlpanel", "protocol", "note"], Some(known(&s.note)));
        let other = if mine { "destination" } else { "source" };
        put(
            match s.name_by {
                Some(NameBy::Tls | NameBy::Quic) => &["tls", "client", "server_name"],
                Some(NameBy::Http) => &["url", "domain"],
                Some(NameBy::Dns) if asks_names(s.app) => &["dns", "question", "name"],
                // the name whose address was looked up before
                _ => if mine { &["destination", "domain"] } else { &["source", "domain"] },
            },
            Some(known(&s.name)),
        );
        put(&["network", "vlan", "id"], s.vlan.map(|v| v.to_string().into()));
        // "single armed monitoring ... should only use observer.ingress" (ECS, observer fields)
        put(&["observer", "ingress", "interface", "name"], Some(known(&s.iface)));
        // all of them for UDP only: of TCP the large ones aren't read
        if over && c.l4 == UDP {
            put(&[other, "packets"], Some(s.packets[0].into()));
            put(&[if mine { "source" } else { "destination" }, "packets"], Some(s.packets[1].into()));
        }
    }
    put(&["process", "pid"], w.pid.map(Value::from));
    put(&["process", "name"], Some(known(&w.name)));
    put(&["process", "executable"], x.path.clone().map(Value::from));
    put(&["user", "id"], w.uid.map(|u| u.to_string().into()));
    if in_container(w) {
        put(&["container", "id"], Some(known(&w.place.id)));
        put(&["container", "name"], Some(known(&w.place.name)));
        put(&["container", "runtime"], Some(w.place.engine.into()));
    }
    let ours = [
        ("id", format!("{run:x}-{}", c.id).into()),
        ("state", c.state.word().into()),
        ("kernel_state", known(c.kernel_state)),
        ("local_only", c.local_only().into()),
        ("end", json!(end(c))),
        ("rtt_ms", json!(c.rtt_us.map(|u| f64::from(u) / 1000.0))),
        ("segments_resent", json!(c.resent)),
        ("bytes_in_so_far", json!(c.rx.filter(|_| !over))),
        ("bytes_out_so_far", json!(c.tx.filter(|_| !over))),
    ];
    put(&["ctrlpanel", "connection"], Some(Value::Object(ours.into_iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.to_string(), v)).collect::<Map<_, _>>())));
    put(&["ctrlpanel", "process", "known_by"], Some(how(w.how).into()));
    put(&["ctrlpanel", "process", "script"], x.script.map(Value::from));
    put(&["ctrlpanel", "process", "deleted"], x.deleted.then(|| true.into()));
    put(&["ctrlpanel", "process", "unit"], Some(known(&w.unit)));
    if let Some((ns, name)) = namespace(w) {
        put(&["ctrlpanel", "network_namespace", "inode"], ns.map(Value::from));
        put(&["ctrlpanel", "network_namespace", "name"], Some(name));
    }
    e
}

/// What the databases here add to an event: where the other end is, and the user's name.
fn add_known(e: &mut Value, c: &Conn, place: &geo::Place, user: &str) {
    let there = if c.out == Some(false) { "source" } else { "destination" };
    if !place.country.is_empty() {
        e[there]["geo"]["country_iso_code"] = place.country.as_str().into();
    }
    if let Some(n) = place.asn {
        e[there]["as"]["number"] = n.into();
    }
    if !place.org.is_empty() {
        e[there]["as"]["organization"]["name"] = place.org.as_str().into();
    }
    if !user.is_empty() {
        e["user"]["name"] = user.into();
    }
}

/// Whose number it is, where that is one of this machine's accounts: in a container it can be another's.
fn own_uid(w: &Who) -> Option<u32> {
    w.uid.filter(|_| w.place.engine.is_empty() || w.place.engine == "namespace" && w.place.ns > 0)
}

/// The accounts by their numbers, from passwd(5): the first of a number, as getpwuid(3).
fn accounts(passwd: &str) -> HashMap<u32, String> {
    let mut m = HashMap::new();
    for l in passwd.lines() {
        let mut f = l.split(':');
        if let (Some(name), Some(uid)) = (f.next(), f.nth(1).and_then(|u| u.parse().ok())) {
            m.entry(uid).or_insert_with(|| sanitize(name));
        }
    }
    m
}

/// The name of an account, "" when there is none. A watch can run for days: the file is read again.
fn account_names() -> impl FnMut(u32) -> String {
    let mut known: Option<(Instant, HashMap<u32, String>)> = None;
    move |uid| {
        if known.as_ref().is_none_or(|(at, _)| at.elapsed() > Duration::from_secs(60)) {
            known = Some((Instant::now(), accounts(&crate::util::read("/etc/passwd"))));
        }
        known.as_ref().and_then(|(_, m)| m.get(&uid)).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::conns::{Seen, sample, sample_closer};
    use crate::sys::who::Place;
    use std::cell::Cell;

    fn ask(words: &str) -> Ask {
        read(&words.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>()).unwrap_or_else(|e| panic!("{words}: {e}"))
    }

    /// A closer look says in the system log when it ended, so SIGTERM and a terminal that goes away ask for the end as
    /// Ctrl-C does. One that is ignored (nohup) stays so.
    #[test]
    fn signals_ask_for_the_end() {
        for (sig, ignored) in [(libc::SIGINT, false), (libc::SIGTERM, false), (libc::SIGHUP, false), (libc::SIGHUP, true)] {
            // SAFETY: the child calls only what is async-signal-safe (signal, sigaction, raise, _exit).
            let status = unsafe {
                match libc::fork() {
                    0 => {
                        libc::signal(sig, if ignored { libc::SIG_IGN } else { libc::SIG_DFL });
                        end_on(&[libc::SIGINT, libc::SIGTERM, libc::SIGHUP]);
                        libc::raise(sig);
                        libc::_exit(if crate::CAPTURE_STOP.load(Ordering::Relaxed) { 7 } else { 8 })
                    }
                    pid => {
                        let mut s = 0;
                        assert_eq!(libc::waitpid(pid, &mut s, 0), pid);
                        s
                    }
                }
            };
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == if ignored { 8 } else { 7 }, "signal {sig}, ignored: {ignored}: {status}");
        }
    }

    /// Without the colours: a test run in a terminal has them.
    fn plain(s: &str) -> String {
        let mut out = String::new();
        let mut rest = s;
        while let Some((a, b)) = rest.split_once("\x1b[") {
            out.push_str(a);
            rest = b.split_once('m').map_or("", |x| x.1);
        }
        out + rest
    }

    fn picked<'a>(s: &'a Snapshot, words: &str) -> Picked<'a> {
        placed(s, words, Bases::Both)
    }

    fn placed<'a>(s: &'a Snapshot, words: &str, bases: Bases) -> Picked<'a> {
        pick(s, &ask(words), bases, &mut |c| if c.remote.port() == 443 { "US AS15133 Edgecast".into() } else { String::new() })
    }

    /// The list as printed.
    fn text(s: &Snapshot, words: &str, width: Option<usize>) -> Vec<String> {
        let mut p = picked(s, words);
        p.rows.iter_mut().for_each(|r| r.1.clear());
        let (mut v, narrow) = table(&p.rows, s.at, width);
        v.push(last_line(s, &p, !ask(words).filter.is_empty(), &narrow));
        v.iter().map(|l| plain(l)).collect()
    }

    #[test]
    fn reads_its_words() {
        assert_eq!(ask(""), Ask::default());
        assert_eq!(ask("all"), Ask { all: true, ..Default::default() });
        assert_eq!(ask("watch"), Ask { watch: true, ..Default::default() });
        assert_eq!(ask("watch seconds 5 all"), Ask { watch: true, all: true, seconds: 5, ..Default::default() });
        let look = |packets, iface: &str, makers| Look { packets, iface: Some(iface.to_string()).filter(|i| !i.is_empty()), makers };
        for (words, want) in [("packets", look(true, "", false)), ("packets eth0", look(true, "eth0", false)), ("packets any hook", look(true, "", true)), ("hook packets", look(true, "", true)), ("packets seconds 5", look(true, "", false)), ("packets br-1.12 seconds 5 hook all", look(true, "br-1.12", true)), ("hook", look(false, "", true)), ("packets filter port:443", look(true, "", false))] {
            assert_eq!(ask(&format!("watch {words}")).look, want, "{words}");
        }
        let f = ask("watch all seconds 0 filter port:443 not process:curl all");
        assert_eq!((f.watch, f.all, f.seconds, f.filter), (true, true, 0, Filter::parse("port:443 not process:curl all").unwrap()));
        // asked for by name, they aren't left out
        assert!(ask("filter is:local").all && ask("filter host:127.0.0.1").all && !ask("filter port:80").all);
        for (words, want) in [
            ("filter", "filter needs words after it"),
            ("filter ", "filter needs words after it"),
            ("watch filter   ", "filter needs words after it"),
            // in the wrong order, or without watch: what would be right
            ("packets", "packets goes with watch: ctrlpanel net connections watch packets"),
            ("hook", "hook goes with watch: ctrlpanel net connections watch hook"),
            ("seconds 5", "seconds goes with watch: ctrlpanel net connections watch seconds"),
            ("all watch", "watch comes first: ctrlpanel net connections watch"),
            ("watch eth0 packets", "eth0: an interface goes after packets: packets eth0"),
            ("watch packets eth0 lo", "lo: not a word this takes"),
            ("watch filter port:443 packets eth0", "packets goes before filter: ctrlpanel net connections watch packets filter"),
            ("watch filter hook", "hook goes before filter: "),
            ("filter port:x", "filter: port:x: a port (443)"),
            ("port:443", "port:443: not a word this takes; the words that pick connections go after `filter`"),
            ("curl", "curl: not a word this takes\nusage: "),
            ("watch seconds", "seconds needs a number"),
            ("watch seconds -1", "seconds -1: a number from 0"),
            ("watch seconds 86401", "seconds 86401: a number"),
            ("watch watch", "watch: not a word"),
        ] {
            let e = read(&words.split(' ').collect::<Vec<_>>()).unwrap_err();
            assert!(e.contains(want), "{words}: {e}");
        }
    }

    /// The whole table, as a pipe gets it.
    #[test]
    fn the_sample_as_text() {
        let want = "\
AGE  PROGRAM           PID  DIR         REMOTE                                        STATE         IN/S       OUT/S  ROUND TRIP  CONTAINER
 1s  python3 x.py     5001  out :54330  198.51.100.77:4444                            new              -           -           -
14s  curl             4121  out :54321  93.184.216.34:443                             open    84.1 MiB/s   1.2 KiB/s     11.2 ms
 3m  nginx            3300  in :80      198.51.100.7:51234                            open     2.1 KiB/s  98.0 KiB/s     38.0 ms  web
 2s  wget             4100  out :54300  203.0.113.9:443                               closed           -           -      1.0 ms
  -  -                   -  out :54299  203.0.113.10:22                               failed           -           -           -
 1s  -                   -  out :54298  203.0.113.11:8443                             closed           -           -           -
  -  sshd (listener)   812  in :22      192.0.2.200:40000                             closed           -           -      1.0 ms
  -  sshd              900  in :22      192.168.1.23:50022                            open       120 B/s   1.4 KiB/s     0.60 ms
  -  firefox          1700  out :43210  [2606:2800:21f:cb07:6820:80da:af6b:8b2c]:443  open             0           0     22.5 ms
  -  systemd-resolve   601  out :41000  9.9.9.9:53/udp                                open             -           -           -
  -  - (user 33)         -  out :36000  192.0.2.80:5432                               ending           0           0      1.0 ms  -
11 connections, 7 still there. 1 more between this machine's own programs: ctrlpanel net connections all. May be missing: the program of 2 connections: gone before it could be looked up.";
        assert_eq!(text(&sample(), "", None).join("\n"), want);
        let all = text(&sample(), "all", None);
        assert_eq!(all.len(), 14);
        assert!(all[12].contains("node_exporter     700  in :9100    127.0.0.1:52000"), "{}", all[12]);
        assert!(all[13].starts_with("12 connections, 8 still there. May be"), "{}", all[13]);
        assert_eq!(text(&sample(), "filter port:443 state:open", None)[3..], ["2 of 11 connections pass the filter."]);
        assert_eq!(text(&sample(), "filter process:node_exporter", None), ["0 of 11 connections pass the filter. 1 more between this machine's own programs: ctrlpanel net connections all. May be missing: 2 more whose program, user, port or direction isn't known: leave that word out to see them."]);
        assert_eq!(text(&sample(), "filter where:US state:closed", None)[2..], ["1 of 11 connections pass the filter, 0 still there."]);
    }

    /// Where the other ends are has a column of its own once a database here says it, and is the first to go.
    #[test]
    fn a_place_has_its_column() {
        let s = sample();
        let of = |labels: [&str; 3], width| {
            let rows: Vec<(&Conn, String)> = s.rows.iter().zip(labels).map(|(c, l)| (&**c, l.to_string())).collect();
            let (v, narrow) = table(&rows, s.at, width);
            (v.iter().map(|l| plain(l)).collect::<Vec<_>>(), narrow.less)
        };
        let (v, _) = of(["US AS15133 Example", "", "private"], None);
        assert!(v[0].ends_with("CONTAINER  WHERE") && v[1].ends_with("             US AS15133 Example") && v[2].ends_with("  -") && v[3].ends_with("  web        private"), "{v:#?}");
        let (v, _) = of(["DE AS680 Verein zur Foerderung eines Deutschen Forschungsnetzes e.V.", "", ""], None);
        assert!(v[1].ends_with("  DE AS680 Verein zur Foerderung eines Deutschen Forschungsnetzes e.V."), "whole in a pipe: {v:#?}");
        for l in [["", "private", "loopback"], ["documentation", "", ""], ["IETF protocol", "", ""]] {
            assert!(!of(l, None).0[0].contains("WHERE"), "{l:?}");
        }
        assert!(of(["AS15133 Example", "", ""], None).0[0].ends_with("WHERE"));
        let (v, less) = of(["US", "", ""], Some(112));
        assert!(!v[0].contains("WHERE") && less == ["WHERE"], "{v:#?} {less:?}");
    }

    /// Any width: no line is wider, every address but IPv6 is whole, every port is there, and the last
    /// line names the columns left out.
    #[test]
    fn the_table_fits_the_terminal() {
        let s = sample();
        let whole = text(&s, "all", None);
        for w in 40..=200 {
            let t = text(&s, "all", Some(w));
            for l in &t[..t.len() - 1] {
                assert!(wide(l) <= w, "{w}: {} wide: {l}", wide(l));
            }
            for c in &s.rows {
                let end = if c.remote.is_ipv4() { remote(c) } else { "]:443".into() };
                assert!(t.iter().any(|l| l.contains(&end)), "{w}: {end}");
            }
            for less in ["AGE", "PID", "OUT/S", "ROUND TRIP", "CONTAINER"] {
                assert!(t[0].contains(less) != t[t.len() - 1].contains(less), "{w}: {less}: {}\n{}", t[0], t[t.len() - 1]);
            }
            if w >= wide(&whole[0]).max(whole[..13].iter().map(|l| wide(l)).max().unwrap()) {
                assert_eq!(t, whole, "{w}");
            }
        }
        // 80 columns have room for who, where to and how much
        let t = text(&s, "", Some(80));
        assert_eq!(t[0], "PROGRAM        PID DIR        REMOTE                STATE        IN/S      OUT/S");
        // of an IPv6 address both ends stay: the first half is the same for a whole network
        assert_eq!(t[9], "firefox       1700 out :43210 [2606:…:8b2c]:443     open            0          0");
        assert!(t[12].contains(" Too narrow here for ROUND TRIP, AGE, CONTAINER. Addresses with … are cut: they are whole in a pipe and with --json."), "{}", t[12]);
        // whatever the width, its port is whole
        let mut far = sample();
        far.rows = vec![Arc::new(Conn { l4: UDP, remote: "[2606:2800:21f:cb07:6820:80da:af6b:8b2c]:65535".parse().unwrap(), ..(*s.rows[8]).clone() })];
        for w in 30..=150 {
            let t = text(&far, "", Some(w));
            assert!(t[1].contains(":8b2c]:65535/udp "), "{w}: {}", t[1]);
            assert_eq!(t[1].contains('…'), t[2].contains("Addresses with … are cut"), "{w}: {t:?}");
        }
        // a column that says nothing goes without a word
        let mut none = sample();
        none.rows.retain(|c| c.id == 9);
        let t = text(&none, "", Some(110));
        assert!(!t[0].contains("AGE") && !t[2].contains("AGE") && t[0].contains("ROUND TRIP"), "{t:?}");
        assert_eq!(text(&Snapshot::default(), "", Some(80)), ["0 connections."]);
    }

    /// The last line says what may be missing, for each reason there is.
    #[test]
    fn the_last_line_says_what_may_be_missing() {
        let line = |st: Status| {
            let mut s = sample();
            s.rows.retain(|c| c.id == 2);
            s.status = st;
            text(&s, "", None).pop().unwrap()
        };
        let st = Status::default();
        assert_eq!(line(st.clone()), "1 connection.");
        assert_eq!(line(Status { spaces: 3, ..st.clone() }), "1 connection.");
        let after = |st: Status| line(st).strip_prefix("1 connection. May be missing: ").unwrap().to_string();
        assert_eq!(after(Status { not_root: true, ..st.clone() }), "the programs of other users, and connections inside containers: this runs without root.");
        assert_eq!(after(Status { spaces_missed: 1, ..st.clone() }), "the connections of 1 network namespace (containers) that couldn't be read.");
        assert_eq!(after(Status { spaces_missed: 2, ..st.clone() }), "the connections of 2 network namespaces (containers) that couldn't be read.");
        assert_eq!(after(Status { no_closes: Some("no\x1b[31m".into()), ..st.clone() }), "what opens and closes between two looks: the kernel's messages about closed sockets can't be read: no\u{fffd}[31m.");
        // without netlink there are no messages either: said once
        assert_eq!(after(Status { no_diag: Some("EPERM".into()), no_closes: Some("EPERM".into()), ..st.clone() }), "bytes, rates, round trips and connections soon over: the kernel can't be asked over netlink (EPERM).");
        assert_eq!(after(Status { lost_at: Some(1_798_250_000_123), ..st.clone() }), format!("connections soon over: the kernel dropped messages, last at {}.", clock(1_798_250_000_123)));
        assert!(clock(1_798_250_000_123).ends_with(":20.123"));
        assert_eq!(after(Status { left_out: 7, ..st.clone() }), "7 open connections more than the 20000 kept.");
        assert_eq!(after(Status { not_root: true, spaces_missed: 1, ..st.clone() }).matches("; ").count(), 1);
        assert_eq!(after(Status { deaf: 1, ..st.clone() }), "what opens and closes between two looks in 1 network namespace (containers): the kernel doesn't report closed sockets from there.");
        assert_eq!(after(Status { deaf: 3, ..st.clone() }), "what opens and closes between two looks in 3 network namespaces (containers): the kernel doesn't report closed sockets from there.");
        assert_eq!(after(Status { no_udp: true, ..st.clone() }), "UDP inside containers: this kernel's udp_diag isn't there.");
        assert_eq!(after(Status { refused: 1, ..st.clone() }), "1 process may not be looked into: connections of other network namespaces may be missing.");
        assert_eq!(after(Status { refused: 12, ..st.clone() }), "12 processes may not be looked into: connections of other network namespaces may be missing.");
        // nobody waits here for a name
        assert_eq!(line(Status { naming: true, unseen: Some("why"), ..st.clone() }), "1 connection.");
        // and what its rows lack
        let row = |c: Conn| {
            let mut s = sample();
            s.rows = vec![Arc::new(c)];
            text(&s, "", None).pop().unwrap()
        };
        let c = (*sample().rows[1]).clone();
        assert!(row(Conn { who: Who::default(), ..c.clone() }).ends_with("May be missing: the program of 1 connection: not found yet."));
        assert!(row(Conn { rx_rate: None, tx_rate: None, ..c.clone() }).ends_with("May be missing: the rates: no second look came in time."));
        assert_eq!(row(Conn { rx_rate: None, tx_rate: None, l4: UDP, ..c }), "1 connection.");
    }

    /// A row whose process can't be looked into is one, with the user and the reason; also when a filter
    /// can't tell because of that.
    #[test]
    fn a_process_that_cannot_be_looked_into() {
        const WHY: &str = "its process can't be looked into from here (that takes CAP_SYS_PTRACE)";
        let mut s = sample();
        let who = |uid| Who { uid, how: How::Unseen, place: Place { ns: 1, ..Default::default() }, ..Default::default() };
        s.rows = vec![Arc::new(Conn { who: who(Some(33)), ..(*s.rows[1]).clone() }), Arc::new(Conn { who: who(None), ..(*s.rows[2]).clone() })];
        s.status.unseen = Some(WHY);
        let t = text(&s, "", None);
        assert!(t[1].starts_with("14s  - (user 33)    -  out") && t[2].starts_with(" 3m  -              -  in"), "{t:?}");
        assert_eq!(t[3], format!("2 connections. May be missing: the program of 2 connections: {WHY}."));
        assert_eq!(text(&s, "filter process:curl", None), [format!("0 of 2 connections pass the filter. May be missing: the program of 2 connections: {WHY}; 2 more whose program, user, port or direction isn't known: leave that word out to see them.")]);
        let v = list_json(&s, &picked(&s, ""));
        assert_eq!((&v["connections"][0]["process"]["known_by"], &v["status"]["missing"]), (&json!("unseen"), &json!([format!("the program of 2 connections: {WHY}")])));
    }

    /// What a filter can't tell is counted and said, without those between this machine's own programs.
    #[test]
    fn a_filter_says_how_many_it_cannot_tell() {
        let s = sample();
        for (words, n, unsure) in [("filter process:curl", 1, 2), ("filter curl", 1, 2), ("filter user:0 state:failed", 1, 0), ("filter not process:curl", 10, 0), ("filter port:443", 3, 0), ("filter process:curl state:failed", 0, 1), ("", 11, 0)] {
            let p = picked(&s, words);
            assert_eq!((p.rows.len(), p.unsure), (n, unsure), "{words}");
        }
        let mut s = sample();
        s.rows = vec![Arc::new(Conn { out: None, ..(*s.rows[1]).clone() }), Arc::new(Conn { out: None, ..(*s.rows[11]).clone() })];
        assert_eq!(text(&s, "filter is:out", None), ["0 of 1 connection pass the filter. May be missing: 1 more whose program, user, port or direction isn't known: leave that word out to see them."]);
        assert_eq!(picked(&s, "all filter is:out").unsure, 2);
        assert_eq!(list_json(&s, &picked(&s, "filter is:out"))["status"]["missing"], json!(["1 more whose program, user, port or direction isn't known: leave that word out to see them"]));
    }

    /// `where:` without a database knows only what isn't on the Internet, and says so where that matters.
    #[test]
    fn where_without_a_database_says_so() {
        const NONE: &str = "places: no GeoIP database here, so where: knows only private, loopback and the like";
        let s = sample();
        let lack = |words: &str, bases, place: &str| pick(&s, &ask(words), bases, &mut |_| place.into()).unplaced;
        for (words, bases, place, want) in [
            ("filter where:US", Bases::None, "", Some(NONE)),
            ("filter not where:US", Bases::None, "", Some(NONE)),
            ("filter where:hetzner port:443", Bases::None, "", Some(NONE)),
            // these it does know
            ("filter where:private", Bases::None, "private", None),
            ("filter port:443", Bases::None, "", None),
            ("filter hetzner", Bases::None, "", None),
            ("filter where:US", Bases::Both, "", None),
            ("filter where:hetzner", Bases::Both, "US", None),
            ("filter where:US", Bases::Countries, "US", None),
            ("filter where:private", Bases::Countries, "private", None),
            ("filter where:US not where:hetzner", Bases::Countries, "US", Some("places: no GeoIP database of networks here, so where: finds none by its name or AS number")),
            ("filter where:US", Bases::Networks, "AS15133 Edgecast", Some("places: no GeoIP database of countries here, so where: finds none by its two letters")),
            ("filter where:edgecast", Bases::Networks, "AS15133 Edgecast", None),
            ("filter where:US", Bases::Networks, "private", None),
        ] {
            assert_eq!(lack(words, bases, place), want, "{words}, {bases:?}, {place}");
        }
        assert_eq!(missing_here(&s, &placed(&s, "filter where:US", Bases::None))[0], NONE);
    }

    /// The names of containers: missing while their engine is asked, for a row that needs one.
    #[test]
    fn a_container_without_its_name_yet() {
        const LATE: &str = "the names of containers: their engine hasn't answered yet";
        let mut s = sample();
        let short = Place { name: "3f2a91c04b7e".into(), ..s.rows[2].who.place.clone() };
        s.rows[2] = Arc::new(Conn { who: Who { place: short, ..s.rows[2].who.clone() }, ..(*s.rows[2]).clone() });
        s.status.naming = true;
        let says = |s: &Snapshot, words: &str| missing_here(s, &picked(s, words)).contains(&LATE.to_string());
        assert!(says(&s, "") && says(&s, "filter container:web") && says(&s, "filter port:80"));
        assert!(!says(&s, "filter port:443"));
        // a watch says it at its end, when a connection that is open needs one
        let ends = |words: &str, end| a_watch(words, false).lacks(&s, end).contains(&LATE.to_string());
        assert!(ends("watch", true) && ends("watch filter container:web", true) && !ends("watch", false) && !ends("watch filter port:443", true));
        s.status.naming = false;
        assert!(!says(&s, ""));
        // one with its name, and one that is called by its ID, need none
        assert!(!sample().rows.iter().any(|c| unnamed(&c.who)));
        let who = |engine, id: &str, name: &str| Who { place: Place { ns: 9, engine, id: id.into(), name: name.into() }, ..Default::default() };
        assert!(unnamed(&who("docker", "3f2a91c04b7e00", "")) && !unnamed(&who("lxc", "web", "web")) && !unnamed(&who("namespace", "", "")));
    }

    #[test]
    fn round_trips_keep_what_they_say() {
        assert_eq!([21, 999, 1_000, 11_240, 99_900, 250_400].map(rtt), ["0.02 ms", "1.00 ms", "1.0 ms", "11.2 ms", "99.9 ms", "250 ms"]);
    }

    /// A program that resets a connection has the kernel forget the other port, and often this end's
    /// address: "-", null, left out, and no Community ID.
    #[test]
    fn an_end_the_kernel_forgot_is_unknown() {
        let s = sample();
        let c = Conn { local: "0.0.0.0:0".parse().unwrap(), remote: "203.0.113.11:0".parse().unwrap(), ..(*s.rows[5]).clone() };
        assert_eq!((remote(&c), direction(&Conn { out: Some(false), ..c.clone() })), ("203.0.113.11:-".to_string(), "in".to_string()));
        let v = conn_json(&c, "", 0);
        assert_eq!((&v["local"], &v["remote"], &v["community_id"]), (&json!({"ip": null, "port": null}), &json!({"ip": "203.0.113.11", "port": null}), &Value::Null));
        let e = ecs(&Change::Closed(Arc::new(c.clone())), 1, "h", 0);
        assert_eq!((e.get("source"), &e["destination"], e["network"].get("community_id")), (None, &json!({"ip": "203.0.113.11"}), None));
        assert_eq!(remote(&Conn { l4: UDP, remote: "[2001:db8::1]:0".parse().unwrap(), ..c }), "[2001:db8::1]:-/udp");
    }

    #[test]
    fn the_sample_as_json() {
        let s = sample();
        let v = list_json(&s, &picked(&s, "all"));
        assert_eq!(v["at"], "2026-12-26T01:53:20.000Z");
        assert_eq!(v["status"], json!({"root": true, "open": 8, "closed": 4, "local_left_out": 0, "over_the_limit": 0, "namespaces": 1, "namespaces_missed": 0, "no_netlink": null, "no_close_messages": null, "messages_lost_at": null, "missing": ["the program of 2 connections: gone before it could be looked up"]}));
        let rows = v["connections"].as_array().unwrap();
        assert_eq!(rows.len(), 12);
        assert_eq!(
            rows[1],
            json!({
                "protocol": "tcp", "direction": "out", "state": "open", "kernel_state": "ESTAB", "end": null,
                "local": {"ip": "10.0.0.5", "port": 54321}, "remote": {"ip": "93.184.216.34", "port": 443}, "local_only": false,
                "where": "US AS15133 Edgecast", "community_id": "1:vUaSPYLG40gCWPyF46Ni/eBmVgo=",
                "opened": "2026-12-26T01:53:06.000Z", "closed": null, "seconds": 14,
                "bytes_in": 1_234_567_890, "bytes_out": 1830, "bytes_in_per_second": 88_187_310, "bytes_out_per_second": 1258, "rtt_ms": 11.2, "segments_resent": 0,
                "process": {"pid": 4121, "name": "curl", "executable": "/usr/bin/curl", "deleted": false, "script": null, "unit": "session-4.scope", "uid": 1000, "known_by": "holder"},
                "container": null, "network_namespace": {"inode": 1, "name": null}
            })
        );
        assert_eq!(rows[2]["container"], json!({"engine": "docker", "id": "3f2a91c04b7e".repeat(5) + "3f2a", "name": "web"}));
        assert_eq!(rows[0]["process"]["script"], "/tmp/x.py");
        // what isn't known is null and never 0: no message told the bytes, nobody saw it begin, UDP
        for (row, names) in [(5, &["bytes_in", "bytes_out", "rtt_ms", "segments_resent"][..]), (4, &["seconds", "rtt_ms", "where"]), (7, &["opened", "seconds", "end"]), (9, &["bytes_in", "bytes_out", "bytes_in_per_second", "bytes_out_per_second", "rtt_ms"]), (10, &["network_namespace", "container"])] {
            for n in names {
                assert!(rows[row][n].is_null(), "row {row}, {n}: {}", rows[row][n]);
            }
        }
        for n in ["pid", "name", "executable", "deleted", "script", "unit"] {
            assert!(rows[10]["process"][n].is_null(), "{n}");
        }
        assert_eq!((&rows[10]["process"]["uid"], &rows[10]["process"]["known_by"], &rows[5]["end"]), (&json!(33), &json!("needs-root"), &json!("reset")));
        // every row has every name, so that a script needn't ask
        let names = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        assert!(rows.iter().all(|r| names(r) == names(&rows[0]) && names(&r["process"]) == names(&rows[0]["process"])));
        // docs/OPTIONS.md has a row for each of them
        let doc = include_str!("../docs/OPTIONS.md").split("\n## JSON of net connections\n").nth(1).and_then(|t| t.split("\n## ").next()).unwrap_or("");
        let missing: Vec<String> = names(&v["status"]).into_iter().chain(names(&rows[0])).chain(names(&rows[0]["process"])).filter(|n| !doc.contains(&format!("`{n}`"))).collect();
        assert!(missing.is_empty(), "not in docs/OPTIONS.md: {missing:?}");
        // left out ones are counted
        assert_eq!(list_json(&s, &picked(&s, ""))["status"]["local_left_out"], 1);
        // "missing" has the sentences of the last line
        let mut poor = sample();
        poor.status.not_root = true;
        let v = list_json(&poor, &picked(&poor, ""));
        assert_eq!((v["status"]["root"].as_bool(), v["status"]["missing"].as_array().map(Vec::len)), (Some(false), Some(2)));
    }

    /// The names used that aren't our own, each one of the Elastic Common Schema 9.6.0
    /// (generated/csv/fields.csv of github.com/elastic/ecs).
    const ECS_NAMES: [&str; 49] = [
        "@timestamp", "container.id", "container.name", "container.runtime", "destination.bytes", "destination.ip", "destination.port", "ecs.version", "event.action", "event.category", "event.dataset", "event.duration", "event.end", "event.kind", "event.module",
        "destination.as.number", "destination.as.organization.name", "destination.geo.country_iso_code", "source.as.number", "source.as.organization.name", "source.geo.country_iso_code", "user.name",
        "event.outcome", "event.start", "event.type", "host.name", "message", "network.community_id", "network.direction", "network.transport", "network.type", "process.executable", "process.name", "process.pid", "source.bytes", "source.ip", "source.port", "user.id",
        // of a closer look
        "destination.domain", "destination.packets", "dns.question.name", "network.protocol", "network.vlan.id", "observer.ingress.interface.name", "source.domain", "source.packets", "tls.client.server_name", "url.domain",
        // the roots of ours
        "ctrlpanel",
    ];

    fn leaves(at: &str, v: &Value, out: &mut std::collections::BTreeSet<String>) {
        match v {
            Value::Object(m) if at != "ctrlpanel" => m.iter().for_each(|(k, v)| leaves(&if at.is_empty() { k.clone() } else { format!("{at}.{k}") }, v, out)),
            _ => {
                out.insert(at.into());
            }
        }
    }

    #[test]
    fn events_have_the_names_of_the_common_schema() {
        let s = sample();
        let mut used = std::collections::BTreeSet::new();
        // a name looked up before, of either end
        let mut looked_up = sample_closer();
        for i in [1, 2] {
            let c = Arc::make_mut(&mut looked_up.rows[i]);
            c.seen = Some(Arc::new(Seen { name_by: Some(NameBy::Dns), ..(**c.seen.as_ref().unwrap()).clone() }));
        }
        for c in s.rows.iter().chain(&sample_closer().rows).chain(&looked_up.rows) {
            for ch in [Change::Already(c.clone()), Change::Opened(c.clone()), Change::Closed(c.clone())] {
                let mut e = ecs(&ch, 1, "web01", s.at);
                add_known(&mut e, c, &geo::Place { country: "US".into(), asn: Some(1), org: "x".into(), ..Default::default() }, "alex");
                assert!(!e.to_string().contains("null") && !e.to_string().contains('\n'), "{e}");
                leaves("", &e, &mut used);
            }
        }
        leaves("", &ecs(&Change::Lost, 1, "web01", s.at), &mut used);
        assert_eq!(used.iter().map(String::as_str).collect::<Vec<_>>(), { let mut v = ECS_NAMES.to_vec(); v.sort_unstable(); v });

        // closed: from the one who started it (this machine) to the other, with the totals
        assert_eq!(
            ecs(&Change::Closed(s.rows[3].clone()), 0xabc, "web01", 0),
            json!({
                "@timestamp": "2026-12-26T01:52:22.000Z", "ecs": {"version": "9.6.0"}, "host": {"name": "web01"},
                "event": {"kind": "event", "category": ["network"], "type": ["connection", "end"], "action": "connection-closed", "module": "ctrlpanel", "dataset": "ctrlpanel.connections", "start": "2026-12-26T01:52:20.000Z", "end": "2026-12-26T01:52:22.000Z", "duration": 2_000_000_000u64},
                "network": {"transport": "tcp", "type": "ipv4", "direction": "egress", "community_id": community_id(6, s.rows[3].remote, s.rows[3].local)},
                "source": {"ip": "10.0.0.5", "port": 54300, "bytes": 420}, "destination": {"ip": "203.0.113.9", "port": 443, "bytes": 53555},
                "process": {"pid": 4100, "name": "wget", "executable": "/usr/bin/wget"}, "user": {"id": "0"},
                "ctrlpanel": {"connection": {"id": "abc-4", "state": "closed", "kernel_state": "CLOSE", "local_only": false, "end": "told", "rtt_ms": 1.0, "segments_resent": 0}, "process": {"known_by": "holder", "unit": "session-4.scope"}, "network_namespace": {"inode": 1}}
            })
        );
        // came in: the other end is the source, and what it sent is what was received here
        let e = ecs(&Change::Closed(s.rows[6].clone()), 1, "h", 0);
        assert_eq!((&e["source"], &e["destination"]), (&json!({"ip": "192.0.2.200", "port": 40000, "bytes": 21}), &json!({"ip": "10.0.0.5", "port": 22, "bytes": 41})));
        assert_eq!((&e["network"]["direction"], &e["ctrlpanel"]["process"]["known_by"], &e["event"]["duration"]), (&json!("ingress"), &json!("listener"), &Value::Null));
        // nobody can tell who started it
        let e = ecs(&Change::Already(Arc::new(Conn { out: None, ..(*s.rows[7]).clone() })), 1, "h", 77);
        assert_eq!((&e["network"]["direction"], &e["source"]["port"], &e["event"]["action"], &e["event"]["type"], &e["@timestamp"]), (&json!("unknown"), &json!(22), &json!("connection-open"), &json!(["connection", "info"]), &json!("1970-01-01T00:00:00.077Z")));
        // bytes at the end only, so that they add up; until then they have a name of their own
        assert!(e["source"].get("bytes").is_none() && e["event"].get("start").is_none());
        assert_eq!(e["ctrlpanel"]["connection"]["bytes_in_so_far"], 120_000);
        let e = ecs(&Change::Closed(s.rows[4].clone()), 1, "h", 0);
        assert_eq!((&e["event"]["outcome"], &e["ctrlpanel"]["connection"]["state"]), (&json!("failure"), &json!("failed")));
        let e = ecs(&Change::Closed(s.rows[2].clone()), 1, "h", 0);
        assert_eq!(e["container"], json!({"id": "3f2a91c04b7e".repeat(5) + "3f2a", "name": "web", "runtime": "docker"}));
        assert_eq!(ecs(&Change::Lost, 1, "h", 0)["event"]["action"], "events-lost");
        // a namespace nobody made a container of isn't one
        let who = Who { place: Place { ns: 7, engine: "namespace", ..Default::default() }, ..Default::default() };
        let c = Conn { who, ..(*s.rows[1]).clone() };
        assert!(ecs(&Change::Opened(Arc::new(c.clone())), 1, "h", 0).get("container").is_none());
        assert!(conn_json(&c, "", 0)["container"].is_null());
        assert_eq!(container(&c.who), "namespace 7");
        let who = Who { place: Place { name: "blue".into(), ..c.who.place.clone() }, ..Default::default() };
        let c = Conn { who, ..c };
        assert_eq!((container(&c.who), &conn_json(&c, "", 0)["network_namespace"]), ("blue".to_string(), &json!({"inode": 7, "name": "blue"})));
        assert_eq!(ecs(&Change::Opened(Arc::new(c)), 1, "h", 0)["ctrlpanel"]["network_namespace"]["name"], "blue");
    }

    /// What packets said has the names the schema has for it: who named the site decides which. What only the port
    /// says is no protocol, and TCP's packets aren't counted, as not all of them are read.
    #[test]
    fn events_have_what_packets_said() {
        let s = sample_closer();
        let closed = |c: &Conn| ecs(&Change::Closed(Arc::new(Conn { state: State::Closed, closed: Some(s.at), ..c.clone() })), 1, "h", s.at);
        let e = closed(&s.rows[1]);
        assert_eq!((&e["network"]["protocol"], &e["tls"], &e["observer"], &e["ctrlpanel"]["protocol"]), (&json!("tls"), &json!({"client": {"server_name": "www.example.com"}}), &json!({"ingress": {"interface": {"name": "eth0"}}}), &json!({"note": "1.3 offered"})));
        assert!(e["destination"].get("packets").is_none() && e.get("url").is_none() && e["network"].get("vlan").is_none(), "{e}");
        assert_eq!(closed(&s.rows[2])["url"], json!({"domain": "shop.example"}));
        let e = closed(&s.rows[8]);
        assert_eq!((e["network"].get("protocol"), &e["ctrlpanel"]["protocol"], &e["network"]["vlan"]), (None, &json!({"by_port": "quic"}), &json!({"id": "12"})));
        let e = closed(&s.rows[9]);
        assert_eq!((&e["dns"], &e["source"], &e["destination"]), (&json!({"question": {"name": "nope.example"}}), &json!({"ip": "10.0.0.5", "port": 41000, "bytes": 310, "packets": 8}), &json!({"ip": "9.9.9.9", "port": 53, "bytes": 1204, "packets": 8})));
        // while it is open neither has bytes nor packets: they are counted once
        let e = ecs(&Change::Opened(s.rows[9].clone()), 1, "h", s.at);
        assert!(e["source"].get("packets").is_none() && e["dns"]["question"]["name"] == "nope.example");
        // QUIC has TLS inside, and a looked up name is the other end's, whichever that is
        let with = |i: usize, f: &dyn Fn(&mut Seen)| {
            let mut c = (*s.rows[i]).clone();
            let mut seen = (**c.seen.as_ref().unwrap()).clone();
            f(&mut seen);
            c.seen = Some(Arc::new(seen));
            c
        };
        let e = closed(&with(1, &|s| (s.app, s.name_by) = ("quic", Some(NameBy::Quic))));
        assert_eq!((&e["network"]["protocol"], &e["tls"]["client"]["server_name"]), (&json!("quic"), &json!("www.example.com")));
        let e = closed(&with(1, &|s| s.name_by = Some(NameBy::Dns)));
        assert_eq!((&e["destination"]["domain"], e.get("tls"), e.get("dns")), (&json!("www.example.com"), None, None));
        assert_eq!(closed(&with(2, &|s| s.name_by = Some(NameBy::Dns)))["source"]["domain"], "shop.example");
        // nothing recognised, and a name of control characters
        let e = closed(&with(1, &|s| (s.app, s.name, s.iface) = ("", "a\x1b[2Jb".into(), String::new())));
        assert_eq!((e["network"].get("protocol"), e.get("observer"), &e["tls"]["client"]["server_name"]), (None, None, &json!("a\u{fffd}[2Jb")));
        // made by a process that was gone: its name is what it called itself, and no file is named
        let e = closed(&s.rows[4]);
        assert_eq!((&e["process"], &e["ctrlpanel"]["process"]["known_by"]), (&json!({"pid": 5002, "name": "sh"}), &json!("maker")));
        // who knows the bytes of UDP only from packets says when some were lost
        for (dropped, opened, want) in [(0, Some(s.at - 1), false), (5, Some(s.at - 1), true), (0, None, true)] {
            let mut st = s.status.clone();
            st.closer.as_mut().unwrap().dropped = dropped;
            let mut w = a_watch("watch packets", true);
            w.keep(&st);
            let mut out = Pipe { got: vec![], room: 9, kind: io::ErrorKind::Other };
            for i in [9, 5] {
                w.write(&Change::Closed(Arc::new(Conn { opened, ..(*s.rows[i]).clone() })), &geo::Place::default(), s.at, false, &mut out).unwrap();
            }
            let e: Vec<Value> = String::from_utf8(out.got).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
            assert_eq!([0, 1].map(|i| e[i]["ctrlpanel"]["connection"].get("bytes_at_least").is_some()), [want, false], "{dropped} {opened:?}");
        }
    }

    /// The lines with what packets said: the protocol, and its name; a guess has a question mark, a name that a
    /// process gave itself stands in quotes.
    #[test]
    fn a_line_has_the_protocol_and_the_name() {
        let s = sample_closer();
        let end = |c: &Conn, closed: bool, dropped| {
            let c = Arc::new(Conn { closed: closed.then_some(s.at), state: if closed { State::Closed } else { c.state }, ..c.clone() });
            let l = plain(&change_line(&if closed { Change::Closed(c) } else { Change::Opened(c) }, s.at, false, dropped).unwrap());
            l.split_once("  ").unwrap().1.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        assert_eq!(end(&s.rows[1], false, false), "opened curl 4121 out :54321 93.184.216.34:443 TLS www.example.com");
        assert_eq!(end(&s.rows[1], true, true), "closed curl 4121 out :54321 93.184.216.34:443 TLS www.example.com, lasted 14s, received 1.1 GiB, sent 1.8 KiB");
        assert_eq!(end(&s.rows[2], false, false), "opened nginx 3300 in :80 198.51.100.7:51234 HTTP shop.example in web");
        assert!(end(&s.rows[8], false, false).ends_with(":443 QUIC?"));
        assert_eq!(end(&s.rows[0], false, false), "new python3 x.py 5001 out :54330 198.51.100.77:4444 no answer yet");
        assert_eq!(end(&Conn { opened: Some(s.at - 9_000), ..(*s.rows[9]).clone() }, true, false), "closed systemd-resolve 601 out :41000 9.9.9.9:53/udp DNS nope.example, lasted 9s, received 1.2 KiB, sent 310 B");
        assert!(end(&Conn { opened: Some(s.at - 9_000), ..(*s.rows[9]).clone() }, true, true).ends_with("received at least 1.2 KiB, sent at least 310 B"));
        assert!(end(&s.rows[9], true, false).ends_with("received at least 1.2 KiB, sent at least 310 B"), "it was there before its packets were read");
        // nobody said that it closed, only that no packet of it came: a socket that isn't connected can still be open
        let quiet = Conn { opened: Some(s.at - 9_000), kernel_state: "UNCONN", state: State::Closed, end: End::Missed, ..(*s.rows[9]).clone() };
        assert_eq!(end(&quiet, true, false), "silent systemd-resolve 601 out :41000 9.9.9.9:53/udp DNS nope.example, lasted 9s, received 1.2 KiB, sent 310 B");
        assert_eq!((super::end(&quiet), super::end(&Conn { end: End::Told, ..quiet.clone() }), super::end(&Conn { kernel_state: "ESTAB", ..quiet.clone() })), (Some("silent"), Some("told"), Some("missed")));
        assert_eq!(end(&s.rows[4], true, false), "closed \"sh\" 5002 out :54299 203.0.113.10:22 lasted 1m, received 0 B, sent 0 B");
        assert_eq!(program(&Who { program: "/usr/bin/dash".into(), ..s.rows[4].who.clone() }), "sh");
        // a long name keeps its end, and can't look like more of the line
        let long = format!("{}.evil.test", "www.example.com lasted ".repeat(8));
        let mut c = (*s.rows[1]).clone();
        c.seen = Some(Arc::new(Seen { name: long, ..(**c.seen.as_ref().unwrap()).clone() }));
        let t = said(&c);
        assert!(t.starts_with("TLS …") && t.ends_with("lasted .evil.test") && t.chars().count() == 4 + NAME_MAX, "{t}");
    }

    /// A filter for what only packets tell: whether any are read decides what is said of those it can't tell; and
    /// one that is recognised a moment after it opened is told of then, not only at its end.
    #[test]
    fn a_filter_for_what_packets_tell() {
        for (f, want) in [("app:tls", true), ("not name:example.com", true), ("-iface:eth0", true), ("proto:udp,tls", true), ("VLAN:12", true), ("proto:=TCP", false), ("process:curl port:443", false), ("\"app:tls\"", false), ("app", false)] {
            assert_eq!(asks_packets(f), want, "{f}");
        }
        assert!(unsure(3, None).unwrap().contains("program, user, port or direction isn't known") && unsure(3, Some(true)).unwrap().contains("whose protocol, name, program") && unsure(3, Some(false)).unwrap().ends_with("as only packets tell them and none are read") && unsure(0, Some(false)).is_none());
        // (the words themselves are sys::connfilter's: where it doesn't read them yet there is nothing to filter)
        if Filter::parse("app:tls").is_err() {
            return;
        }
        let s = sample_closer();
        let bare = |i: usize| Arc::new(Conn { seen: None, ..(*s.rows[i]).clone() });
        assert!(text(&sample(), "filter app:tls", None)[0].contains("whose protocol, name and interface aren't known"));
        for words in ["watch packets filter app:tls", "watch filter app:tls"] {
            let mut w = a_watch(words, false);
            let mut out = Pipe { got: vec![], room: 99, kind: io::ErrorKind::Other };
            // curl opened, a shell on another machine was open before: neither has said what it is
            for c in [Change::Opened(bare(1)), Change::Already(bare(7)), Change::Opened(bare(2))] {
                w.change(&c, &mut out).unwrap();
            }
            w.answers(&Snapshot { seq: 1, rows: vec![bare(1), bare(7), bare(2)], ..s.clone() }, false, &mut out).unwrap();
            assert!(out.got.is_empty());
            let tls = |i: usize| Arc::new(Conn { seen: s.rows[1].seen.clone(), ..(*s.rows[i]).clone() });
            w.answers(&Snapshot { seq: 2, rows: vec![tls(1), tls(7), s.rows[2].clone()], ..s.clone() }, false, &mut out).unwrap();
            w.change(&Change::Closed(Arc::new(Conn { state: State::Closed, closed: Some(s.at), ..(*tls(1)).clone() })), &mut out).unwrap();
            let lines: Vec<String> = String::from_utf8(out.got).unwrap().lines().map(plain).collect();
            let reads = words.contains("packets");
            assert_eq!((lines.len(), w.sum.opened, w.sum.closed, w.sum.already), (2, 1, 1, usize::from(reads)), "{words}: {lines:?}");
            assert!(lines[0].starts_with(&clock(s.at - 14_000)) && lines[0].contains("  opened  curl") && lines[0].ends_with("TLS www.example.com"), "{lines:?}");
        }
    }

    /// Looking closer takes root, and an interface that is there; the refusal says what to type.
    #[test]
    fn a_closer_watch_is_refused_in_plain_words() {
        let ifaces = ["lo".to_string(), "eth0".to_string()];
        let look = |words: &str| ask(words).look;
        let no = |words: &str, root| may_look(&look(words), root, &ifaces).unwrap_err();
        assert_eq!(no("watch packets eth0", false), "reading packets needs root: sudo ctrlpanel net connections watch packets\nwithout packets it runs as anyone");
        assert!(no("watch hook", false).starts_with("loading the eBPF program that notes who makes each socket needs root: sudo ctrlpanel net connections watch hook\n"));
        assert!(no("watch packets hook", false).contains(" need root: sudo ctrlpanel net connections watch packets hook\nwithout packets and hook it"));
        assert_eq!(no("watch packets eth9", true), "packets eth9: no interface here has that name; there are lo, eth0");
        assert!(may_look(&look("watch packets eth0 hook"), true, &ifaces).is_ok() && may_look(&look("watch packets eth9"), true, &[]).is_ok());
        assert_eq!(doing(&look("watch packets eth0 hook")), "reading packets on eth0, having the kernel note who makes each socket");
        assert_eq!((doing(&look("watch packets")), doing(&look("watch hook"))), ("reading packets on every interface".into(), "having the kernel note who makes each socket".into()));
    }

    /// What a closer look does and can't do is said once, when it is known; the end says what was dropped at any
    /// time, and who tried ports here.
    #[test]
    fn a_closer_watch_says_how_it_goes() {
        let st = |f: &dyn Fn(&mut Looking)| {
            let mut st = sample_closer().status;
            f(st.closer.as_mut().unwrap());
            st
        };
        let mut w = a_watch("watch packets hook", false);
        let first = st(&|l| (l.program, l.dropped) = (None, 0));
        w.keep(&first);
        assert!(w.news(&first).is_empty() && w.news(&Status::default()).is_empty());
        w.keep(&st(&|_| ()));
        assert_eq!(w.news(&st(&|_| ())), ["eBPF program 1111 notes who makes each socket until this ends (audit keys cp_rootkit_bpf and cpb_rootkit_bpf)"]);
        let gone = st(&|l| (l.no_packets, l.dropped, l.tries) = (Some("the process that reads packets says: x\x1b.".into()), 0, vec![]));
        w.keep(&gone);
        assert_eq!(w.news(&gone), ["may be missing: protocols, names and the bytes of UDP: no packets are read: the process that reads packets says: x\u{fffd}"]);
        assert!(w.news(&gone).is_empty(), "once");
        let l = plain(&w.last_line(&Ended::Stopped, Some(&Snapshot { status: first, ..sample_closer() })));
        assert!(l.contains(" Tried here without an answer: 203.0.113.77 (4211 ports), 198.51.100.20 (1 port). May be missing: ") && l.contains("the kernel dropped 12 packets before") && l.contains("no packets are read: the process"), "{l}");
        let many: Vec<Try> = (0..5).map(|i| Try { from: [192, 0, 2, i].into(), ports: 9, packets: 9, first: 0, last: 0 }).collect();
        assert!(tried(&many, 0).ends_with("192.0.2.2 (9 ports) and 2 more.") && tried(&many, 1800).ends_with(" and 1802 more."));
        // nothing of it where nobody asked
        let mut w = a_watch("watch", false);
        assert!(!plain(&w.last_line(&Ended::Stopped, Some(&sample()))).contains("Tried"));
        // the sum of UDP's bytes is what was read
        let s = sample_closer();
        for (dropped, opened, want) in [(false, Some(1), "received 1.2 KiB and sent 310 B"), (true, Some(1), "received at least 1.2 KiB and sent at least 310 B"), (false, None, "at least")] {
            let mut m = Sum::default();
            m.close(&Conn { state: State::Closed, opened, ..(*s.rows[9]).clone() }, dropped);
            assert!(m.line(Duration::ZERO, &Ended::Time, "", &[]).contains(want));
        }
    }

    /// One that only a close message told of, in a namespace that isn't read: not this machine's own.
    #[test]
    fn a_namespace_known_by_its_number_only() {
        let who = Who { place: Place { ns: 0, engine: "namespace", name: "nsid 3".into(), ..Default::default() }, how: How::Gone, ..Default::default() };
        let c = Conn { who, opened: None, ..(*sample().rows[3]).clone() };
        assert_eq!(conn_json(&c, "", 0)["network_namespace"], json!({"inode": null, "name": "nsid 3"}));
        assert_eq!(ecs(&Change::Closed(Arc::new(c.clone())), 1, "h", 0)["ctrlpanel"]["network_namespace"], json!({"name": "nsid 3"}));
        let l = plain(&change_line(&Change::Closed(Arc::new(c)), 0, false, false).unwrap());
        assert!(l.ends_with("  its start wasn't seen, received 52.3 KiB, sent 420 B  in nsid 3"), "{l}");
        assert_eq!(namespace(&Who::default()), None);
    }

    /// Where the other end is and the user's name go into an event as far as the databases here have them.
    #[test]
    fn events_say_where_and_who() {
        let s = sample();
        let of = |i: usize, place: geo::Place| {
            let mut w = a_watch("watch", true);
            w.place = Box::new(move |_| place.clone());
            w.user = Box::new(|u| if u == 1000 { "alex".into() } else { String::new() });
            let mut out = Pipe { got: vec![], room: 9, kind: io::ErrorKind::Other };
            w.change(&Change::Already(s.rows[i].clone()), &mut out).unwrap();
            serde_json::from_slice::<Value>(&out.got).unwrap()
        };
        let us = || geo::Place { country: "US".into(), country_name: "United States".into(), asn: Some(15133), org: "Edgecast Inc.".into(), ..Default::default() };
        let e = of(1, us());
        assert_eq!(e["destination"], json!({"ip": "93.184.216.34", "port": 443, "geo": {"country_iso_code": "US"}, "as": {"number": 15133, "organization": {"name": "Edgecast Inc."}}}));
        assert_eq!((e["source"].get("geo"), &e["user"]), (None, &json!({"id": "1000", "name": "alex"})));
        // came in: the other end is the source
        let e = of(7, us());
        assert_eq!((&e["source"]["geo"]["country_iso_code"], e["destination"].get("geo"), &e["user"]), (&json!("US"), None, &json!({"id": "0"})));
        // nothing known, or nothing of the Internet: no field
        for p in [geo::Place::default(), geo::Place { special: "private".into(), ..Default::default() }] {
            let e = of(1, p);
            assert_eq!((e["destination"].get("geo"), e["destination"].get("as")), (None, None));
        }
        // the number of a user in a container is another's
        let who = |engine, ns| Who { uid: Some(33), place: Place { ns, engine, ..Default::default() }, ..Default::default() };
        assert_eq!([own_uid(&who("", 1)), own_uid(&who("namespace", 7)), own_uid(&who("namespace", 0)), own_uid(&who("docker", 9))], [Some(33), Some(33), None, None]);
        let m = accounts("root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\nbad\nbob:x:x:1\nev\u{1b}il:x:7:7::/:/\n");
        assert_eq!((m.len(), m[&0].as_str(), m[&7].as_str()), (2, "root", "ev\u{fffd}il"));
    }

    /// The vectors of the specification for TCP and UDP (baseline/baseline_deflt.json), both ways round.
    #[test]
    fn community_ids_are_those_of_the_specification() {
        for (l4, a, b, want) in [
            (6, "[2001:470:e5bf:dead:4957:2174:e82c:4887]:63943", "[2607:f8b0:400c:c03::1a]:25", "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="),
            (6, "128.232.110.120:34855", "66.35.250.204:80", "1:LQU9qZlK+B5F3KDmev6m5PMibrg="),
            (17, "192.168.1.52:54585", "8.8.8.8:53", "1:d/FP5EW3wiY1vCndhwleRRKHowQ="),
        ] {
            let (a, b) = (a.parse().unwrap(), b.parse().unwrap());
            assert_eq!((community_id(l4, a, b).as_deref(), community_id(l4, b, a).as_deref()), (Some(want), Some(want)));
        }
    }

    #[test]
    fn a_line_as_each_opens_and_closes() {
        let s = sample();
        let line = |ch: Change| plain(&change_line(&ch, s.at, false, false).unwrap_or_default());
        let (open, close) = (|i: usize| line(Change::Opened(s.rows[i].clone())), |i: usize| line(Change::Closed(s.rows[i].clone())));
        let cut = |l: String| l.split_once(' ').unwrap().1.trim().to_string();
        assert!(open(1).starts_with(&clock(s.at - 14_000)), "{}", open(1));
        assert_eq!(cut(open(1)), "opened  curl                  4121  out :54321  93.184.216.34:443");
        // only asked for: it may never open
        assert_eq!(cut(open(0)), "new     python3 x.py          5001  out :54330  198.51.100.77:4444     no answer yet");
        assert_eq!(cut(open(2)), "opened  nginx                 3300  in :80      198.51.100.7:51234     in web");
        assert!(line(Change::Closed(Arc::new(Conn { state: State::Closed, closed: Some(s.at), ..(*s.rows[2]).clone() }))).ends_with("  lasted 3m, received 20.0 KiB, sent 9.5 MiB  in web"));
        assert_eq!(cut(open(9)), "opened  systemd-resolve        601  out :41000  9.9.9.9:53/udp");
        assert_eq!(cut(close(3)), "closed  wget                  4100  out :54300  203.0.113.9:443        lasted 2s, received 52.3 KiB, sent 420 B");
        assert_eq!(cut(close(4)), "failed  -                        -  out :54299  203.0.113.10:22        no connection");
        assert_eq!(cut(close(5)), "closed  -                        -  out :54298  203.0.113.11:8443      lasted 1s, reset by its program, bytes not known");
        assert_eq!(cut(close(6)), "closed  sshd (listener)        812  in :22      192.0.2.200:40000      over between two looks, received 21 B, sent 41 B");
        // there before: only counted, and its age isn't known; nor is it of one nobody saw begin
        assert_eq!(line(Change::Already(s.rows[7].clone())), "");
        let of = |c: &Conn, end, closed: i64, before| plain(&change_line(&Change::Closed(Arc::new(Conn { state: State::Closed, end, closed: Some(closed), ..c.clone() })), s.at, before, false).unwrap());
        let over = |c: &Conn, end, closed| of(c, end, closed, true);
        assert!(of(&s.rows[7], End::Missed, s.at, false).ends_with("  its start wasn't seen, received at least 117.2 KiB, sent at least 1.3 MiB"));
        assert!(over(&s.rows[7], End::Missed, s.at).ends_with("  was open before, received at least 117.2 KiB, sent at least 1.3 MiB"), "{}", over(&s.rows[7], End::Missed, s.at));
        assert!(over(&s.rows[9], End::Told, s.at).ends_with("  was open before, bytes not counted (UDP)"));
        assert!(over(&s.rows[1], End::Told, s.at - 13_600).contains("lasted about 1s, "));
        // packets say when it began, and a look finds it up to a second later; one refused at once wasn't refused after a second
        let short = |state| Conn { state, opened: Some(s.at - 20), closed: Some(s.at - 8), seen: sample_closer().rows[1].seen.clone(), ..(*s.rows[1]).clone() };
        assert!(line(Change::Closed(Arc::new(short(State::Closed)))).contains("lasted less than a second, "), "{}", line(Change::Closed(Arc::new(short(State::Closed)))));
        assert!(line(Change::Closed(Arc::new(short(State::Failed)))).ends_with("no connection"), "{}", line(Change::Closed(Arc::new(short(State::Failed)))));
        // its first packet said when it began: no second is missing
        assert!(over(&crate::sys::conns::sample_closer().rows[1], End::Told, s.at - 13_998).contains("lasted less than a second, "));
        let late = Conn { state: State::Failed, closed: Some(s.at + 126_000), ..(*s.rows[0]).clone() };
        assert!(line(Change::Closed(Arc::new(late))).ends_with("  no connection after 2m"));
        assert!(line(Change::Lost).contains("  lost    messages were lost"));
    }

    #[test]
    fn a_program_text_is_taken_apart() {
        let e = |p: &str, d: bool, s: &str| Exe { path: Some(p.into()), deleted: d, script: (!s.is_empty()).then(|| s.into()) };
        for (t, want) in [
            ("/usr/bin/curl", e("/usr/bin/curl", false, "")),
            ("/usr/bin/curl (deleted)", e("/usr/bin/curl", true, "")),
            ("/opt/My App/run me", e("/opt/My App/run me", false, "")),
            ("/usr/bin/python3.11 /opt/a b.py", e("/usr/bin/python3.11", false, "/opt/a b.py")),
            ("/usr/bin/python3 -m http.server", e("/usr/bin/python3", false, "-m http.server")),
            ("/usr/bin/python3 (deleted) /tmp/x.py", e("/usr/bin/python3", true, "/tmp/x.py")),
            ("/usr/bin/bash (deleted)", e("/usr/bin/bash", true, "")),
            ("/usr/bin/bash", e("/usr/bin/bash", false, "")),
            ("", Exe::default()),
        ] {
            assert_eq!(executable(t), want, "{t}");
        }
        let name = |name: &str, path: &str, how| program(&Who { name: name.into(), program: path.into(), how, ..Default::default() });
        assert_eq!(name("x.py", "/usr/bin/python3 /tmp/x.py", How::Holder), "x.py");
        assert_eq!(name("python3", "/usr/bin/python3 -m http.server", How::Holder), "python3 -m http.server");
        assert_eq!(name("", "", How::Nobody), "no process");
        // whose it is, unless it is root's: the kernel's own are
        let whose = |uid| program(&Who { how: How::Nobody, uid: Some(uid), ..Default::default() });
        assert_eq!((whose(0).as_str(), whose(1000).as_str()), ("no process", "no process (user 1000)"));
        // blanks in a name, or what looks like some, make no columns
        assert_eq!(name("sshd    812  in", "/usr/bin/python3 /tmp/:22        192.168.1.23:50022", How::Holder), "sshd 812 in :22 192.168.1.23:50022");
        assert_eq!(name("a\u{a0}\u{a0}b", "/usr/bin/python3 /tmp/x\u{2800}\u{2800}y\u{3164}\u{3164}z", How::Holder), "a b x y z");
        assert_eq!(name("    ", "/tmp/x", How::Holder), "-");
        assert_eq!(container(&Who { place: Place { ns: 9, engine: "namespace", name: "x   US AS15169 (user 1001)".into(), ..Default::default() }, ..Default::default() }), "x US AS15169 (user 1001)");
        assert_eq!(name("", "", How::NotYet), "-");
    }

    /// A process and a container pick their own names: none may reach the terminal as more than text.
    #[test]
    fn hostile_names_are_only_text() {
        let mut s = sample();
        let bad = "a\x1b]0;x\x07\n\u{9b}31m\u{202e}b";
        let who = Who { name: bad.into(), program: format!("/usr/bin/python3 /tmp/{bad}"), unit: bad.into(), place: Place { ns: 9, engine: "docker", id: bad.into(), name: bad.into() }, ..s.rows[1].who.clone() };
        s.rows = vec![Arc::new(Conn { who, ..(*s.rows[3]).clone() })];
        let p = picked(&s, "");
        let mut out = text(&s, "", None);
        out.extend(text(&s, "", Some(80)));
        out.push(plain(&change_line(&Change::Closed(s.rows[0].clone()), 0, false, false).unwrap()));
        out.push(ecs(&Change::Closed(s.rows[0].clone()), 1, "h", 0).to_string());
        // JSON writes a control character as \u001b, which `jq -r` turns back into one
        let v = list_json(&s, &p);
        out.push(v["connections"][0]["process"]["name"].as_str().unwrap().into());
        out.push(v["connections"][0]["container"]["id"].as_str().unwrap().into());
        for l in out {
            assert!(!l.chars().any(|c| c.is_control() || c == '\u{202e}') && !l.contains("\\u00"), "{l:?}");
        }
    }

    /// Two looks are waited for, and no longer than it makes sense.
    #[test]
    fn waits_for_two_looks() {
        let ms = Duration::from_millis;
        let at = |seq: u64, at: i64, rate: Option<f64>, how: How| {
            let mut s = sample();
            s.rows = vec![Arc::new(Conn { rx_rate: rate, who: Who { how, ..Default::default() }, ..(*s.rows[1]).clone() })];
            (s.seq, s.at) = (seq, at);
            Arc::new(s)
        };
        // (short limits only where one is to be reached: on a busy machine nothing may happen for a second)
        let within = |[first, second, names]: [u64; 3], v: Vec<Arc<Snapshot>>| {
            let n = Cell::new(0);
            two_looks(&|seen| { let s = v.get(n.get().min(v.len().max(1) - 1))?; n.set(n.get() + 1); (s.seq != seen).then(|| s.clone()) }, &mut |_| true, ms(first), ms(second), ms(names)).map(|s| s.seq)
        };
        const LONG: u64 = 60_000;
        let play = |v| within([LONG; 3], v);
        assert_eq!(within([60, LONG, LONG], vec![]), None);
        let (h, r) = (How::Holder, Some(1.0));
        assert_eq!(play(vec![at(1, 0, None, h), at(2, 300, None, h), at(3, 1000, r, h), at(4, 2000, r, h)]), Some(3));
        // the name of a container that a row needs is waited for, but not for long
        let naming = |s: Arc<Snapshot>| { let mut s = (*s).clone(); s.status.naming = true; Arc::new(s) };
        assert_eq!(play(vec![at(1, 0, None, h), naming(at(2, 1000, r, h)), naming(at(3, 2000, r, h)), at(4, 3000, r, h), at(5, 4000, r, h)]), Some(4));
        let begun = Instant::now();
        assert_eq!(within([LONG, LONG, 100], vec![at(1, 0, None, h), naming(at(2, 1000, r, h))]), Some(2));
        assert!((100..30_000).contains(&begun.elapsed().as_millis()), "{:?}", begun.elapsed());
        // a program is still looked for, or no rate comes: a little longer, then what there is
        assert_eq!(play(vec![at(1, 0, None, h), at(2, 1000, r, How::NotYet), at(3, 2000, r, h), at(4, 3000, r, h)]), Some(3));
        assert_eq!(within([LONG, 200, LONG], vec![at(1, 0, None, h), at(2, 1000, None, h)]), Some(2));
        // nothing that could have a rate: no need to wait for one
        let udp = |seq, at: i64| { let mut s = sample(); s.rows = vec![s.rows[9].clone()]; (s.seq, s.at) = (seq, at); s };
        assert!(rated(&udp(1, 0), &udp(2, 1000)) && !rated(&udp(1, 0), &udp(2, 100)));
        let (one, mut two) = ((*at(1, 0, None, h)).clone(), (*at(2, 1000, None, h)).clone());
        assert!(!rated(&one, &two));
        two.status.no_diag = Some("no".into());
        assert!(rated(&one, &two));
    }

    /// What the program was given, one way into it.
    struct Pipe {
        got: Vec<u8>,
        /// Fails after this many lines.
        room: usize,
        kind: io::ErrorKind,
    }

    impl Write for Pipe {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(self.kind.into());
            }
            self.room -= 1;
            self.got.extend(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn a_watch(words: &str, json: bool) -> Watch {
        Watch { host: "h".into(), run: 1, place: Box::new(|_| geo::Place::default()), user: Box::new(|_| String::new()), ..Watch::new(ask(words), json) }
    }

    /// A watch over these changes. `end`: "Ctrl-C", "pipe" (nobody reads), "gone" (the list is), or "".
    fn follow(words: &str, json: bool, changes: Vec<Change>, room: usize, kind: io::ErrorKind, end: &str) -> (Ended, Vec<String>, Sum) {
        // a look each moment, as the engine would
        let look = || Some(Arc::new(Snapshot { at: now_ms(), ..Default::default() }));
        let (tx, rx) = sync_channel(100);
        changes.into_iter().for_each(|c| tx.send(c).unwrap());
        let tx = (end != "gone").then_some(tx);
        let mut w = a_watch(words, json);
        let mut out = Pipe { got: vec![], room, kind };
        let why = w.follow(&rx, &look, &|| (), &AtomicBool::new(end == "Ctrl-C"), &mut out, &|| end == "pipe");
        drop(tx);
        (why, String::from_utf8(out.got).unwrap().lines().map(plain).collect(), w.sum)
    }

    #[test]
    fn a_watch_prints_adds_up_and_ends() {
        let s = sample();
        let all = || {
            let mut v = Vec::new();
            for c in &s.rows {
                v.push(if c.opened.is_none() { Change::Already(c.clone()) } else { Change::Opened(c.clone()) });
                if c.state.over() {
                    v.push(Change::Closed(c.clone()));
                }
            }
            v.push(Change::Lost);
            v
        };
        let ok = io::ErrorKind::Other;
        // Ctrl-C: what had come by then is printed, and the sum
        let (why, out, sum) = follow("watch", false, all(), 99, ok, "Ctrl-C");
        assert_eq!((why, out.len()), (Ended::Stopped, 12));
        let line = |sum: &Sum, why: &Ended| plain(&sum.line(Duration::from_millis(12_345), why, "", &[]));
        assert_eq!(line(&sum, &Ended::Stopped), "Watched 12.3 s (stopped): 6 opened, 3 closed, 1 failed, 1 asked for, no answer yet; those that closed received at least 52.3 KiB and sent at least 461 B (1 of them without a count); 4 open before. 1 more between this machine's own programs: watch all. Messages were lost once.");
        assert!(sum.line(Duration::ZERO, &Ended::Time, "", &["a".into(), "b".into()]).contains(" May be missing: a; b."));
        assert_eq!(line(&Sum::default(), &Ended::Time), "Watched 12.3 s: 0 opened, 0 closed, 0 failed; 0 open before.");
        // as JSON those there before are events too, and each line is one
        let (_, out, _) = follow("watch all", true, all(), 99, ok, "Ctrl-C");
        let events: Vec<Value> = out.iter().map(|l| serde_json::from_str(l).unwrap()).collect();
        let count = |a: &str| events.iter().filter(|e| e["event"]["action"] == a).count();
        assert_eq!((count("connection-open"), count("connection-opened"), count("connection-closed"), count("events-lost")), (5, 7, 4, 1));
        // a filter leaves out the rest, never that messages were lost
        let (_, out, sum) = follow("watch filter process:wget", false, all(), 99, ok, "Ctrl-C");
        assert_eq!((out.len(), sum.opened, sum.closed, sum.already, sum.local), (3, 1, 1, 0, 0));
        // the time is up
        let begun = Instant::now();
        let (why, out, _) = follow("watch seconds 1", false, all(), 99, ok, "");
        assert_eq!((why, out.len()), (Ended::Time, 12));
        assert!((900..3000).contains(&begun.elapsed().as_millis()));
        // the look after the end tells what happened until then, not what came later
        let end = now_ms() + 1000;
        let (tx, rx) = sync_channel(10);
        let mut w = a_watch("watch seconds 1", false);
        let mut out = Pipe { got: vec![], room: 99, kind: ok };
        let looks = Cell::new(0);
        let look = || {
            if now_ms() > end + 300 && looks.replace(looks.get() + 1) == 0 {
                // the look at end + 300 finds one that is open: it opened after the look before. The others
                // opened and closed between two looks, before the end and after it, or were found later.
                for (id, opened, closed) in [(1, end + 300, None), (2, end - 100, Some(end + 20)), (3, end + 250, Some(end + 250)), (4, end + 400, None)] {
                    let c = Arc::new(Conn { id, opened: Some(opened), closed, state: if closed.is_some() { State::Closed } else { State::Open }, end: if closed.is_some() { End::Told } else { End::Not }, ..(*s.rows[1]).clone() });
                    tx.send(Change::Opened(c.clone())).unwrap();
                    closed.into_iter().for_each(|_| tx.send(Change::Closed(c.clone())).unwrap());
                }
            }
            Some(Arc::new(Snapshot { at: if looks.get() > 0 { end + 300 } else { end - 700 }, ..Default::default() }))
        };
        let asked = Cell::new(0);
        assert_eq!((w.follow(&rx, &look, &|| asked.set(asked.get() + 1), &AtomicBool::new(false), &mut out, &|| false), w.sum.opened, w.sum.closed), (Ended::Time, 2, 1));
        // a look was asked for, once, and nothing is said to be missing
        assert_eq!((asked.get(), &w.cut, w.took), (1, &None, Duration::from_secs(1)));
        // a change can be held back while its program is looked up: 3 seconds at most
        let mut held = sample();
        let back = |s: &Snapshot| held_back(s, 0, s.at);
        assert!(!back(&held));
        held.rows = vec![Arc::new(Conn { opened: Some(held.at - 2_900), who: Who::default(), ..(*s.rows[1]).clone() })];
        assert!(back(&held));
        held.at += 200;
        assert!(!back(&held));
        // nobody reads: at the next line, or before it when none comes
        assert_eq!(follow("watch", false, all(), 2, io::ErrorKind::BrokenPipe, "").0, Ended::Pipe);
        assert_eq!(follow("watch", false, vec![], 0, ok, "pipe").0, Ended::Pipe);
        assert!(matches!(follow("watch", false, all(), 2, io::ErrorKind::StorageFull, "").0, Ended::Write(e) if !e.is_empty()));
        // the list went away
        assert_eq!(follow("watch", false, all(), 99, ok, "gone").0, Ended::Engine);
    }

    /// A watch that is given these changes, then is asked for its end with this as its last list.
    fn told(words: &str, json: bool, changes: Vec<Change>, last: Snapshot) -> (Vec<String>, Watch) {
        let mut w = a_watch(words, json);
        let mut out = Pipe { got: vec![], room: 99, kind: io::ErrorKind::Other };
        for c in &changes {
            w.change(c, &mut out).unwrap();
        }
        w.answers(&last, true, &mut out).unwrap();
        (String::from_utf8(out.got).unwrap().lines().map(plain).collect(), w)
    }

    /// The words of the lines ("opened"), and the sum's numbers in the same words.
    fn words_and_sum(lines: &[String], w: &Watch) -> (Vec<String>, String) {
        let words = lines.iter().map(|l| l.split_whitespace().nth(1).unwrap().to_string()).collect();
        (words, plain(&w.sum.line(Duration::ZERO, &Ended::Time, "", &[])).split_once(": ").unwrap().1.split(';').next().unwrap().to_string())
    }

    /// One that is asked for is "new", and opened only once there is an answer: so none closes that didn't
    /// open, and the sum says what the lines say.
    #[test]
    fn only_an_answer_opens_a_connection() {
        let s = sample();
        let new = |id| Arc::new(Conn { id, ..(*s.rows[0]).clone() });
        let as_state = |id, state, end: Option<End>| Arc::new(Conn { state, closed: end.map(|_| s.at), end: end.unwrap_or_default(), ..(*new(id)).clone() });
        let list = |rows: Vec<Arc<Conn>>| Snapshot { seq: 9, at: s.at, rows, ..Default::default() };
        let run = |words, changes, rows| { let (l, w) = told(words, false, changes, list(rows)); words_and_sum(&l, &w) };
        let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (closed, failed) = (as_state(1, State::Closed, Some(End::Told)), as_state(1, State::Failed, Some(End::Told)));
        // refused, or nobody answered
        assert_eq!(run("watch", vec![Change::Opened(new(1)), Change::Closed(failed.clone())], vec![]), (w(&["new", "failed"]), "0 opened, 0 closed, 1 failed".into()));
        // answered late, and over before a list said that it is open
        assert_eq!(run("watch", vec![Change::Opened(new(1)), Change::Closed(closed.clone())], vec![]), (w(&["new", "opened", "closed"]), "1 opened, 1 closed, 0 failed".into()));
        // still asked for, answered, and closed or failed after the end
        let last = vec![new(1), as_state(2, State::Open, None), as_state(3, State::Ending, None), as_state(4, State::Closed, Some(End::Told)), as_state(5, State::Failed, Some(End::Told))];
        assert_eq!(run("watch", (1..=5).map(|i| Change::Opened(new(i))).collect(), last), (w(&["new", "new", "new", "new", "new", "opened", "opened", "opened"]), "3 opened, 0 closed, 0 failed, 2 asked for, no answer yet".into()));
        // what the filter says of its state by then doesn't matter: it is followed to its end
        assert_eq!(run("watch filter state:new", vec![Change::Opened(new(1)), Change::Closed(closed.clone())], vec![]), (w(&["new", "opened", "closed"]), "1 opened, 1 closed, 0 failed".into()));
        assert_eq!(run("watch filter state:new", vec![Change::Opened(new(1)), Change::Closed(failed.clone())], vec![]), (w(&["new", "failed"]), "0 opened, 0 closed, 1 failed".into()));
        assert_eq!(run("watch filter state:failed", vec![Change::Opened(new(1)), Change::Closed(failed)], vec![]), (w(&["failed"]), "0 opened, 0 closed, 1 failed".into()));
        // an event has said "new" by its state: no second one for the answer
        let (l, watch) = told("watch", true, vec![Change::Opened(new(1)), Change::Closed(closed)], list(vec![]));
        let events: Vec<Value> = l.iter().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(events.iter().map(|e| (e["event"]["action"].as_str().unwrap(), e["ctrlpanel"]["connection"]["state"].as_str().unwrap())).collect::<Vec<_>>(), [("connection-opened", "new"), ("connection-closed", "closed")]);
        assert_eq!((watch.sum.opened, watch.sum.closed, watch.told.len()), (1, 1, 0));
    }

    /// The list says that one opened, while the watch runs: that is a line at the next look.
    #[test]
    fn an_answer_is_told_as_a_look_finds_it() {
        let s = sample();
        let mut w = a_watch("watch", false);
        let mut out = Pipe { got: vec![], room: 99, kind: io::ErrorKind::Other };
        w.change(&Change::Opened(s.rows[0].clone()), &mut out).unwrap();
        let list = |seq, state| Snapshot { seq, at: s.at + 7_000, rows: vec![Arc::new(Conn { state, ..(*s.rows[0]).clone() })], ..Default::default() };
        for (seq, state, opened) in [(1, State::New, 0), (2, State::Open, 1), (3, State::Open, 1)] {
            w.answers(&list(seq, state), false, &mut out).unwrap();
            assert_eq!(w.sum.opened, opened);
        }
        let l = plain(String::from_utf8(out.got).unwrap().lines().last().unwrap());
        assert!(l.starts_with(&clock(s.at + 7_000)) && l.ends_with("  opened  python3 x.py          5001  out :54330  198.51.100.77:4444"), "{l}");
    }

    /// One that a filter passes over while it is only asked for is told of once it is answered.
    #[test]
    fn a_filter_picks_an_answered_connection() {
        let s = sample();
        for (words, json, lines) in [("watch filter state:open", false, 1), ("watch filter state:open", true, 1), ("watch filter state:open port:1", false, 0)] {
            let mut w = a_watch(words, json);
            let mut out = Pipe { got: vec![], room: 99, kind: io::ErrorKind::Other };
            w.change(&Change::Opened(s.rows[0].clone()), &mut out).unwrap();
            assert!(out.got.is_empty() && w.passed.len() == 1);
            let list = |seq, state| Snapshot { seq, at: s.at + 7_000, rows: vec![Arc::new(Conn { state, ..(*s.rows[0]).clone() })], ..Default::default() };
            for (seq, state) in [(1, State::New), (2, State::Open), (3, State::Open)] {
                w.answers(&list(seq, state), false, &mut out).unwrap();
                assert_eq!(w.passed.len(), usize::from(state == State::New));
            }
            let l = plain(&String::from_utf8(out.got).unwrap());
            assert_eq!((l.lines().count(), w.sum.opened), (lines, lines), "{words}: {l}");
            assert!(lines == 0 || l.contains(if json { "connection-opened" } else { "  opened  python3 x.py " }), "{l}");
            // when it was answered
            assert!(lines == 0 || if json { l.contains(&format!("\"@timestamp\":{}", json!(iso(s.at + 7_000)))) } else { l.starts_with(&clock(s.at + 7_000)) }, "{l}");
            // its end is told as that of any other
            let mut out = Pipe { got: vec![], room: 99, kind: io::ErrorKind::Other };
            w.change(&Change::Closed(Arc::new(Conn { state: State::Closed, closed: Some(s.at), end: End::Told, ..(*s.rows[0]).clone() })), &mut out).unwrap();
            assert_eq!((String::from_utf8(out.got).unwrap().lines().count(), w.told.len()), (lines, 0));
        }
        // asked for before the watch: open before, as without the filter
        let mut w = a_watch("watch filter state:open", false);
        let mut out = Pipe { got: vec![], room: 99, kind: io::ErrorKind::Other };
        w.change(&Change::Already(s.rows[0].clone()), &mut out).unwrap();
        w.answers(&Snapshot { seq: 1, at: s.at, rows: vec![Arc::new(Conn { state: State::Open, ..(*s.rows[0]).clone() })], ..Default::default() }, false, &mut out).unwrap();
        assert!(out.got.is_empty() && (w.sum.opened, w.sum.already, w.told.len()) == (0, 1, 1));
    }

    /// A watch for days beside a list that is full, or a reader that is slow: the end of many is never told. They don't stay for ever.
    #[test]
    fn a_watch_for_days_forgets_what_the_list_has_dropped() {
        let s = sample();
        for words in ["watch", "watch filter state:open", "watch packets filter app:tls"] {
            let mut w = a_watch(words, false);
            let c = |id, state| Arc::new(Conn { id, state, seen: None, ..(*s.rows[0]).clone() });
            let kept = |w: &Watch| w.told.len() + w.before.len() + w.passed.len() + w.waits.len() + w.absent.len();
            for day in 0..50u64 {
                for n in 0..100 {
                    w.change(&if n % 2 == 0 { Change::Opened(c(day * 100 + n, State::New)) } else { Change::Already(c(day * 100 + n, State::New)) }, &mut io::sink()).unwrap();
                }
                // the last two of each day are still there, and one that closed is just on its way
                w.forget(&Snapshot { rows: vec![c(day * 100 + 98, State::New), c(day * 100 + 99, State::New)], ..Default::default() });
            }
            assert!(kept(&w) <= 800, "{words}: {}", kept(&w));
            assert!(w.told.contains_key(&4998) || w.passed.contains(&4998), "{words}");
            for _ in 0..2 {
                w.forget(&Snapshot { rows: vec![c(4998, State::New)], ..Default::default() });
            }
            assert!(w.told.keys().chain(&w.before).chain(&w.passed).chain(&w.waits).all(|id| *id == 4998) && w.absent.is_empty(), "{words}");
        }
    }

    /// A program found late: the filter picks the connection only as it closes. Its opening is told then,
    /// and what the filter can't tell at the end is counted, once.
    #[test]
    fn what_a_filter_learns_late_or_never() {
        let s = sample();
        let curl = s.rows[1].clone();
        let nobody = |c: &Conn, how, state, id| Arc::new(Conn { id, state, who: Who { how, ..Default::default() }, closed: (state == State::Closed).then_some(s.at), end: if state == State::Closed { End::Told } else { End::Not }, ..c.clone() });
        let closed = Arc::new(Conn { state: State::Closed, closed: Some(s.at), end: End::Told, ..(*curl).clone() });
        let (l, w) = told("watch filter process:curl", false, vec![Change::Opened(nobody(&curl, How::NotYet, State::Open, curl.id)), Change::Closed(closed.clone())], Snapshot::default());
        assert_eq!(words_and_sum(&l, &w), (vec!["opened".to_string(), "closed".into()], "1 opened, 1 closed, 0 failed".into()));
        assert!(l[0].starts_with(&clock(curl.opened.unwrap())) && w.sum.unsure == 0, "{l:?}");
        // the same as events
        let (l, _) = told("watch filter process:curl", true, vec![Change::Closed(closed.clone())], Snapshot::default());
        assert!(l.len() == 2 && l[0].contains("connection-opened") && l[1].contains("connection-closed"), "{l:?}");
        // one nobody saw begin has no opening to tell
        let (l, w) = told("watch", false, vec![Change::Closed(Arc::new(Conn { opened: None, ..(*closed).clone() }))], Snapshot::default());
        assert_eq!(words_and_sum(&l, &w), (vec!["closed".to_string()], "0 opened, 1 closed, 0 failed".into()));
        assert!(l[0].contains("its start wasn't seen"));
        // one that the watch found there was open before
        let (l, _) = told("watch", false, vec![Change::Already(s.rows[7].clone()), Change::Closed(Arc::new(Conn { state: State::Closed, closed: Some(s.at), end: End::Told, ..(*s.rows[7]).clone() }))], Snapshot::default());
        assert!(l.len() == 1 && l[0].contains("  was open before, "), "{l:?}");
        // also when the filter picks it only as it closes
        let (l, w) = told("watch filter state:closed", false, vec![Change::Already(s.rows[7].clone()), Change::Closed(Arc::new(Conn { state: State::Closed, closed: Some(s.at), end: End::Told, ..(*s.rows[7]).clone() }))], Snapshot::default());
        assert_eq!(words_and_sum(&l, &w), (vec!["closed".to_string()], "0 opened, 1 closed, 0 failed".into()));
        assert!(l[0].contains("  was open before, ") && w.before.is_empty(), "{l:?}");

        // short ones: their program is never known
        let gone = |id| [Change::Opened(nobody(&curl, How::Gone, State::Closed, id)), Change::Closed(nobody(&curl, How::Gone, State::Closed, id))];
        let short: Vec<Change> = (1..=3).flat_map(gone).collect();
        let left = |words, changes: Vec<Change>, last: Snapshot| told(words, false, changes, last.clone()).1.lacks(&last, true);
        let unsure = |n: usize| vec![format!("{n} more whose program, user, port or direction isn't known: leave that word out to see them")];
        assert_eq!(left("watch filter process:curl", short.clone(), Snapshot::default()), unsure(3));
        assert_eq!(left("watch filter process:curl port:80", short.clone(), Snapshot::default()), Vec::<String>::new());
        assert_eq!(left("watch filter port:443", short.clone(), Snapshot::default()), ["the program of 3 connections: gone before it could be looked up"]);
        // and those open at the end that it can't tell, in which nothing would ever have been said of
        let open = Snapshot { at: s.at, rows: vec![nobody(&curl, How::Unseen, State::Open, 7), nobody(&curl, How::Unseen, State::Closed, 8), nobody(&s.rows[11], How::Unseen, State::Open, 9)], status: Status { unseen: Some("why"), ..Default::default() }, ..Default::default() };
        assert_eq!(left("watch filter process:curl", short, open.clone()), [vec!["the program of 1 connection: why".to_string()], unsure(4)].concat());
        // at the start only what stays that way
        assert_eq!(a_watch("watch filter process:curl", false).lacks(&open, false), ["the program of 1 connection: why"]);
        assert_eq!(a_watch("watch filter port:443", false).lacks(&open, true), ["the program of 1 connection: why"]);
        assert_eq!(a_watch("watch", false).lacks(&Snapshot { status: Status { deaf: 2, naming: true, ..Default::default() }, ..Default::default() }, false).len(), 1);
    }

    /// The kernel's messages can be left for a minute when they are too many, and a container can come and
    /// go: what was missing then is missing from the sum, though the last look lacks nothing.
    #[test]
    fn a_watch_remembers_what_its_looks_lacked() {
        // (by number, not by time: a busy machine can take a second for the first)
        let looks = Cell::new(0);
        let look = || {
            let mut s = Snapshot { seq: 1, at: now_ms(), ..Default::default() };
            looks.set(looks.get() + 1);
            if looks.get() < 4 {
                s.status = Status { no_diag: Some("once".into()), no_closes: Some("too many".into()), deaf: 2, refused: 1, no_udp: true, left_out: 3, unseen: Some("why"), ..Default::default() };
            }
            Some(Arc::new(s))
        };
        let (_tx, rx) = sync_channel(1);
        let mut w = a_watch("watch seconds 1", false);
        assert_eq!(w.follow(&rx, &look, &|| (), &AtomicBool::new(false), &mut io::sink(), &|| false), Ended::Time);
        w.sum.unseen = 1;
        let l = plain(&w.last_line(&Ended::Time, look().as_deref()));
        for want in ["can't be read: too many", "in 2 network namespaces", "1 process may not", "UDP inside containers", "3 open connections more", "the program of 1 connection: why"] {
            assert!(l.contains(want), "{want}: {l}");
        }
        assert!(!l.contains("over netlink"), "{l}");
    }

    /// `where:` in a watch without a database, at the start and at the end.
    #[test]
    fn a_watch_says_that_places_are_not_known() {
        let s = sample();
        let mut w = a_watch("watch filter where:US", false);
        w.bases = Bases::None;
        let is = |v: Vec<String>| v.iter().any(|m| m.starts_with("places: no GeoIP database here"));
        assert!(!is(w.lacks(&Snapshot::default(), true)));
        w.change(&Change::Closed(s.rows[3].clone()), &mut io::sink()).unwrap();
        assert!(is(w.lacks(&Snapshot::default(), true)));
        let mut w = a_watch("watch filter where:US", false);
        w.bases = Bases::None;
        assert!(is(w.lacks(&s, false)));
    }

    /// docs/OPTIONS.md has a row for every sentence about what may be missing: what it comes from, and what helps.
    #[test]
    fn what_may_be_missing_is_explained() {
        let doc = include_str!("../docs/OPTIONS.md").split("\n## What a list of connections may lack\n").nth(1).and_then(|t| t.split("\n## ").next()).unwrap_or("");
        let rows: Vec<&str> = doc.lines().filter_map(|l| l.strip_prefix("| ")?.split(" | ").next()).collect();
        let why = Some("why".to_string());
        // 7 of each, which is N there
        let st = Status { no_closes: why.clone(), lost_at: Some(0), not_root: true, spaces_missed: 7, refused: 7, deaf: 7, no_udp: true, left_out: 7, naming: true, ..Default::default() };
        let mut s = sample();
        s.rows.push(Arc::new(Conn { who: Who { how: How::NotYet, ..Default::default() }, ..(*s.rows[1]).clone() }));
        s.rows.iter_mut().for_each(|c| Arc::make_mut(c).rx_rate = None);
        let p = Picked { unnamed: true, unplaced: Bases::None.lack(&Filter::parse("where:de").unwrap(), ""), ..picked(&s, "") };
        let mut all = missing_here(&Snapshot { status: st, ..s.clone() }, &p);
        let closer = Looking { look: Look { packets: true, iface: None, makers: true }, no_packets: why.clone(), no_makers: why.clone(), no_tracks: why.clone(), forgot_at: Some(0), dropped: 7, left_out: 7, ..Default::default() };
        all.extend(missing(&Status { no_diag: why, closer: Some(closer), ..Default::default() }));
        all.extend(crate::sys::who::UNSEEN.map(|w| format!("the program of 7 connections: {w}")));
        assert!(all.len() >= 22, "{all:#?}");
        // the row has all of it, or what stands before a reason
        let has = |l: &String| {
            let l = l.replace('7', "N").replace("the program of 1 connection:", "the program of N connections:").replace("the program of 2 connections:", "the program of N connections:");
            rows.iter().any(|r| l.strip_prefix(r).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', ','])))
        };
        let none: Vec<&String> = all.iter().filter(|l| !has(l)).collect();
        assert!(none.is_empty(), "docs/OPTIONS.md, What a list of connections may lack: {none:#?}");
    }

    /// Bytes nobody knows aren't "0 B", and those of a last look are "at least".
    #[test]
    fn the_sum_says_which_bytes_are_known() {
        let s = sample();
        let sum = |rows: &[(usize, End)]| {
            let mut m = Sum::default();
            for (i, end) in rows {
                m.close(&Conn { state: if *i == 4 { State::Failed } else { State::Closed }, end: *end, ..(*s.rows[*i]).clone() }, false);
            }
            let l = plain(&m.line(Duration::ZERO, &Ended::Time, "", &[]));
            l.split_once(" failed").unwrap().1.strip_suffix("; 0 open before.").unwrap().to_string()
        };
        let (told, reset, missed) = (End::Told, End::Reset, End::Missed);
        assert_eq!(sum(&[(3, told), (6, told)]), "; those that closed received 52.3 KiB and sent 461 B");
        assert_eq!(sum(&[(9, told)]), "; the bytes of those that closed aren't known");
        assert_eq!(sum(&[(5, reset), (9, told)]), "; the bytes of those that closed aren't known");
        assert_eq!(sum(&[(3, told), (6, reset)]), "; those that closed received at least 52.3 KiB and sent at least 461 B");
        assert_eq!(sum(&[(3, missed)]), "; those that closed received at least 52.3 KiB and sent at least 420 B");
        assert_eq!(sum(&[(3, told), (9, told), (5, reset)]), "; those that closed received at least 52.3 KiB and sent at least 420 B (2 of them without a count)");
        // nothing went over one that failed: that is known
        assert_eq!(sum(&[(4, told)]), "");
        assert_eq!(sum(&[(3, told), (4, told)]), "; those that closed received 52.3 KiB and sent 420 B");
    }

    /// No look comes any more, or one that still holds changes back: the last line says since when.
    #[test]
    fn a_watch_without_its_last_look_says_so() {
        let end = |last: &dyn Fn() -> Option<Arc<Snapshot>>, began| {
            let (_tx, rx) = sync_channel(1);
            let mut w = Watch { run: began, ..a_watch("watch", false) };
            let begun = Instant::now();
            assert_eq!(w.follow(&rx, last, &|| (), &AtomicBool::new(true), &mut io::sink(), &|| false), Ended::Stopped);
            assert!(begun.elapsed() >= LAST_LOOK);
            plain(&w.last_line(&Ended::Stopped, last().as_deref()))
        };
        let old = now_ms() - 40_000;
        let says = |l: &str, at: i64| assert!(l.ends_with(&format!(" May be missing: what changed after {}: no last look came in time.", &clock(at)[..8])), "{l}");
        says(&end(&|| Some(Arc::new(Snapshot { seq: 1, at: old, ..Default::default() })), old - 9_000), old);
        says(&end(&|| None, old), old);
        // it came, and holds back one whose program is still looked for
        let at = now_ms() + 60_000;
        let mut held = Snapshot { seq: 1, at, ..Default::default() };
        held.rows = vec![Arc::new(Conn { opened: Some(at - 100), who: Who::default(), ..(*sample().rows[1]).clone() })];
        says(&end(&|| Some(Arc::new(held.clone())), old), at - HELD);
    }

    /// What a look finds has the time of that look, and so counts until the last one; what the kernel
    /// reports has a time of its own.
    #[test]
    fn what_happens_after_the_end_is_left_out() {
        let at = |opened, closed: Option<i64>, end| Arc::new(Conn { opened: Some(opened), closed, end, ..(*sample().rows[1]).clone() });
        let mut w = a_watch("watch", false);
        assert!(!w.later(&Change::Opened(at(99_000, None, End::Not))));
        (w.until, w.last_look) = (Some(10_000), Some(10_900));
        for (change, late) in [
            (Change::Opened(at(10_900, None, End::Not)), false),
            (Change::Opened(at(10_901, None, End::Not)), true),
            (Change::Opened(at(10_050, Some(10_050), End::Told)), false),
            (Change::Opened(at(10_200, Some(10_200), End::Told)), true),
            (Change::Closed(at(9_000, Some(10_050), End::Told)), false),
            (Change::Closed(at(9_000, Some(10_200), End::Told)), true),
            (Change::Closed(at(9_000, Some(10_900), End::Missed)), false),
            (Change::Closed(at(9_000, Some(10_901), End::Missed)), true),
            (Change::Already(at(10_950, None, End::Not)), false),
            (Change::Lost, false),
        ] {
            assert_eq!(w.later(&change), late, "{change:?}");
        }
    }

    /// What is held back is what the engine still looks up the program of.
    #[test]
    fn who_is_waited_for_at_the_end() {
        let at = 1_000_000;
        let held = |how, out, ns, opened, closed: Option<i64>| {
            let c = Conn { opened, closed, out, who: Who { how, place: Place { ns, ..Default::default() }, ..Default::default() }, ..(*sample().rows[1]).clone() };
            held_back(&Snapshot { at, rows: vec![Arc::new(c)], ..Default::default() }, at - 60_000, at - 10)
        };
        let (out, came, t) = (Some(true), Some(false), Some(at - 1000));
        assert!(held(How::NotYet, out, 1, t, None) && held(How::Gone, came, 1, t, t) && held(How::Gone, out, 0, None, t) && held(How::Gone, out, 1, t, None));
        assert!(!held(How::Gone, out, 1, t, t) && !held(How::Unseen, out, 1, t, None) && !held(How::NotYet, out, 1, Some(at - 5), None) && !held(How::NotYet, out, 1, Some(at - 3_000), None) && !held(How::NotYet, out, 1, None, None));
        // those there at the start are told of by the first look, and keep back all others
        let first = Snapshot { at, rows: vec![Arc::new(Conn { opened: None, who: Who::default(), ..(*sample().rows[1]).clone() })], ..Default::default() };
        assert!(held_back(&first, at - 2_000, at) && !held_back(&first, at - 4_000, at));
    }

    fn a_pipe() -> [libc::c_int; 2] {
        let mut p = [0; 2];
        // SAFETY: room for the two descriptors.
        assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        p
    }

    /// Nobody takes what is written: Ctrl-C and the end of the time end the watch all the same, and what
    /// wasn't written isn't in the sum.
    #[test]
    fn a_reader_that_stands_still_does_not_hold_the_watch() {
        let s = sample();
        for (words, stopped, want) in [("watch all", true, Ended::Stopped), ("watch all seconds 1", false, Ended::Time)] {
            let [from, to] = a_pipe();
            let stop = AtomicBool::new(stopped);
            let mut w = a_watch(words, false);
            let mut out = Out { fd: to, stop: &stop, end: (!stopped).then(|| Instant::now() + Duration::from_secs(1)) };
            let (tx, rx) = sync_channel(5000);
            (0..5000).for_each(|id| tx.send(Change::Opened(Arc::new(Conn { id, ..(*s.rows[1]).clone() }))).unwrap());
            let begun = Instant::now();
            assert_eq!(w.follow(&rx, &|| None, &|| (), &stop, &mut out, &|| false), want);
            assert!((900..4000).contains(&begun.elapsed().as_millis()), "{:?}", begun.elapsed());
            let mut got = vec![0; 1 << 20];
            // SAFETY: `got` has that much room.
            let n = unsafe { libc::read(from, got.as_mut_ptr().cast(), got.len()) };
            let lines = String::from_utf8_lossy(&got[..n as usize]).matches(" opened ").count();
            assert!(w.stalled && (100..5000).contains(&lines) && lines == w.sum.opened, "{lines}, {}", w.sum.opened);
            assert!(plain(&w.last_line(&want, None)).contains(": nobody read on."), "{:?}", w.cut);
            // SAFETY: ours, and not used after this.
            unsafe { (libc::close(from), libc::close(to)) };
        }
    }

    /// A slow reader gets everything, also after the end; an interrupted write isn't taken up again.
    #[test]
    fn writes_wait_for_a_reader_that_reads() {
        let [from, to] = a_pipe();
        let stop = AtomicBool::new(true);
        let t = std::thread::spawn(move || {
            let (mut n, mut b) = (0, [0u8; 40_000]);
            loop {
                std::thread::sleep(Duration::from_millis(60));
                // SAFETY: `b` has that much room.
                match unsafe { libc::read(from, b.as_mut_ptr().cast(), b.len()) } {
                    1.. => n += 1,
                    _ => return n,
                }
            }
        });
        let mut out = Out { fd: to, stop: &stop, end: None };
        for _ in 0..300 {
            say(&mut out, &"x".repeat(999)).unwrap();
        }
        // SAFETY: ours, and not used after this.
        unsafe { libc::close(to) };
        assert!(t.join().unwrap() >= 7);
        let mut full = Out { fd: std::os::fd::IntoRawFd::into_raw_fd(std::fs::File::create("/dev/full").unwrap()), stop: &stop, end: None };
        assert!(matches!(ended(&say(&mut full, "x").unwrap_err()), Ended::Write(e) if e == "No space left on device"));

        struct Interrupted(usize);
        impl Write for Interrupted {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::ErrorKind::Interrupted.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut i = Interrupted(0);
        assert_eq!((ended(&say(&mut i, "x").unwrap_err()), i.0), (Ended::Stopped, 1));
    }
}
