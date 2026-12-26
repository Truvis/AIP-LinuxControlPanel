// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The words that pick connections: `/` on Network › Connections and `ctrlpanel net connections filter`.
//!
//! Every word given must hold. A word with a colon looks at one thing, any other at the text of the row:
//!
//! | Word | Holds when |
//! |---|---|
//! | `process:curl`, `pid:4121`, `unit:ssh.service`, `user:www-data` | the program: its name, its path, its script |
//! | `container:web` | the container it runs in: its name, the start of its ID, its engine |
//! | `port:443`, `sport:`, `dport:` | either end's port, this end's, the other end's; lists and ranges: `port:80,443,8000-8100` |
//! | `host:10.0.0.0/8`, `src:`, `dst:` | either end's address, this end's, the other end's; an address, a network, or its start |
//! | `state:closed`, `proto:udp` | |
//! | `app:tls`, `app:dns,quic` | its bytes were recognised as this protocol (`proto:` takes these words too) |
//! | `name:example.com`, `sni:`, `domain:` | the site or host it asked for; `name:.example.com` that domain and all in it |
//! | `iface:eth0`, `vlan:12` | the interface it was seen on, and its VLAN |
//! | `is:out`, `is:in`, `is:local`, `is:ipv6` | who started it; both ends on this machine; IPv6 |
//! | `not WORD`, `-WORD`, `!WORD` | the word doesn't hold |
//! | `where:DE`, `where:DE,FR`, `where:hetzner` | the country, one of several, or part of the network shown |
//!
//! Values: "contains", in either case; `=curl` the whole value; `*` and `?` as in a shell. Quotes keep
//! blanks together and take the meaning out of everything inside: `"a b"`, `process:"=x"`. What isn't
//! known (a program that was gone, a direction nobody can tell) fits no word, and so every `not`. Protocols, names,
//! interfaces and VLANs are known only of connections whose packets were read; a protocol that only the port
//! suggests isn't known, so `port:443 not app:tls` finds what goes there and isn't TLS.
//!
//! A filter is asked for every row once a second, so it is read once ([`Filter::parse`]) and
//! [`Filter::matches`] allocates nothing: numbers and addresses are written on the stack.

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::sys::conns::{Conn, Seen, State};
use crate::sys::proto::APPS;
use crate::sys::sockdiag::{TCP, UDP};
use crate::sys::who::How;
use crate::util::{ellipsize, sanitize};

/// The words that take a value after a colon.
pub const WORDS: [&str; 21] = ["process", "pid", "unit", "user", "container", "port", "sport", "dport", "host", "src", "dst", "state", "proto", "app", "name", "sni", "domain", "iface", "vlan", "is", "where"];
const STATES: [State; 6] = [State::New, State::Open, State::Ending, State::Closed, State::Failed, State::Idle];
/// The kernel's own words, which `state:` takes too: all but TIME-WAIT, which no list here has.
const KERNEL: [&str; 8] = ["ESTAB", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1", "FIN-WAIT-2", "CLOSE-WAIT", "LAST-ACK", "CLOSING"];
const WORDS_MAX: usize = 64;

/// A filter, read once and asked for every row.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filter {
    /// Whether the word must hold (true) or must not, those that cost least first.
    words: Vec<(bool, Word)>,
}

/// Which end of a connection a word looks at.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Either,
    /// This machine's.
    Here,
    /// The other.
    There,
}

#[derive(Clone, Debug, PartialEq)]
enum Word {
    Out(bool),
    Local,
    V6,
    Proto(u8),
    /// Words of [`APPS`].
    App(Vec<&'static str>),
    Name(Text),
    Iface(Text),
    Vlan(Vec<(u32, u32)>),
    State(Vec<State>, Vec<&'static str>),
    Port(End, Vec<(u32, u32)>),
    Pid(Vec<(u32, u32)>),
    User(Vec<u32>),
    Host(End, Addr),
    Country(Vec<String>),
    Process(Text),
    Unit(Text),
    Container(Text),
    Where(Text),
    /// No colon: any column.
    Any(Free),
}

/// What an address is compared with.
#[derive(Clone, Debug, PartialEq)]
enum Addr {
    Is(IpAddr),
    Net4(u32, u32),
    Net6(u128, u128),
    /// The start of an IPv6 address: the whole groups as a network, then how far to the right the next group
    /// stands, and its first digits.
    Start6(u128, u128, u32, u16),
    /// The start of its text, or a shell pattern of it.
    Start(String),
    Like(Text),
}

/// A text a column is compared with, in lower case.
#[derive(Clone, Debug, PartialEq)]
enum Text {
    Has(String),
    Whole(String),
    Like(Vec<Piece>),
}

/// A piece of a shell pattern.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Piece {
    /// This character, in lower case.
    One(char),
    /// `?`
    Any,
    /// `*`
    Run,
}

/// A word without a colon.
#[derive(Clone, Debug, PartialEq)]
struct Free {
    text: Text,
    /// It is an address or a network as well: then compared as one too.
    addr: Option<Addr>,
    /// It can be part of a number, of an address: otherwise those aren't written out for it.
    number: bool,
    address: bool,
}

/// A word as typed: its characters, and whether each stood in quotes.
type Typed = Vec<(char, bool)>;

impl Filter {
    /// Read it. An error says which word is wrong and what it takes. Nothing given: everything passes.
    pub fn parse(s: &str) -> Result<Filter, String> {
        Filter::parse_with(s, &|| crate::util::read("/etc/passwd"))
    }

    /// The same with the accounts (passwd(5)) given; read only when a word needs them.
    fn parse_with(s: &str, passwd: &dyn Fn() -> String) -> Result<Filter, String> {
        let mut words = Vec::new();
        let mut holds = true;
        let mut open = None;
        let typed = split(s)?;
        for (n, t) in typed.iter().enumerate() {
            let plain: String = t.iter().map(|c| c.0).collect();
            if t.iter().all(|c| !c.1) && (plain.eq_ignore_ascii_case("not") || plain == "!") {
                (holds, open) = (!holds, Some(plain));
                continue;
            }
            let mut t = &t[..];
            while let [('-' | '!', false), rest @ ..] = t {
                if rest.is_empty() {
                    return Err(format!("{}: needs a word right after it: -port:443", shown(&plain)));
                }
                (holds, t) = (!holds, rest);
            }
            // "port 443" for port:443. As the last word the name is a text like any other, or the start of a
            // word still being typed
            let name = t.iter().map(|c| c.0).collect::<String>().to_ascii_lowercase();
            if let Some(next) = typed.get(n + 1).filter(|_| t.iter().all(|c| !c.1)) {
                // the names the capture filter has for the same
                let name = match name.as_str() {
                    "portrange" => "port",
                    "net" if next.first().is_some_and(|c| c.0.is_ascii_digit()) || next.contains(&('/', false)) => "host",
                    _ => name.as_str(),
                };
                if WORDS.contains(&name) {
                    return Err(format!("{}: {}", shown(&plain), after_colon(name)));
                }
            }
            words.push((holds, word(t, passwd)?));
            (holds, open) = (true, None);
            if words.len() > WORDS_MAX {
                return Err(format!("{WORDS_MAX} words at most"));
            }
        }
        if let Some(w) = open {
            return Err(format!("{w}: needs a word after it: not port:443"));
        }
        words.sort_by_key(|(_, w)| w.cost());
        Ok(Filter { words })
    }

    /// Whether the connection passes. `place`: the text of the WHERE column.
    pub fn matches(&self, c: &Conn, place: &str) -> bool {
        self.words.iter().all(|(holds, w)| w.holds(c, place) == *holds)
    }

    /// Whether it doesn't pass only because nobody knows what a word asks for (its program, user, port or
    /// direction): it may be one that is looked for.
    pub fn unsure(&self, c: &Conn, place: &str) -> bool {
        let mut open = false;
        self.words.iter().all(|(holds, w)| {
            let fits = w.holds(c, place) == *holds;
            open |= !fits;
            // what isn't known fits no word: one that must not hold is never open
            fits || *holds && w.unknown(c)
        }) && open
    }

    /// No word given.
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Whether [`Filter::matches`] looks at `place`: looking addresses up for nothing can be left out.
    pub fn needs_place(&self) -> bool {
        self.words.iter().any(|(_, w)| matches!(w, Word::Where(_) | Word::Country(_) | Word::Any(_)))
    }

    /// Whether words look at where the other end is (`where:`): at its country alone, and at the rest.
    pub fn wants_where(&self) -> (bool, bool) {
        let any = |f: fn(&Word) -> bool| self.words.iter().any(|(_, w)| f(w));
        (any(|w| matches!(w, Word::Country(_))), any(|w| matches!(w, Word::Where(_))))
    }

    /// Whether a word looks at the container's name.
    pub fn wants_container(&self) -> bool {
        self.words.iter().any(|(_, w)| matches!(w, Word::Container(_) | Word::Any(_)))
    }

    /// Whether it asks for connections between this machine's own programs (`is:local`,
    /// `host:127.0.0.1`), which the lists leave out otherwise.
    pub fn wants_local(&self) -> bool {
        self.words.iter().any(|(holds, w)| {
            *holds
                && match w {
                    Word::Local => true,
                    Word::Host(_, a) | Word::Any(Free { addr: Some(a), .. }) => a.is_loopback(),
                    _ => false,
                }
        })
    }
}

/// A word as an error names it.
fn shown(w: &str) -> String {
    ellipsize(&sanitize(w), 40)
}

/// Cut the text at blanks that aren't in quotes.
fn split(s: &str) -> Result<Vec<Typed>, String> {
    let (mut out, mut now, mut quoted, mut began) = (Vec::new(), Typed::new(), false, false);
    for c in s.chars() {
        match c {
            '"' => (quoted, began) = (!quoted, true),
            c if c.is_whitespace() && !quoted => {
                if began {
                    out.push(std::mem::take(&mut now));
                }
                began = false;
            }
            c => {
                now.push((c, quoted));
                began = true;
            }
        }
    }
    if quoted {
        return Err(format!("{}: the quote (\") isn't closed", shown(&now.iter().map(|c| c.0).collect::<String>())));
    }
    if began {
        out.push(now);
    }
    if out.iter().any(Vec::is_empty) {
        return Err("\"\": nothing between the quotes".into());
    }
    Ok(out)
}

/// One word, its `-` or `not` taken off.
fn word(t: &[(char, bool)], passwd: &dyn Fn() -> String) -> Result<Word, String> {
    let plain: String = t.iter().map(|c| c.0).collect();
    let err = |m: &str| Err(format!("{}: {m}", shown(&plain)));
    // the word before the colon; none in ::1, 10.0.0.5:443 and "a:b"
    let colon = t.iter().position(|c| *c == (':', false)).filter(|i| *i > 0 && t[..*i].iter().all(|c| !c.1));
    let key = colon.map(|i| t[..i].iter().map(|c| c.0).collect::<String>().to_ascii_lowercase());
    let known = key.as_deref().filter(|k| WORDS.contains(k));
    let Some(key) = known else {
        // the capture filter's language, which joins its words: here it would be looked for as text
        if t.iter().all(|c| !c.1) && (["and", "or"].iter().any(|w| plain.eq_ignore_ascii_case(w)) || plain.chars().all(|c| "()&|".contains(c))) {
            return err("every word must hold; ports go in a list: port:80,443. Quote it to look for the text itself");
        }
        if let Some(i) = t.iter().position(|c| *c == ('=', false)).filter(|i| t[..*i].iter().all(|c| !c.1))
            && let k = t[..i].iter().map(|c| c.0).collect::<String>().to_ascii_lowercase()
            && let k = k.trim_end_matches('!')
            && WORDS.contains(&k)
        {
            return err(&after_colon(k));
        }
        let address = plain.chars().all(|c| c.is_ascii_hexdigit() || ".:[]/*?=".contains(c));
        if key.is_some() && !address {
            if zone(&plain) {
                return err("write the address without its zone (%): the list doesn't show one");
            }
            return err(&format!("not a word known here. Known: {}. To look for the text itself, quote it", WORDS.map(|w| format!("{w}:")).join(" ")));
        }
        return free(t, &plain).map(Word::Any).or_else(|m| err(&m));
    };
    let value = &t[key.len() + 1..];
    // the value's own text, for what isn't a text to look for: "=443" is 443
    let v: String = value.iter().map(|c| c.0).collect();
    if v.is_empty() {
        return err(&format!("needs a value: {}", example(key)));
    }
    let bare = v.strip_prefix('=').unwrap_or(&v).to_ascii_lowercase();
    let text = || text(value);
    // a list, as ports take one, would be looked for with its comma
    let one = || if value.contains(&(',', false)) { Err("one at a time; quote a comma that belongs to the name".to_string()) } else { text() };
    let end = match key {
        "sport" | "src" => End::Here,
        "dport" | "dst" => End::There,
        _ => End::Either,
    };
    let r = match key {
        "process" => one().map(Word::Process),
        "unit" => one().map(Word::Unit),
        "container" => one().map(Word::Container),
        // two letters are a country: "de" is in the middle of too many names. Those of networks have commas
        // ("Cloudflare, Inc."): only countries make a list
        "where" if bare.split(',').all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic())) => Ok(Word::Country(bare.split(',').map(str::to_string).collect())),
        "where" => text().map(Word::Where),
        "pid" => numbers(&bare, 1, u32::MAX).map(Word::Pid).map_err(|m| m.unwrap_or("a process ID (4121), a list (812,900) or a range (4000-5000)".into())),
        "port" | "sport" | "dport" => numbers(&bare, 1, 65_535).map(|v| Word::Port(end, v)).map_err(|m| m.unwrap_or("a port (443), a list (80,443) or a range (8000-8100), from 1 to 65535; service names aren't looked up".into())),
        "user" => match bare.parse() {
            Ok(uid) => Ok(Word::User(vec![uid])),
            Err(_) => text().and_then(|t| {
                let uids: Vec<u32> = passwd().lines().filter_map(|l| l.split_once(':').filter(|(n, _)| t.fits(n)).and_then(|(_, r)| r.split(':').nth(1)?.parse().ok())).collect();
                if uids.is_empty() { Err("no account of that name in /etc/passwd; the number of any user works (user:33)".into()) } else { Ok(Word::User(uids)) }
            }),
        },
        "host" | "src" | "dst" => address(value, &bare).map(|a| Word::Host(end, a)),
        "state" => states(&bare),
        "proto" => match bare.as_str() {
            "tcp" => Ok(Word::Proto(TCP)),
            "udp" => Ok(Word::Proto(UDP)),
            _ => apps(&bare).map_err(|m| format!("tcp or udp, or {m}")),
        },
        "app" => apps(&bare),
        "name" | "sni" | "domain" => one().map(Word::Name),
        "iface" => one().map(Word::Iface),
        "vlan" => numbers(&bare, 0, 4095).map(Word::Vlan).map_err(|m| m.unwrap_or("the number of a VLAN (12), a list (12,20) or a range (1-4094)".into())),
        _ => match bare.as_str() {
            "out" | "in" => Ok(Word::Out(bare == "out")),
            "local" => Ok(Word::Local),
            "ipv6" => Ok(Word::V6),
            _ => Err("is: takes out, in (who started it), local (both ends on this machine) or ipv6".into()),
        },
    };
    r.or_else(|m| err(&m))
}

/// What a word takes, for one given without a value.
fn example(key: &str) -> &'static str {
    match key {
        "process" => "process:curl",
        "pid" => "pid:4121",
        "unit" => "unit:ssh.service",
        "user" => "user:www-data",
        "container" => "container:web",
        "port" => "port:443, port:80,443,8000-8100",
        "sport" => "sport:22 (this end's port)",
        "dport" => "dport:443 (the other end's port)",
        "host" => "host:10.0.0.5, host:10.0.0.0/8, host:10.0.",
        "src" => "src:10.0.0.5 (this end's address)",
        "dst" => "dst:10.0.0.0/8 (the other end's address)",
        "state" => "state:closed (new, open, ending, closed, failed, idle)",
        "proto" => "proto:udp, proto:tcp, proto:tls",
        "app" => "app:tls, app:dns,quic",
        "name" => "name:example.com",
        "sni" => "sni:example.com",
        "domain" => "domain:example.com",
        "iface" => "iface:eth0",
        "vlan" => "vlan:12",
        "is" => "is:out, is:in, is:local, is:ipv6",
        _ => "where:DE, where:hetzner",
    }
}

/// For "port 443", "port=443" and "port!=443".
fn after_colon(key: &str) -> String {
    format!("the value goes right after a colon: {}. Quote it to look for the text itself", example(key))
}

/// Whether it is an IPv6 address with its zone: fe80::1%eth0.
fn zone(s: &str) -> bool {
    s.trim_start_matches(['[', '=']).split_once('%').is_some_and(|(a, z)| !z.is_empty() && a.parse::<Ipv6Addr>().is_ok())
}

/// A text to look for: a part of the column, `=` the whole of it, or a shell pattern.
fn text(t: &[(char, bool)]) -> Result<Text, String> {
    let (whole, t) = match t {
        [('=', false), rest @ ..] => (true, rest),
        _ => (false, t),
    };
    if t.is_empty() {
        return Err("= needs a value after it".into());
    }
    if t.iter().any(|c| matches!(c, ('*' | '?', false))) {
        let mut v: Vec<Piece> = Vec::new();
        for (c, quoted) in t {
            match c {
                '*' if !quoted => {
                    if v.last() != Some(&Piece::Run) {
                        v.push(Piece::Run);
                    }
                }
                '?' if !quoted => v.push(Piece::Any),
                c => v.push(Piece::One(small(*c))),
            }
        }
        return Ok(Text::Like(v));
    }
    let s: String = t.iter().flat_map(|c| c.0.to_lowercase()).collect();
    Ok(if whole { Text::Whole(s) } else { Text::Has(s) })
}

/// A word without a colon.
fn free(t: &[(char, bool)], plain: &str) -> Result<Free, String> {
    let text = text(t)?;
    // an address in another spelling than the kernel's (2001:0db8::1), and a network
    let addr = match plain.split_once('/') {
        Some((a, _)) if a.parse::<IpAddr>().is_ok() => Some(network(plain)?),
        _ => plain.parse::<IpAddr>().ok().map(|a| Addr::Is(a.to_canonical())),
    };
    let every = |f: &dyn Fn(char) -> bool| match &text {
        Text::Has(s) | Text::Whole(s) => s.chars().all(f),
        Text::Like(p) => p.iter().all(|p| if let Piece::One(c) = p { f(*c) } else { true }),
    };
    let (number, address) = (every(&|c| c.is_ascii_digit()), every(&|c| c.is_ascii_hexdigit() || ".:[]".contains(c)));
    Ok(Free { text, addr, number, address })
}

/// Numbers from `lo` to `hi`: one, a list, ranges. No text: the caller says what the word takes.
fn numbers(s: &str, lo: u32, hi: u32) -> Result<Vec<(u32, u32)>, Option<String>> {
    let one = |s: &str| if s.bytes().all(|b| b.is_ascii_digit()) { s.parse::<u32>().ok().filter(|n| (lo..=hi).contains(n)).ok_or(None) } else { Err(None) };
    s.split(',')
        .map(|p| match p.split_once('-') {
            Some((a, b)) => match (one(a)?, one(b)?) {
                (a, b) if a > b => Err(Some(format!("a range goes from the lower number to the higher: {b}-{a}"))),
                r => Ok(r),
            },
            None => one(p).map(|n| (n, n)),
        })
        .collect()
}

/// `app:`: protocols by their words or the start of one; the whole word is only that one (`http`).
fn apps(s: &str) -> Result<Word, String> {
    let mut v = Vec::new();
    for w in s.split(',') {
        let whole = APPS.iter().filter(|a| a.word == w);
        let start = APPS.iter().filter(|a| !w.is_empty() && a.word.starts_with(w));
        let found: Vec<&str> = if whole.clone().next().is_some() { whole.map(|a| a.word).collect() } else { start.map(|a| a.word).collect() };
        if found.is_empty() {
            return Err(format!("a protocol, or several with commas: {}", APPS.iter().map(|a| a.word).collect::<Vec<_>>().join(", ")));
        }
        v.extend(found);
    }
    Ok(Word::App(v))
}

/// `state:`: one of the six words or its start, or the kernel's.
fn states(s: &str) -> Result<Word, String> {
    let (mut ours, mut kernel) = (Vec::new(), Vec::new());
    for w in s.split(',') {
        let k = w.replace('_', "-").to_ascii_uppercase();
        if !k.is_empty() && ("TIME-WAIT".starts_with(&k) || k == "TIMEWAIT") {
            return Err("TIME-WAIT isn't listed: both ends have closed, and only the kernel still remembers it; state:closed has those that closed while the list ran".into());
        }
        let (mine, theirs): (Vec<State>, Vec<&str>) = if w.is_empty() { Default::default() } else { (STATES.into_iter().filter(|x| x.word().starts_with(w)).collect(), KERNEL.into_iter().filter(|x| x.starts_with(&k) || k == "ESTABLISHED" && *x == "ESTAB").collect()) };
        if !mine.is_empty() {
            ours.extend(mine);
        } else if !theirs.is_empty() {
            kernel.extend(theirs);
        } else {
            return Err(format!("{}, or the kernel's word ({})", STATES.map(State::word).join(", "), KERNEL.join(", ")));
        }
    }
    Ok(Word::State(ours, kernel))
}

/// An address, a network, the start of an address, or a shell pattern of one.
fn address(t: &[(char, bool)], v: &str) -> Result<Addr, String> {
    if v.contains('/') {
        return network(v);
    }
    let bare = v.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(v);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        // fe80:: is how everybody writes the start fe80::, and nobody's own address
        return Ok(if bare.len() > 2 && bare.ends_with("::") { Addr::Start(ip.to_string()) } else { Addr::Is(ip.to_canonical()) });
    }
    if zone(v) {
        return Err("write the address without its zone (%): the list doesn't show one".into());
    }
    if let Ok(a) = v.parse::<SocketAddr>() {
        return Err(format!("an address without its port: host:{} port:{}", a.ip(), a.port()));
    }
    let chars = v.chars().all(|c| c.is_ascii_hexdigit() || ".:*?".contains(c));
    if chars && t.iter().any(|c| matches!(c, ('*' | '?', false))) {
        return text(t).map(|t| if let Text::Like(_) = t { Addr::Like(t) } else { Addr::Start(v.into()) });
    }
    start4(v).or_else(|| start6(v)).ok_or_else(|| "an address (10.0.0.5, fe80::1), a network (10.0.0.0/8, 2001:db8::/32) or the start of an address (10.0.); names aren't looked up".into())
}

/// ADDRESS/BITS.
fn network(v: &str) -> Result<Addr, String> {
    let (a, bits) = v.split_once('/').unwrap_or((v, ""));
    let a = a.strip_prefix('=').unwrap_or(a);
    let ip = a.parse::<IpAddr>().map_err(|_| "a network is a whole address and its bits: 10.0.0.0/8, 2001:db8::/32")?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let n = Some(bits).filter(|b| !b.is_empty() && b.bytes().all(|b| b.is_ascii_digit())).and_then(|b| b.parse::<u32>().ok()).filter(|n| *n <= max);
    let n = n.ok_or_else(|| format!("after the / of this network goes a number from 0 to {max}"))?;
    Ok(match ip {
        IpAddr::V4(a) => net4(u32::from(a), n),
        IpAddr::V6(a) => net6(u128::from(a), n),
    })
}

fn net4(a: u32, bits: u32) -> Addr {
    let m = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    Addr::Net4(a & m, m)
}

fn net6(a: u128, bits: u32) -> Addr {
    let m = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
    Addr::Net6(a & m, m)
}

/// The start of an IPv4 address: "10.0." is the network, "10.1" also begins 10.100.
fn start4(v: &str) -> Option<Addr> {
    let whole = v.strip_suffix('.');
    let parts: Vec<u8> = whole.unwrap_or(v).split('.').map(|p| p.parse::<u8>().ok().filter(|n| n.to_string() == p)).collect::<Option<_>>()?;
    match (whole, parts.len()) {
        (Some(_), n @ 1..=3) => Some(net4(parts.iter().enumerate().fold(0, |a, (i, p)| a | u32::from(*p) << (24 - 8 * i)), 8 * n as u32)),
        (None, 1..=3) => Some(Addr::Start(v.into())),
        _ => None,
    }
}

/// The start of an IPv6 address: "2001:db8:" is the network, "2001:d" also begins 2001:db8. It is compared
/// as numbers: the text of 2001:db8::5 has no "2001:db8:0" in it.
fn start6(v: &str) -> Option<Addr> {
    let whole = v.strip_suffix(':');
    let parts: Vec<u16> = whole.unwrap_or(v).split(':').map(|p| (p.len() <= 4).then(|| u16::from_str_radix(p, 16).ok())?).collect::<Option<_>>()?;
    let net = |parts: &[u16]| net6(parts.iter().enumerate().fold(0, |a, (i, p)| a | u128::from(*p) << (112 - 16 * i)), 16 * parts.len() as u32);
    match (whole, &parts[..]) {
        (Some(_), all @ [_, ..]) if all.len() < 8 => Some(net(all)),
        (None, [before @ .., last]) if before.len() < 8 => match net(before) {
            Addr::Net6(n, m) => Some(Addr::Start6(n, m, 112 - 16 * before.len() as u32, *last)),
            _ => None,
        },
        _ => None,
    }
}

impl Word {
    /// The order they are asked in: the first that doesn't hold ends it.
    fn cost(&self) -> u8 {
        match self {
            Word::Out(_) | Word::Local | Word::V6 | Word::Proto(_) | Word::State(..) => 0,
            Word::Port(..) | Word::Pid(_) | Word::User(_) | Word::Country(_) | Word::App(_) | Word::Vlan(_) => 1,
            Word::Host(_, Addr::Start(_) | Addr::Like(_)) => 3,
            Word::Host(..) => 1,
            Word::Process(_) | Word::Unit(_) | Word::Container(_) | Word::Where(_) | Word::Name(_) | Word::Iface(_) => 2,
            Word::Any(_) => 4,
        }
    }

    /// Whether nobody knows what it asks for. Where a closed connection was is known by its namespace, which
    /// the kernel tells, unless that isn't one of those read.
    fn unknown(&self, c: &Conn) -> bool {
        let w = &c.who;
        let program = matches!(w.how, How::Gone | How::NotYet | How::Unseen);
        let here = || c.local.port() == 0;
        match self {
            Word::Process(_) | Word::Pid(_) | Word::Unit(_) => program,
            Word::User(_) => w.uid.is_none(),
            Word::Container(_) => w.place.ns == 0 && w.place.engine == "namespace",
            Word::Port(End::Here, _) => here(),
            Word::Port(End::There, _) => !c.port_known(),
            Word::Port(End::Either, _) => here() || !c.port_known(),
            // the kernel forgets this end's address with the port
            Word::Host(End::Here, _) => c.local.ip().is_unspecified(),
            Word::Out(_) => c.out.is_none(),
            Word::App(_) => app(c).is_none(),
            Word::Name(_) => c.seen.as_ref().is_none_or(|s| s.name.is_empty()),
            Word::Iface(_) => c.seen.as_ref().is_none_or(|s| s.iface.is_empty()),
            Word::Vlan(_) => c.seen.is_none(),
            // what can be a number or an address is looked for there, and those are known
            Word::Any(f) => program && !f.number && !f.address && f.addr.is_none(),
            _ => false,
        }
    }

    fn holds(&self, c: &Conn, place: &str) -> bool {
        let within = |v: &[(u32, u32)], n: u32| v.iter().any(|(a, b)| (*a..=*b).contains(&n));
        let w = &c.who;
        match self {
            Word::Out(out) => c.out == Some(*out),
            Word::Local => c.local_only(),
            Word::V6 => c.remote.is_ipv6(),
            Word::Proto(p) => c.l4 == *p,
            Word::App(v) => app(c).is_some_and(|a| v.contains(&a)),
            Word::Name(t) => c.seen.as_ref().is_some_and(|s| t.names(&s.name)),
            Word::Iface(t) => c.seen.as_ref().is_some_and(|s| t.fits(&s.iface)),
            Word::Vlan(v) => c.seen.as_ref().and_then(|s| s.vlan).is_some_and(|n| within(v, u32::from(n))),
            Word::State(ours, kernel) => ours.contains(&c.state) || kernel.iter().any(|k| c.kernel_state.eq_ignore_ascii_case(k)),
            Word::Port(e, v) => e.any(c, |a| within(v, u32::from(a.port()))),
            Word::Pid(v) => w.pid.is_some_and(|p| within(v, p)),
            Word::User(v) => w.uid.is_some_and(|u| v.contains(&u)),
            Word::Host(e, a) => e.any(c, |s| a.fits(s.ip())),
            Word::Country(v) => place.split(' ').next().is_some_and(|p| v.iter().any(|k| p.eq_ignore_ascii_case(k))),
            Word::Process(t) => program(t, c),
            Word::Unit(t) => t.fits(&w.unit),
            Word::Container(t) => container(t, c),
            Word::Where(t) => t.fits(place),
            Word::Any(f) => {
                let t = &f.text;
                program(t, c)
                    || t.fits(&w.unit)
                    || container(t, c)
                    || t.fits(c.state.word())
                    || t.fits(c.kernel_state)
                    || t.fits(c.proto())
                    || c.seen.as_ref().is_some_and(|s| shows(t, s))
                    || t.fits(place)
                    || f.number && w.pid.is_some_and(|p| t.fits(Small::of(format_args!("{p}")).text()))
                    || f.addr.as_ref().is_some_and(|a| End::Either.any(c, |s| a.fits(s.ip())))
                    || f.address && End::Either.any(c, |s| s.port() > 0 && t.fits(Small::of(format_args!("{s}")).text()) || (s.port() == 0 || !matches!(t, Text::Has(_))) && !s.ip().is_unspecified() && t.fits(Small::of(format_args!("{}", s.ip())).text()))
            }
        }
    }
}

/// The protocol its bytes were recognised as.
fn app(c: &Conn) -> Option<&'static str> {
    c.seen.as_ref().filter(|s| s.sure && !s.app.is_empty()).map(|s| s.app)
}

/// The columns that packets fill: the protocol by its word and as it is shown, the name, the interface.
fn shows(t: &Text, s: &Seen) -> bool {
    t.fits(s.app) || APPS.iter().any(|a| a.word == s.app && t.fits(a.label)) || t.fits(&s.name) || t.fits(&s.iface) || matches!(t, Text::Has(_)) && t.fits(&s.note)
}

/// The program's name, its path and its script, each whole and by its last part.
fn program(t: &Text, c: &Conn) -> bool {
    let (name, path) = (&c.who.name, &c.who.program);
    if t.fits(name) || t.fits(path) {
        return true;
    }
    // what contains the text was found by now
    if let Text::Has(_) = t {
        return false;
    }
    let last = |p: &str| t.fits(p) || p.rsplit_once('/').is_some_and(|(_, b)| t.fits(b));
    path.rsplit_once('/').is_some_and(|(_, b)| t.fits(b)) || path.split_once(' ').is_some_and(|(exe, script)| last(exe) || last(script))
}

/// The container's name, its engine, and its ID: whole, as the 12 characters the engines show, or its
/// start (4 characters at least: "80" is in nearly every ID).
fn container(t: &Text, c: &Conn) -> bool {
    let p = &c.who.place;
    let id = || match t {
        Text::Has(s) => s.len() >= 4 && p.id.get(..s.len()).is_some_and(|h| h.eq_ignore_ascii_case(s)),
        _ => t.fits(&p.id) || p.id.get(..12).is_some_and(|h| t.fits(h)),
    };
    !p.engine.is_empty() && (t.fits(&p.name) || t.fits(p.engine) || id())
}

impl End {
    fn any(self, c: &Conn, f: impl Fn(&SocketAddr) -> bool) -> bool {
        self != End::There && f(&c.local) || self != End::Here && f(&c.remote)
    }
}

impl Addr {
    fn fits(&self, ip: IpAddr) -> bool {
        // the kernel forgets this end's address when a program resets a connection
        if ip.is_unspecified() {
            return false;
        }
        match (self, ip) {
            (Addr::Is(a), ip) => *a == ip,
            (Addr::Net4(n, m), IpAddr::V4(a)) => u32::from(a) & m == *n,
            (Addr::Net6(n, m), IpAddr::V6(a)) => u128::from(a) & m == *n,
            // a group's text is without zeros in front: its first digits are what is left without the last ones
            (Addr::Start6(n, m, at, d), IpAddr::V6(a)) => u128::from(a) & m == *n && if *d == 0 { u128::from(a) >> at & 0xffff == 0 } else { (0..4).any(|less| (u128::from(a) >> at & 0xffff) >> (4 * less) == u128::from(*d)) },
            (Addr::Net4(..) | Addr::Net6(..) | Addr::Start6(..), _) => false,
            (Addr::Start(s), ip) => Small::of(format_args!("{ip}")).text().starts_with(s.as_str()),
            (Addr::Like(t), ip) => t.fits(Small::of(format_args!("{ip}")).text()),
        }
    }

    /// Only loopback addresses fit.
    fn is_loopback(&self) -> bool {
        match self {
            Addr::Is(a) => a.is_loopback(),
            Addr::Net4(n, m) => Ipv4Addr::from(*n).is_loopback() && m.leading_ones() >= 8,
            Addr::Net6(n, m) => Ipv6Addr::from(*n).is_loopback() && *m == u128::MAX,
            Addr::Start(s) => s.starts_with("127") || s == "::1",
            Addr::Start6(..) | Addr::Like(_) => false,
        }
    }
}

impl Text {
    /// The same for the name of a site: ".example.com" is the domain itself too.
    fn names(&self, h: &str) -> bool {
        self.fits(h) || matches!(self, Text::Has(n) if n.strip_prefix('.').is_some_and(|n| !n.is_empty() && h.eq_ignore_ascii_case(n)))
    }

    /// Whether the column fits it, in either case. What isn't known is empty, and fits nothing.
    fn fits(&self, h: &str) -> bool {
        if h.is_empty() {
            return false;
        }
        match self {
            Text::Has(n) if n.is_ascii() => {
                let (h, n) = (h.as_bytes(), n.as_bytes());
                h.len() >= n.len() && (0..=h.len() - n.len()).any(|i| h[i].eq_ignore_ascii_case(&n[0]) && h[i..i + n.len()].eq_ignore_ascii_case(n))
            }
            Text::Has(n) => h.char_indices().any(|(i, _)| {
                let mut rest = lower(&h[i..]);
                n.chars().all(|c| rest.next() == Some(c))
            }),
            Text::Whole(n) => lower(h).eq(n.chars()),
            Text::Like(p) => like(p, h),
        }
    }
}

/// The small form of a letter, the first character of it where it has several.
fn small(c: char) -> char {
    if c.is_ascii() { c.to_ascii_lowercase() } else { c.to_lowercase().next().unwrap_or(c) }
}

fn lower(s: &str) -> impl Iterator<Item = char> {
    s.chars().flat_map(char::to_lowercase)
}

/// A shell pattern over the whole of `h`, going back to the last `*` only, so that no pattern takes long.
fn like(p: &[Piece], h: &str) -> bool {
    let (mut i, mut at) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    loop {
        let c = h[at..].chars().next();
        match (p.get(i), c) {
            (Some(Piece::Run), _) => {
                back = Some((i + 1, at));
                i += 1;
                continue;
            }
            (Some(Piece::Any), Some(c)) => {
                (i, at) = (i + 1, at + c.len_utf8());
                continue;
            }
            (Some(Piece::One(x)), Some(c)) if small(c) == *x => {
                (i, at) = (i + 1, at + c.len_utf8());
                continue;
            }
            (None, None) => return true,
            _ => {}
        }
        let Some((star, from)) = back else { return false };
        let Some(c) = h[from..].chars().next() else { return false };
        (i, at) = (star, from + c.len_utf8());
        back = Some((star, at));
    }
}

/// A number or an address as text, on the stack: a row is looked at without allocating.
struct Small {
    b: [u8; 64],
    n: usize,
}

impl Small {
    fn of(a: std::fmt::Arguments) -> Small {
        let mut s = Small { b: [0; 64], n: 0 };
        let _ = s.write_fmt(a);
        s
    }
    fn text(&self) -> &str {
        std::str::from_utf8(&self.b[..self.n]).unwrap_or("")
    }
}

impl Write for Small {
    fn write_str(&mut self, t: &str) -> std::fmt::Result {
        let end = self.n + t.len();
        self.b.get_mut(self.n..end).ok_or(std::fmt::Error)?.copy_from_slice(t.as_bytes());
        self.n = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::conns::sample;
    use crate::sys::who::{Place, Who};

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nalex:x:1000:1000::/home/alex:/bin/bash\nbroken\n";

    fn filter(s: &str) -> Filter {
        Filter::parse_with(s, &|| PASSWD.into()).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    /// What the WHERE column would say.
    fn place(c: &Conn) -> &'static str {
        match c.remote.ip().to_string().as_str() {
            "93.184.216.34" => "US AS15133 Edgecast Inc.",
            "9.9.9.9" => "CH AS19281 Quad9",
            "203.0.113.9" => "DE AS24940 Hetzner Online GmbH",
            "203.0.113.10" => "SE AS1257 Tele2 Överkalix",
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c" => "",
            "127.0.0.1" => "loopback",
            _ => "private",
        }
    }

    /// The rows of the sample a filter lets through, by their numbers.
    fn ids(s: &str) -> Vec<u64> {
        let f = filter(s);
        sample().rows.iter().filter(|c| f.matches(c, place(c))).map(|c| c.id).collect()
    }

    #[test]
    fn each_word_picks_its_rows() {
        let all: Vec<u64> = (1..=12).collect();
        let but = |out: &[u64]| all.iter().copied().filter(|i| !out.contains(i)).collect::<Vec<_>>();
        let cases: Vec<(&str, Vec<u64>)> = vec![
            ("", all.clone()),
            ("   ", all.clone()),
            // the program: its name, its path, its script
            ("process:curl", vec![2]),
            ("process:CuRL", vec![2]),
            ("PROCESS:curl", vec![2]),
            ("process:cur", vec![2]),
            ("process:x.py", vec![1]),
            ("process:/tmp/", vec![1]),
            ("process:/usr/sbin/", vec![3, 7, 8]),
            ("process:systemd-resolved", vec![10]),
            ("process:=curl", vec![2]),
            ("process:=cur", vec![]),
            ("process:=x.py", vec![1]),
            ("process:=/tmp/x.py", vec![1]),
            ("process:=/usr/bin/python3", vec![1]),
            ("process:=systemd-resolved", vec![10]),
            ("process:s*d", vec![7, 8, 10]),
            ("process:?url", vec![2]),
            ("process:?curl", vec![]),
            ("process:*.py", vec![1]),
            ("process:*", vec![1, 2, 3, 4, 7, 8, 9, 10, 12]),
            ("process:\"*\"", vec![]),
            ("process:\"python3 /tmp\"", vec![1]),
            ("process:\"=curl\"", vec![]),
            ("pid:4121", vec![2]),
            ("pid:412", vec![]),
            ("pid:812,900", vec![7, 8]),
            ("pid:4000-5001", vec![1, 2, 4]),
            ("unit:ssh", vec![7, 8]),
            ("unit:ssh.service", vec![7, 8]),
            ("unit:=ssh", vec![]),
            ("unit:*.scope", vec![1, 2, 4, 9]),
            ("user:www-data", vec![11]),
            ("user:33", vec![11]),
            ("user:www", vec![11]),
            ("user:=alex", vec![2]),
            ("user:1000", vec![2]),
            ("user:100", vec![]),
            ("not user:root", vec![2, 11]),
            // the container: its name, its engine, its ID
            ("container:web", vec![3]),
            ("container:docker", vec![3]),
            ("container:3f2a91", vec![3]),
            ("container:=3f2a91c04b7e", vec![3]),
            ("container:=3f2a91", vec![]),
            ("container:2a91", vec![]),
            ("container:*", vec![3]),
            ("not container:*", but(&[3])),
            // ports: whole numbers, never a part of one
            ("port:443", vec![2, 4, 9]),
            ("port:=443", vec![2, 4, 9]),
            ("port:44", vec![]),
            ("port:4443", vec![]),
            ("dport:443", vec![2, 4, 9]),
            ("sport:443", vec![]),
            ("sport:22", vec![7, 8]),
            ("dport:22", vec![5]),
            ("port:22", vec![5, 7, 8]),
            ("port:80,443,8000-8500", vec![2, 3, 4, 6, 9]),
            ("port:1-65535", all.clone()),
            // addresses
            ("host:93.184.216.34", vec![2]),
            ("host:93.184.216.3", vec![]),
            ("host:203.0.113.1", vec![]),
            ("host:203.0.113.10", vec![5]),
            ("host:203.0.113.", vec![4, 5, 6]),
            ("host:203.0.113.0/24", vec![4, 5, 6]),
            ("host:203.0.113.8/30", vec![4, 5, 6]),
            ("host:203.0.113.8/31", vec![4]),
            ("host:203.0.113.77/0", but(&[9])),
            ("host:192.", vec![7, 8, 11]),
            ("host:19", vec![1, 3, 7, 8, 11]),
            ("host:198.51.100.7", vec![3]),
            ("host:198.51.100.7*", vec![1, 3]),
            ("host:*.7", vec![3]),
            ("src:10.0.", but(&[3, 9, 12])),
            ("dst:10.0.", vec![]),
            ("dst:172.17.0.2", vec![]),
            ("src:172.17.0.2", vec![3]),
            ("host:127.0.0.1", vec![12]),
            ("host:2001:db8:0:1::5", vec![9]),
            ("host:2001:0DB8:0:1:0:0:0:5", vec![9]),
            ("host:[2001:db8:0:1::5]", vec![9]),
            ("host:2001:db8::/32", vec![9]),
            ("host:2001:db9::/32", vec![]),
            ("host:2001:db8:", vec![9]),
            ("host:2001:0db8:", vec![9]),
            ("host:2001:d", vec![9]),
            ("host:2001:db8:0", vec![9]),
            ("host:2001:db8:0:", vec![9]),
            ("host:2001:db8:0:0", vec![]),
            ("host:2001:db8:1", vec![]),
            ("host:26", vec![9]),
            ("host:2606:2800:2", vec![9]),
            ("host:2606:2800:1f", vec![]),
            ("host:2001:db8::", vec![]),
            ("host:2606:", vec![9]),
            ("dst:2606:2800:21f:*", vec![9]),
            ("host:::1", vec![]),
            ("host:::/0", vec![9]),
            // state, protocol, who started it
            ("state:closed", vec![4, 6, 7]),
            ("state:clos", vec![4, 6, 7]),
            ("state:closed,failed", vec![4, 5, 6, 7]),
            ("state:Open", vec![2, 3, 8, 9, 10, 12]),
            ("state:close-wait", vec![11]),
            ("state:CLOSE_WAIT", vec![11]),
            ("state:established", vec![2, 3, 8, 9, 10, 12]),
            ("state:syn", vec![1]),
            ("proto:udp", vec![10]),
            ("proto:TCP", but(&[10])),
            ("is:in", vec![3, 7, 8, 12]),
            ("is:out", but(&[3, 7, 8, 12])),
            ("is:local", vec![12]),
            ("is:ipv6", vec![9]),
            // where: two letters are a country, anything else a part
            ("where:de", vec![4]),
            ("where:DE,us", vec![2, 4]),
            ("where:\"Hetzner Online\"", vec![4]),
            ("where:de,hetzner", vec![]),
            ("where:hetz", vec![4]),
            ("where:AS15133", vec![2]),
            ("where:\u{f6}VERKALIX", vec![5]),
            ("where:edgecast*", vec![]),
            ("where:*edgecast*", vec![2]),
            // more words, and their opposites
            ("process:sshd is:in state:open", vec![8]),
            ("not process:curl", but(&[2])),
            ("-process:curl", but(&[2])),
            ("!process:curl", but(&[2])),
            ("! process:curl", but(&[2])),
            ("NOT process:curl", but(&[2])),
            ("not not process:curl", vec![2]),
            ("not -process:curl", vec![2]),
            ("port:443 not process:curl -where:DE", vec![9]),
            ("process:curl process:wget", vec![]),
            // a program nobody knows fits no word, and so it stays in what is left
            ("not process:*", vec![5, 6, 11]),
            // free text: the program, its container, state, place and both ends
            ("curl", vec![2]),
            ("=curl", vec![2]),
            ("x.py", vec![1]),
            ("4121", vec![2]),
            ("ssh.service", vec![7, 8]),
            ("web", vec![3]),
            ("3f2a91c0", vec![3]),
            ("udp", vec![10]),
            ("failed", vec![5]),
            ("CLOSE-WAIT", vec![11]),
            ("hetzner", vec![4]),
            (":443", vec![2, 4, 9]),
            ("93.184.216.34:443", vec![2]),
            ("203.0.113", vec![4, 5, 6]),
            ("=203.0.113.9", vec![4]),
            ("=203.0.113.9:443", vec![4]),
            ("203.0.113.*", vec![4, 5, 6]),
            ("203.0.113.0/24", vec![4, 5, 6]),
            ("2001:0db8:0:1::5", vec![9]),
            ("2001:db8:", vec![9]),
            ("[2001:db8:0:1::5]:43210", vec![9]),
            ("::5", vec![9]),
            ("::1", vec![]),
            ("dead:beef", vec![]),
            ("\"python3 /tmp/x.py\"", vec![1]),
            ("\"not\"", vec![]),
            // quoted, or as the last word, these are only text
            ("\"or\"", vec![12]),
            ("\"port=443\"", vec![]),
            ("\"unit\" curl", vec![]),
            ("curl user", vec![]),
            ("net curl", vec![]),
            ("\"net\" 10.0.0.0/8", vec![]),
            ("edgecast net", vec![]),
            ("container", vec![]),
            ("process:\"a,b\"", vec![]),
            ("\"port:443\"", vec![]),
            ("session-4 tcp not curl", vec![1, 4]),
        ];
        let wrong: Vec<String> = cases.iter().filter(|(f, want)| ids(f) != *want).map(|(f, want)| format!("{f}: {:?}, expected {want:?}", ids(f))).collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The words for what packets show, on the list looked at closer.
    #[test]
    fn words_for_what_packets_show() {
        let s = crate::sys::conns::sample_closer();
        let ids = |f: &str| {
            let f = filter(f);
            s.rows.iter().filter(|c| f.matches(c, place(c))).map(|c| c.id).collect::<Vec<_>>()
        };
        let cases: Vec<(&str, Vec<u64>)> = vec![
            ("app:tls", vec![2]),
            ("app:TLS", vec![2]),
            ("app:=tls", vec![2]),
            ("app:tls,dns", vec![2, 10]),
            // the whole word is that one; the start of one may be several
            ("app:http", vec![3]),
            ("app:s", vec![7]),
            ("proto:ssh", vec![7]),
            // only its port says that 9 is QUIC: that isn't known
            ("app:quic", vec![]),
            ("proto:udp not app:quic", vec![10]),
            ("quic", vec![9]),
            ("ssh", vec![7, 8]),
            // the word in the column, too
            ("=DNS", vec![10]),
            ("name:example", vec![2, 3, 10]),
            ("name:=www.example.com", vec![2]),
            ("sni:example.com", vec![2]),
            ("domain:*.example", vec![3, 10]),
            ("name:.example.com", vec![2]),
            ("name:.www.example.com", vec![2]),
            ("name:.ample.com", vec![]),
            ("not name:example port:443", vec![4, 9]),
            ("www.example", vec![2]),
            ("iface:eth0", vec![2, 3, 7, 9, 10]),
            ("iface:=eth", vec![]),
            ("vlan:12", vec![9]),
            ("vlan:1-4094", vec![9]),
            ("vlan:13,14", vec![]),
            ("not vlan:12 iface:eth", vec![2, 3, 7, 10]),
        ];
        let wrong: Vec<String> = cases.iter().filter(|(f, want)| ids(f) != *want).map(|(f, want)| format!("{f}: {:?}, expected {want:?}", ids(f))).collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        let mut idle = (*s.rows[9]).clone();
        idle.state = State::Idle;
        assert!(filter("state:idle").matches(&idle, "") && filter("state:i").matches(&idle, "") && !filter("state:open").matches(&idle, ""));
        // which rows are left out only because nobody knows
        let unsure = |f: &str| s.rows.iter().filter(|c| filter(f).unsure(c, place(c))).map(|c| c.id).collect::<Vec<_>>();
        assert_eq!(unsure("app:tls state:open"), [8, 9, 12]);
        assert_eq!(unsure("name:x state:open"), [8, 9, 12]);
        assert_eq!((unsure("iface:x state:open"), unsure("vlan:9 state:open")), (vec![8, 12], vec![8, 12]));
        assert!(unsure("not app:tls").is_empty());
    }

    #[test]
    fn each_mistake_has_its_sentence() {
        let mut wrong = Vec::new();
        for (s, want) in [
            ("proces:curl", "proces:curl: not a word known here. Known: process: pid: unit: user: container: port: sport: dport: host: src: dst: state: proto: app: name: sni: domain: iface: vlan: is: where:. To look for the text itself, quote it"),
            ("web01:443", "not a word known here"),
            ("http://x", "not a word known here"),
            ("port:abc", "port:abc: a port (443), a list (80,443) or a range (8000-8100), from 1 to 65535"),
            ("port:0", "a port (443)"),
            ("sport:65536", "sport:65536: a port (443)"),
            ("port:80,", "a port (443)"),
            ("port:80,,443", "a port (443)"),
            ("port:+80", "a port (443)"),
            ("port:1-2-3", "a port (443)"),
            ("port:99999999999999999999", "a port (443)"),
            ("port:8100-8000", "port:8100-8000: a range goes from the lower number to the higher: 8000-8100"),
            ("port:", "port:: needs a value: port:443"),
            ("process:\"\"", "needs a value: process:curl"),
            ("process:=", "= needs a value after it"),
            ("pid:x", "pid:x: a process ID (4121)"),
            ("pid:4294967296", "a process ID"),
            ("user:nobodyhere", "user:nobodyhere: no account of that name in /etc/passwd; the number of any user works"),
            ("host:10.0.0.0/33", "host:10.0.0.0/33: after the / of this network goes a number from 0 to 32"),
            ("host:2001:db8::/129", "from 0 to 128"),
            ("host:10.0.0.0/", "from 0 to 32"),
            ("host:10.0.0.0/+8", "from 0 to 32"),
            ("host:10.0.0/8", "host:10.0.0/8: a network is a whole address and its bits"),
            ("host:/8", "a network is a whole address"),
            ("10.0.0.0/33", "10.0.0.0/33: after the / of this network goes a number from 0 to 32"),
            ("host:example.com", "host:example.com: an address (10.0.0.5, fe80::1), a network (10.0.0.0/8, 2001:db8::/32) or the start of an address (10.0.); names aren't looked up"),
            ("host:10.999.", "an address (10.0.0.5"),
            ("host:10.0.0.0.", "an address (10.0.0.5"),
            ("host:010.0.0.1", "an address (10.0.0.5"),
            ("host:12345:", "an address (10.0.0.5"),
            ("host:10.0.0.5:443", "an address without its port: host:10.0.0.5 port:443"),
            ("dst:[::1]:443", "an address without its port: host:::1 port:443"),
            ("host:fe80::1%eth0", "without its zone"),
            ("fe80::1%eth0", "without its zone"),
            ("state:lost", "state:lost: new, open, ending, closed, failed, idle, or the kernel's word (ESTAB, SYN-SENT"),
            ("state:open,", "new, open, ending"),
            ("state:time-wait", "state:time-wait: TIME-WAIT isn't listed: both ends have closed"),
            ("state:t", "TIME-WAIT isn't listed"),
            ("state:TIME_W", "TIME-WAIT isn't listed"),
            ("state:timewait", "state:closed has those that closed while the list ran"),
            ("state:open,time-wait", "TIME-WAIT isn't listed"),
            ("proto:icmp", "proto:icmp: tcp or udp, or a protocol, or several with commas: dns, mdns"),
            ("app:https", "app:https: a protocol, or several with commas: dns, mdns, llmnr, tls, http, ssh"),
            ("app:tls,", "a protocol, or several with commas"),
            ("app:", "app:: needs a value: app:tls, app:dns,quic"),
            ("name:a,b", "one at a time"),
            ("vlan:x", "vlan:x: the number of a VLAN (12)"),
            ("vlan:4096", "the number of a VLAN (12)"),
            ("app tls", "app: the value goes right after a colon: app:tls, app:dns,quic"),
            // what other filters take, which was looked for as text and never found
            ("port:80 or port:443", "or: every word must hold; ports go in a list: port:80,443. Quote it to look for the text itself"),
            ("port:80 AND is:out", "AND: every word must hold"),
            ("port:80 && is:out", "&&: every word must hold"),
            ("port:80 || is:out", "||: every word must hold"),
            ("( port:80 )", "(: every word must hold"),
            ("port:80 )", "): every word must hold"),
            ("port 443", "port: the value goes right after a colon: port:443, port:80,443,8000-8100. Quote it to look for the text itself"),
            ("not port 443", "port: the value goes right after a colon"),
            ("-Host 10.0.0.5", "-Host: the value goes right after a colon: host:10.0.0.5"),
            ("process curl", "process: the value goes right after a colon: process:curl"),
            ("port=443", "port=443: the value goes right after a colon: port:443"),
            ("Dst=10.0.0.5", "Dst=10.0.0.5: the value goes right after a colon: dst:10.0.0.0/8"),
            ("port!=22", "port!=22: the value goes right after a colon: port:443"),
            ("net 10.0.0.0/8", "net: the value goes right after a colon: host:10.0.0.5, host:10.0.0.0/8"),
            ("not net fe80::/10 is:out", "net: the value goes right after a colon"),
            ("portrange 8000-8100", "portrange: the value goes right after a colon: port:443, port:80,443,8000-8100"),
            // one name each
            ("process:python3,curl", "process:python3,curl: one at a time; quote a comma that belongs to the name"),
            ("container:web,db", "one at a time"),
            ("unit:=a,b", "one at a time"),
            ("is:up", "is:up: is: takes out, in (who started it), local (both ends on this machine) or ipv6"),
            ("not", "not: needs a word after it"),
            ("curl NOT", "NOT: needs a word after it"),
            ("-", "-: needs a word right after it"),
            ("curl -", "-: needs a word right after it"),
            ("process:\"a b", "process:a b: the quote (\") isn't closed"),
            ("\"\"", "nothing between the quotes"),
            ("port:80 state:x", "state:x: "),
            ("\u{1b}[31m:x", "\u{fffd}[31m:x: not a word known here"),
        ] {
            match Filter::parse_with(s, &|| PASSWD.into()) {
                Ok(f) => wrong.push(format!("{s}: read as {f:?}")),
                Err(e) if !e.contains(want) => wrong.push(format!("{s}: {e}\n  expected: {want}")),
                Err(_) => {}
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // a long word is cut in its error, and so is the number of words
        assert!(Filter::parse(&format!("{}:x", "z".repeat(5000))).unwrap_err().len() < 400);
        assert_eq!(Filter::parse(&"a ".repeat(65)).unwrap_err(), "64 words at most");
        assert!(Filter::parse(&"a ".repeat(64)).is_ok());
    }

    /// An end the kernel forgot (port 0, no address) fits no word.
    #[test]
    fn what_the_kernel_forgot_fits_nothing() {
        let c = Conn { local: "0.0.0.0:0".parse().unwrap(), remote: "203.0.113.11:0".parse().unwrap(), ..(*sample().rows[5]).clone() };
        for (f, want) in [("host:203.0.113.11", true), ("203.0.113.11", true), ("host:0.0.0.0/1", false), ("src:0.0.0.0", false), ("0.0.0.0", false), (":0", false), ("port:1-65535", false), ("host:0*", false)] {
            assert_eq!(filter(f).matches(&c, ""), want, "{f}");
        }
    }

    /// The start of an IPv6 address, as a number: zeros that the text leaves out begin it too.
    #[test]
    fn the_start_of_an_ipv6_address() {
        for (f, want) in [("2001:db8:0", [true, true, true, false]), ("2001:db8:0:", [true, true, true, false]), ("2001:db8:0:0", [true, false, true, false]), ("2001:db8:0:1", [false, true, false, false]), ("2001:db8:0:0:9", [false, false, true, false]), ("2001:d", [true; 4]), ("2001:db8:f", [false, false, false, true]), ("2001:db8:f0", [false, false, false, true]), ("2001:db8:0f00", [false, false, false, true]), ("2001:db8:f000", [false; 4]), ("2001", [true; 4]), ("2", [true; 4]), ("200", [true; 4]), ("fe80", [false; 4])] {
            let a = address(&f.chars().map(|c| (c, false)).collect::<Vec<_>>(), f).unwrap();
            assert_eq!(["2001:db8::5", "2001:db8:0:1::5", "2001:db8:0:0:9::2", "2001:db8:f00::1"].map(|ip| a.fits(ip.parse().unwrap())), want, "{f}");
        }
        // a group that is all digits of the next is no start of an IPv4 address
        assert!(!start6("fe80").unwrap().fits("254.128.0.1".parse().unwrap()));
    }

    /// Which rows only an unknown program, user, port or direction keeps out.
    #[test]
    fn what_a_filter_cannot_tell() {
        let ids = |f: &str| {
            let f = filter(f);
            sample().rows.iter().filter(|c| f.unsure(c, place(c))).map(|c| c.id).collect::<Vec<_>>()
        };
        for (f, want) in [
            // 5 and 6 were gone before their program could be looked up; of 11 the user is known
            ("process:curl", vec![5, 6]),
            ("pid:4121", vec![5, 6]),
            ("unit:ssh", vec![5, 6]),
            ("process:curl state:failed", vec![5]),
            ("process:curl dport:8443", vec![6]),
            ("process:curl port:1", vec![]),
            ("curl", vec![5, 6]),
            ("python3 not is:local", vec![5, 6]),
            // a number and an address would have been found
            ("4121", vec![]),
            ("10.0.0.7", vec![]),
            ("10.9.0.0/16", vec![]),
            ("beef", vec![]),
            // what must not hold is never open, and nothing is where all words hold
            ("not process:curl", vec![]),
            ("not user:root", vec![]),
            ("state:failed", vec![]),
            ("", vec![]),
            ("user:33", vec![]),
            ("container:web", vec![]),
            ("is:in", vec![]),
        ] {
            assert_eq!(ids(f), want, "{f}");
        }
        let c = (*sample().rows[5]).clone();
        let who = |w: Who| Conn { who: w, ..c.clone() };
        let forgot = Conn { local: "0.0.0.0:0".parse().unwrap(), remote: "203.0.113.11:0".parse().unwrap(), ..c.clone() };
        let far = |engine, ns| who(Who { place: Place { ns, engine, name: "nsid 3".into(), ..Default::default() }, ..Default::default() });
        for (c, f, want) in [
            (who(Who { how: How::NotYet, ..Default::default() }), "process:curl", true),
            (who(Who { how: How::Unseen, ..Default::default() }), "process:curl", true),
            // these are answers, and the second is always told
            (who(Who { how: How::Nobody, ..Default::default() }), "process:curl", false),
            (who(Who { how: How::NeedsRoot, uid: Some(33), ..Default::default() }), "process:curl", false),
            (who(Who { how: How::NeedsRoot, uid: Some(33), ..Default::default() }), "user:root", false),
            (who(Who::default()), "user:root", true),
            (who(Who::default()), "user:root is:in", false),
            (Conn { out: None, ..c.clone() }, "is:out", true),
            (Conn { out: None, ..c.clone() }, "is:in dport:8443", true),
            (Conn { out: None, ..c.clone() }, "not is:in", false),
            (forgot.clone(), "dport:443", true),
            (forgot.clone(), "port:443", true),
            (forgot.clone(), "sport:443", true),
            (forgot.clone(), "src:10.0.0.5", true),
            (forgot.clone(), "dst:10.0.0.5", false),
            (forgot, "dport:443 dst:10.0.0.5", false),
            (c.clone(), "dport:443", false),
            // only a namespace that isn't read leaves the container open
            (far("namespace", 0), "container:web", true),
            (far("namespace", 7), "container:web", false),
            (far("", 0), "container:web", false),
        ] {
            assert_eq!(filter(f).unsure(&c, ""), want, "{f}: {c:?}");
        }
    }

    /// Accounts are read only for `user:` with a name.
    #[test]
    fn accounts_are_read_only_when_asked_for() {
        assert!(Filter::parse_with("process:curl user:33 root", &|| panic!("read")).is_ok());
    }

    #[test]
    fn what_a_filter_says_about_itself() {
        assert!(filter("").is_empty() && filter(" ") == Filter::default() && !filter("x").is_empty());
        for (s, place, local) in [("port:443", false, false), ("where:de", true, false), ("curl", true, false), ("is:local", false, true), ("not is:local", false, false), ("host:127.0.0.1", false, true), ("host:127.", false, true), ("host:127", false, true), ("host:::1", false, true), ("host:127.0.0.0/8", false, true), ("127.0.0.1", true, true), ("::1", true, true), ("host:0.0.0.0/0", false, false), ("-host:127.0.0.1", false, false)] {
            let f = filter(s);
            assert_eq!((f.needs_place(), f.wants_local()), (place, local), "{s}");
        }
    }

    #[test]
    fn what_a_filter_needs_to_know() {
        for (s, place, container) in [("port:443", (false, false), false), ("where:de", (true, false), false), ("where:hetzner", (false, true), false), ("where:hetzner not where:de,us", (true, true), false), ("hetzner", (false, false), true), ("container:web", (false, false), true)] {
            let f = filter(s);
            assert_eq!((f.wants_where(), f.wants_container()), (place, container), "{s}");
        }
    }

    #[test]
    fn a_pattern_goes_back_as_a_shell_does() {
        for (p, h, want) in [("a*b*c", "aXbYbZc", true), ("a*b*c", "aXbYbZ", false), ("*", "x", true), ("**x", "yyx", true), ("a?c", "abc", true), ("a?c", "ac", false), ("*ab", "aab", true), ("*\u{e9}?", "CAF\u{c9}S", true), ("x*", "", false)] {
            let t = text(&p.chars().map(|c| (c, false)).collect::<Vec<_>>()).unwrap();
            assert_eq!(t.fits(h), want, "{p} on {h}");
        }
        // a pattern made to take long doesn't
        let p = text(&"a*".repeat(500).chars().chain(['b']).map(|c| (c, false)).collect::<Vec<_>>()).unwrap();
        assert!(!p.fits(&"a".repeat(20_000)));
    }

    /// Whatever is typed is read or refused, and what is read can be asked: random pieces of filters.
    #[test]
    fn nothing_typed_makes_it_panic() {
        const PIECES: [&str; 57] = ["app", "name", "domain", "iface", "vlan", "tls", "dns", ".example.com", "and ", "(", "port ", "process", "pid", "user", "container", "port", "host", "src", "state", "is", "where", "proto", ":", ":", ":", "::", "=", "*", "?", "-", "!", "not ", "\"", " ", " ", ",", "/", "/8", "/129", "[", "]", ".", "10.", "255", "4294967296", "fe80", "2001:db8", "%", "\u{130}", "\u{df}", "\u{1f642}", "\u{0}", "\u{1b}", "syn", "closed", "out", "a"];
        let s = crate::sys::conns::sample_closer();
        let (mut x, mut read) = (0x9E37_79B9_7F4A_7C15u64, 0);
        for _ in 0..30_000 {
            let mut t = String::new();
            for _ in 0..1 + x % 9 {
                (x, _) = (x.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F), 0);
                t.push_str(PIECES[(x >> 33) as usize % PIECES.len()]);
            }
            match Filter::parse_with(&t, &|| PASSWD.into()) {
                Ok(f) => {
                    read += 1;
                    for c in &s.rows {
                        let place = "SE \u{d6}rebro \u{130}";
                        assert!(!(f.matches(c, place) && f.unsure(c, place)), "{t:?}");
                    }
                }
                Err(e) => assert!(!e.is_empty() && !e.chars().any(char::is_control), "{t:?}: {e:?}"),
            }
        }
        assert!(read > 3_000, "only {read} could be read");
    }

    /// Every word there is has an example, and the example can be read.
    #[test]
    fn the_examples_can_be_read() {
        for w in WORDS {
            for e in example(w).split(", ").map(|e| e.split(' ').next().unwrap()).filter(|e| e.contains(':')) {
                assert!(e.starts_with(w), "{w}: {e}");
                filter(e);
            }
        }
    }
}
