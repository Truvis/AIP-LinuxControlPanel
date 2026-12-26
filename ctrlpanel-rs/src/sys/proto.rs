// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What a connection speaks: one table (`APPS`) of recognisers, one for each protocol. Each
//! looks at what follows the TCP or UDP header of one packet and keeps nothing between packets;
//! what the connection was before comes in `Ctx::known`.
//!
//! Three rules:
//! - Signatures come before ports. A recogniser speaks only when the bytes have the protocol's
//!   shape, and then its word is sure, on any port unless its own text says otherwise. When none
//!   does, the port gives a guess that is never sure. So a VPN on port 443 is not called QUIC.
//! - The bytes are a stranger's. Every read is checked (`get`), every loop has an end, and a
//!   length that a packet claims is compared with what is there, never used to reserve memory.
//! - Nothing secret leaves. `note` is made of our own words, numbers and addresses, or of words
//!   looked up in our own lists. The few texts taken from the wire (names of hosts, NetBIOS
//!   names, the type of an SSDP device, the version of an SSH server) must have the letters such
//!   a text has, or are left out. Passwords, user names, queries, keys, topics, communities, paths and
//!   arguments are stepped over. `payload_ok` says for which protocols the raw bytes may be shown.
//!
//! Lengths are compared with the end of the payload, so a packet must come whole: a capture that
//! keeps only the first octets of each packet misses the larger ones.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};

use crate::sys::decode::{App, Ctx, NameBy, Seen};

const TCP: u8 = 6;
const UDP: u8 = 17;

/// Every protocol known, with the ports it usually has: IANA's (https://www.iana.org/assignments/service-names-port-numbers),
/// and by custom 3128, 6443, 6771, 6881 to 6889, 8443 and 51820. Filter words, help and completions come from here.
///
/// `payload_ok` is false where the bytes can hold a password, a key, a query, a user's name or
/// file, or whatever a tunnel carries: DHCP hands telephones addresses with a password in them,
/// STUN's TURN carries other traffic, OpenVPN may run without encryption, a NetBIOS session
/// carries file sharing.
pub static APPS: &[App] = &[
    App { word: "dns", label: "DNS", tcp: &[53], udp: &[53], payload_ok: true, test: dns },
    App { word: "mdns", label: "mDNS", tcp: &[], udp: &[5353], payload_ok: true, test: mdns },
    App { word: "llmnr", label: "LLMNR", tcp: &[5355], udp: &[5355], payload_ok: true, test: llmnr },
    App { word: "tls", label: "TLS", tcp: &[443, 465, 636, 853, 990, 993, 995, 5061, 5671, 6443, 8443, 8883], udp: &[], payload_ok: true, test: tls },
    App { word: "http", label: "HTTP", tcp: &[80, 3128, 8080], udp: &[], payload_ok: false, test: http },
    App { word: "ssh", label: "SSH", tcp: &[22], udp: &[], payload_ok: true, test: ssh },
    App { word: "dhcp", label: "DHCP", tcp: &[], udp: &[67, 68], payload_ok: false, test: dhcp },
    App { word: "ntp", label: "NTP", tcp: &[], udp: &[123], payload_ok: true, test: ntp },
    App { word: "quic", label: "QUIC", tcp: &[], udp: &[443, 853, 8443], payload_ok: true, test: quic },
    App { word: "mysql", label: "MySQL", tcp: &[3306], udp: &[], payload_ok: false, test: mysql },
    App { word: "postgresql", label: "PostgreSQL", tcp: &[5432], udp: &[], payload_ok: false, test: postgresql },
    App { word: "redis", label: "Redis", tcp: &[6379], udp: &[], payload_ok: false, test: redis },
    App { word: "mqtt", label: "MQTT", tcp: &[1883], udp: &[], payload_ok: false, test: mqtt },
    App { word: "ftp", label: "FTP", tcp: &[21], udp: &[], payload_ok: false, test: ftp },
    App { word: "wireguard", label: "WireGuard", tcp: &[], udp: &[51820], payload_ok: true, test: wireguard },
    App { word: "openvpn", label: "OpenVPN", tcp: &[1194], udp: &[1194], payload_ok: false, test: openvpn },
    App { word: "snmp", label: "SNMP", tcp: &[], udp: &[161, 162], payload_ok: false, test: snmp },
    App { word: "stun", label: "STUN", tcp: &[3478], udp: &[3478], payload_ok: false, test: stun },
    App { word: "bittorrent", label: "BitTorrent", tcp: &[6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889], udp: &[6771, 6881], payload_ok: false, test: bittorrent },
    App { word: "ssdp", label: "SSDP", tcp: &[], udp: &[1900], payload_ok: false, test: ssdp },
    App { word: "netbios", label: "NetBIOS", tcp: &[139], udp: &[137, 138], payload_ok: false, test: netbios },
];

/// The note where another protocol's connection turns to TLS: the packet itself is TLS then.
pub const INSIDE_TLS: &str = "inside TLS from here on";

/// How the pages write a protocol's word; "" for one that isn't in the table.
pub fn label(word: &str) -> &'static str {
    APPS.iter().find(|a| a.word == word).map_or("", |a| a.label)
}

/// What this payload is, or None. `ctx.known` must hold only what was recognised for sure: the
/// recogniser it names then also takes the messages that say little by themselves (data packets,
/// one-octet answers). The caller keeps a sure word; an unsure one gives way to a sure one. An
/// empty note says nothing new, so the last one stays.
pub fn recognise(payload: &[u8], ctx: &Ctx) -> Option<Seen> {
    if payload.is_empty() {
        return None;
    }
    if let Some(w) = ctx.known {
        let own = APPS.iter().find(|a| a.word == w).and_then(|a| (a.test)(payload, ctx));
        if own.is_some() {
            return own;
        }
        // these turn to TLS in the middle of a connection (or carry it, HTTP's CONNECT), and stay what they are
        if matches!(w, "mysql" | "postgresql" | "ftp" | "http") && tls(payload, ctx).is_some() {
            return Some(seen(w, INSIDE_TLS));
        }
    }
    let by_shape = APPS.iter().filter(|a| ctx.known != Some(a.word)).find_map(|a| (a.test)(payload, ctx));
    if by_shape.is_some() || ctx.known.is_some() {
        return by_shape;
    }
    // the server's port first; the other end's too, unless the start of a TCP connection was seen (over UDP the first
    // packet seen may well be an answer)
    let ports = match ctx.to_server {
        Some(true) if ctx.l4 == TCP => [ctx.dport, 0],
        Some(false) if ctx.l4 == TCP => [ctx.sport, 0],
        Some(false) => [ctx.sport, ctx.dport],
        _ => [ctx.dport, ctx.sport],
    };
    let app = ports.iter().filter(|p| **p != 0).find_map(|p| APPS.iter().find(|a| match ctx.l4 {
        TCP => a.tcp.contains(p),
        UDP => a.udp.contains(p),
        _ => false,
    }))?;
    // a short header has 0 and 1 as its top bits, and at least 21 octets, or its number could not be hidden (RFC 9000 17.3.1, RFC 9001 5.4.2)
    if app.word == "quic" && (payload[0] & 0xc0 != 0x40 || payload.len() < 21) {
        return None;
    }
    Some(Seen { sure: false, ..seen(app.word, "by its port only") })
}

/// May the octets of a payload be shown, when this is what was recognised in it? Not when only its port says what it is: plain HTTP on
/// port 8443 is called TLS then, and the second segment of a form with a password has no other mark.
pub fn may_show(seen: Option<&Seen>) -> bool {
    seen.is_some_and(|s| s.sure && APPS.iter().any(|a| a.word == s.word && a.payload_ok))
}

fn seen(word: &'static str, note: impl Into<String>) -> Seen {
    Seen { word, sure: true, note: note.into(), names: vec![], answers: vec![], question: None, reply: false }
}

/// The same for a message that only the side that was asked sends.
fn answer(word: &'static str, note: impl Into<String>) -> Seen {
    Seen { reply: true, ..seen(word, note) }
}

/// Is the server's end on one of these ports (either end over UDP, or where it isn't known which is the server)?
fn on(c: &Ctx, ports: &[u16]) -> bool {
    let sure = c.to_server.filter(|_| c.l4 == TCP);
    (sure != Some(false) && ports.contains(&c.dport)) || (sure != Some(true) && ports.contains(&c.sport))
}

/// Does it go to the server: known from the start of the connection, else by the port.
fn up(c: &Ctx, ports: &[u16]) -> Option<bool> {
    match (c.to_server, ports.contains(&c.dport), ports.contains(&c.sport)) {
        (None, true, false) => Some(true),
        (None, false, true) => Some(false),
        (t, ..) => t,
    }
}

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn le16(b: &[u8], i: usize) -> Option<u16> {
    be16(b, i).map(u16::swap_bytes)
}

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?))
}

/// Are these octets there, and all zero?
fn zero(b: &[u8], from: usize, to: usize) -> bool {
    b.get(from..to).is_some_and(|x| x.iter().all(|c| *c == 0))
}

fn printable(b: &[u8]) -> bool {
    b.iter().all(|c| (0x20..0x7f).contains(c))
}

fn find(b: &[u8], what: &[u8]) -> Option<usize> {
    b.windows(what.len()).position(|w| w == what)
}

/// A number in decimal digits, `max` of them at most, and what follows it.
fn number(b: &[u8], max: usize) -> Option<(u32, &[u8])> {
    let n = b.iter().take(max).take_while(|c| c.is_ascii_digit()).count();
    let v = std::str::from_utf8(b.get(..n)?).ok()?.parse().ok()?;
    Some((v, &b[n..]))
}

/// The header lines after the first: name and value, 64 lines and 4 KiB at most. A line without its
/// end is left out: half a host is another host.
fn headers(b: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let lines = b[..b.len().min(4096)].split_inclusive(|c| *c == b'\n').skip(1).take(64).map_while(|l| l.strip_suffix(b"\n")).map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    lines.take_while(|l| !l.is_empty()).filter_map(|l| l.iter().position(|c| *c == b':').map(|i| (&l[..i], l[i + 1..].trim_ascii())))
}

// ---- DNS, mDNS, LLMNR

/// A name in a DNS message (RFC 1035 3.1, 4.1.4) and where it ends: 255 octets at most, in small
/// letters, an odd octet as \xHH. A pointer must lead to "a prior occurrence", so further back each time.
fn dns_name(b: &[u8], at: usize) -> Option<(String, usize)> {
    let (mut out, mut pos, mut after, mut octets, mut jumps) = (String::new(), at, None, 0, 0);
    let mut low = at;
    loop {
        let l = usize::from(*b.get(pos)?);
        match l {
            0 => return Some((out, after.unwrap_or(pos + 1))),
            1..=63 => {
                octets += l + 1;
                if octets > 254 {
                    return None;
                }
                if !out.is_empty() {
                    out.push('.');
                }
                for &c in b.get(pos + 1..pos + 1 + l)? {
                    if c.is_ascii_graphic() && c != b'.' && c != b'\\' {
                        out.push(char::from(c.to_ascii_lowercase()));
                    } else {
                        out.push_str("\\x");
                        out.extend([c >> 4, c & 15].map(|d| char::from(b"0123456789abcdef"[usize::from(d)])));
                    }
                }
                pos += 1 + l;
            }
            0xc0.. => {
                let to = (l & 0x3f) << 8 | usize::from(*b.get(pos + 1)?);
                after.get_or_insert(pos + 2);
                jumps += 1;
                if to >= low || jumps > 16 {
                    return None;
                }
                (low, pos) = (to, to);
            }
            _ => return None,
        }
    }
}

/// The next label of a name; empty at its end, None when it is broken. `low` is the lowest place a pointer has led to so far.
fn dns_label<'a>(b: &'a [u8], pos: &mut usize, low: &mut usize) -> Option<&'a [u8]> {
    // each pointer leads further back, so it ends; 16 at most
    for _ in 0..17 {
        let l = usize::from(*b.get(*pos)?);
        match l {
            0 => return Some(&[]),
            1..=63 => {
                let label = b.get(*pos + 1..*pos + 1 + l)?;
                *pos += 1 + l;
                return Some(label);
            }
            0xc0.. => {
                let to = (l & 0x3f) << 8 | usize::from(*b.get(*pos + 1)?);
                if to >= *low {
                    return None;
                }
                (*low, *pos) = (to, to);
            }
            _ => return None,
        }
    }
    None
}

/// Do two names in a message say the same (RFC 1035 2.3.3: capitals count as small letters)? Nothing is written out for it: a
/// packet of 600 octets can hold a long name 32 times, and that took ten times as long.
fn dns_same(b: &[u8], x: usize, y: usize) -> bool {
    let (mut x, mut y, mut lx, mut ly) = (x, y, x, y);
    // a name has 254 octets at most, so 127 labels
    for _ in 0..128 {
        match (dns_label(b, &mut x, &mut lx), dns_label(b, &mut y, &mut ly)) {
            (Some([]), Some([])) => return true,
            (Some(p), Some(q)) if p.eq_ignore_ascii_case(q) => {
                // from here on they are the same octets
                if x == y {
                    return true;
                }
            }
            _ => return false,
        }
    }
    false
}

/// Where a name ends, without reading it: 128 labels at most, then a zero or a pointer.
fn dns_skip(b: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        match usize::from(*b.get(at)?) {
            0 => return Some(at + 1),
            l @ 1..=63 => at += 1 + l,
            0xc0.. => return Some(at + 2),
            _ => return None,
        }
    }
    None
}

struct Dns {
    id: u16,
    reply: bool,
    opcode: u16,
    rcode: u16,
    /// the counts of the header: questions, answers, authority, additional
    counts: [u16; 4],
    /// the names asked for, 4 at most, with type and class
    asked: Vec<(String, u16, u16)>,
    /// the addresses given for the first of them, 16 at most
    ips: Vec<IpAddr>,
    /// records read, 64 at most
    records: usize,
    /// everything counted was read and nothing follows
    whole: bool,
}

/// A DNS message (RFC 1035 4.1). None where the questions can't be read.
fn dns_read(b: &[u8]) -> Option<Dns> {
    let (id, fl) = (be16(b, 0)?, be16(b, 2)?);
    let counts = [be16(b, 4)?, be16(b, 6)?, be16(b, 8)?, be16(b, 10)?];
    // bit 6 "must be zero" (4.1.1); more than these belong to no real message
    if fl & 0x40 != 0 || counts[0] > 64 || counts[1..].iter().any(|n| *n > 1024) {
        return None;
    }
    let (mut pos, mut asked) = (12, vec![]);
    for i in 0..counts[0] {
        let p = dns_skip(b, pos)?;
        let (t, class) = (be16(b, p)?, be16(b, p + 2)?);
        // IN, CH, HS, NONE, ANY; the top bit is mDNS's own (RFC 6762 5.4)
        if !matches!(class & 0x7fff, 1 | 3 | 4 | 254 | 255) {
            return None;
        }
        if i < 4 {
            asked.push((dns_name(b, pos)?.0, t, class));
        }
        pos = p + 4;
    }
    let all = counts[1..].iter().map(|n| usize::from(*n)).sum::<usize>();
    let (mut records, mut ips) = (0, vec![]);
    // where the name stands that is looked for
    let mut want = (!asked.is_empty()).then_some(12);
    while records < all.min(64) {
        let Some(p) = dns_skip(b, pos) else { break };
        let (Some(t), Some(len)) = (be16(b, p), be16(b, p + 8)) else { break };
        let Some(data) = b.get(p + 10..p + 10 + usize::from(len)) else { break };
        // an address counts only for the name asked for, or for what that one is another name of. Names are compared only for
        // these, and for 32 at most: following pointers takes time
        let wanted = matches!(t, 1 | 5 | 28) && records < usize::from(counts[1]).min(32) && ips.len() < 16;
        if wanted && want.is_some_and(|w| dns_same(b, pos, w)) {
            match t {
                5 => want = Some(p + 10),
                1 => ips.extend(<[u8; 4]>::try_from(data).map(IpAddr::from)),
                _ => ips.extend(<[u8; 16]>::try_from(data).map(IpAddr::from)),
            }
        }
        pos = p + 10 + data.len();
        records += 1;
    }
    let whole = records == all && pos == b.len();
    Some(Dns { id, reply: fl & 0x8000 != 0, opcode: fl >> 11 & 15, rcode: fl & 15, counts, asked, ips, records, whole })
}

/// https://www.iana.org/assignments/dns-parameters : the types that are asked for.
const DNS_TYPES: [(u16, &str); 20] = [
    (1, "A"), (2, "NS"), (5, "CNAME"), (6, "SOA"), (12, "PTR"), (15, "MX"), (16, "TXT"), (28, "AAAA"), (33, "SRV"), (35, "NAPTR"),
    (43, "DS"), (47, "NSEC"), (48, "DNSKEY"), (52, "TLSA"), (64, "SVCB"), (65, "HTTPS"), (251, "IXFR"), (252, "AXFR"), (255, "ANY"), (257, "CAA"),
];
const RCODES: [&str; 11] = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"];

/// `names` are the names asked for, not the name of either end.
fn dns_seen(word: &'static str, m: Dns) -> Seen {
    let mut note = String::from(match (m.opcode, m.reply) {
        (4, _) => "zone changed",
        (5, _) => "update",
        (_, true) => "answer",
        _ => "query",
    });
    if let Some((_, t, _)) = m.asked.first() {
        let _ = match DNS_TYPES.iter().find(|x| x.0 == *t) {
            Some((_, n)) => write!(note, " {n}"),
            None => write!(note, " type {t}"),
        };
    }
    if m.reply {
        let _ = match RCODES.get(usize::from(m.rcode)) {
            Some(&"NOERROR") => write!(note, ", {} record{}", m.counts[1], if m.counts[1] == 1 { "" } else { "s" }),
            Some(r) => write!(note, ", {r}"),
            None => write!(note, ", error {}", m.rcode),
        };
    }
    let first = m.asked.first().map(|q| q.0.clone()).filter(|n| !n.is_empty());
    Seen {
        reply: m.reply,
        names: m.asked.into_iter().filter(|q| !q.0.is_empty()).map(|q| (NameBy::Dns, q.0)).collect(),
        answers: first.iter().flat_map(|n| m.ips.iter().map(|ip| (*ip, n.clone()))).collect(),
        question: first.map(|n| (m.id, n)),
        ..seen(word, note)
    }
}

/// The port that decides between DNS and its kin: where a question goes, where an answer comes from.
/// A client may ask from any port, 5353 as well.
fn dns_port(b: &[u8], c: &Ctx) -> u16 {
    if b.get(2).is_some_and(|x| x & 0x80 != 0) { c.sport } else { c.dport }
}

/// DNS over UDP or, with two octets of length in front, TCP (RFC 1035 4.2). Away from port 53 the
/// message must be a plain question of a type we know, or its answer, read to the last octet.
fn dns(b: &[u8], c: &Ctx) -> Option<Seen> {
    let m = if c.l4 == TCP { b.get(2..)? } else { b };
    let port = dns_port(m, c);
    let home = port == 53 || c.known == Some("dns");
    let m = match (c.l4, usize::from(be16(b, 0)?)) {
        (UDP, _) => m,
        (TCP, n) if n >= 12 && (n == m.len() || home) => &m[..n.min(m.len())],
        _ => return None,
    };
    // mDNS and LLMNR are below; NetBIOS writes its names the same way, on its port or with its letters
    if matches!(port, 137 | 5353 | 5355) || be16(m, 4)? > 1 || nb_name(m, 12).is_some() {
        return None;
    }
    let m = dns_read(m)?;
    let one = m.counts[0] == 1;
    let fits = if home {
        // a server that could not read the question answers without it
        matches!(m.opcode, 0 | 2 | 4 | 5) && (one || (m.reply && m.rcode != 0 && m.whole))
    } else {
        let plain = m.asked.first().is_some_and(|q| !q.0.is_empty() && q.2 == 1 && DNS_TYPES.iter().any(|t| t.0 == q.1));
        plain && m.whole && m.opcode == 0 && (m.reply || (m.counts[1], m.counts[2]) == (0, 0))
    };
    fits.then(|| dns_seen("dns", m))
}

/// Multicast DNS: port 5353 only (RFC 6762 5), with opcode and rcode zero (18.3, 18.11).
fn mdns(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != UDP || !(dns_port(b, c) == 5353 || c.known == Some("mdns")) {
        return None;
    }
    let m = dns_read(b)?;
    (m.opcode == 0 && m.rcode == 0 && (!m.asked.is_empty() || m.records > 0)).then(|| dns_seen("mdns", m))
}

/// Link-local multicast name resolution: DNS messages on port 5355 with exactly one question (RFC 4795 2.1).
fn llmnr(b: &[u8], c: &Ctx) -> Option<Seen> {
    let b = if c.l4 == TCP { b.get(2..)? } else { b };
    if !(dns_port(b, c) == 5355 || c.known == Some("llmnr")) || be16(b, 4)? != 1 {
        return None;
    }
    let m = dns_read(b)?;
    (m.opcode == 0).then(|| dns_seen("llmnr", m))
}

// ---- TLS, HTTP, SSH, DHCP, NTP, QUIC

/// TLS records (RFC 8446 5.1): a hello, or records that end where the segment ends, or any on a port
/// of TLS or in a connection known as TLS. Names are read elsewhere: a ClientHello may come in pieces.
fn tls(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != TCP {
        return None;
    }
    let mut pos = 0;
    // 16 records at most
    for _ in 0..16 {
        let (Some(t), Some(v), Some(l)) = (b.get(pos), be16(b, pos + 1), be16(b, pos + 3)) else { break };
        let (l, body) = (usize::from(l), b.get(pos + 5..).unwrap_or(&[]));
        // a record's text has 2^14 octets at most, 2048 more when encrypted (RFC 5246 6.2.3)
        let fits = (0x0300..=0x0304).contains(&v) && l <= 0x4800 && match t {
            20 => l == 1 && body.first().is_none_or(|x| *x == 1),
            21 => l == 2 || (18..=128).contains(&l),
            22 => l >= 4,
            23 => l >= 16,
            _ => false,
        };
        if !fits {
            // what was read so far ended in the middle of something else
            return None;
        }
        // hello: type, 24 bits of length, then the version, never above 1.2 here (RFC 8446 4.1.2)
        if pos == 0 && *t == 22 && matches!(body.first(), Some(1 | 2)) && body.get(1) == Some(&0) && be16(body, 4).is_some_and(|v| (0x0300..=0x0303).contains(&v)) {
            return Some(if body[0] == 1 { seen("tls", "ClientHello") } else { answer("tls", "ServerHello") });
        }
        pos += 5 + l;
        if pos >= b.len() {
            break;
        }
    }
    (pos == b.len() || pos > 0 && (c.known == Some("tls") || on(c, APPS.iter().find(|a| a.word == "tls")?.tcp))).then(|| seen("tls", ""))
}

/// RFC 9110 9.3, PATCH (RFC 5789) and WebDAV's (RFC 4918 9).
const METHODS: [&[u8]; 16] = [
    b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE", b"PROPFIND", b"PROPPATCH", b"MKCOL", b"COPY", b"MOVE", b"LOCK", b"UNLOCK",
];

/// A host as in the Host header (RFC 9110 7.2), without its port: an address in brackets, or
/// letters, digits, dot, hyphen and underscore. Anything else is no name of a host and is dropped.
fn host(v: &[u8]) -> Option<String> {
    if let Some(v6) = v.strip_prefix(b"[") {
        let v6 = &v6[..v6.iter().position(|c| *c == b']')?];
        return std::str::from_utf8(v6).ok()?.parse::<Ipv6Addr>().ok().map(|a| a.to_string());
    }
    let name = v.split(|c| *c == b':').next()?;
    let port = v.get(name.len() + 1..).unwrap_or(&[]);
    let fits = (1..=253).contains(&name.len()) && name.iter().all(|c| c.is_ascii_alphanumeric() || b".-_".contains(c)) && port.iter().all(u8::is_ascii_digit);
    fits.then(|| name.iter().map(|c| char::from(c.to_ascii_lowercase())).collect())
}

/// HTTP/1 (RFC 9112 3 and 4) and the first line of HTTP/2 (RFC 9113 3.4): the method or the status,
/// the Host. Never the path: it can hold a token, before a "?" as well as after it.
fn http(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != TCP {
        return None;
    }
    if b.starts_with(b"PRI * HTTP/2.0\r\n") {
        return Some(seen("http", "HTTP/2"));
    }
    if let Some(r) = b.strip_prefix(b"HTTP/1.") {
        let ([b'0' | b'1', b' '], r) = r.split_at_checked(2)? else { return None };
        let (status, _) = number(r, 3).filter(|n| (100..1000).contains(&n.0))?;
        return Some(answer("http", status.to_string()));
    }
    let method = METHODS.iter().find(|m| b.starts_with(m) && b.get(m.len()) == Some(&b' '))?;
    let head = &b[..b.len().min(4096)];
    let line = head.split(|c| *c == b'\n').next()?;
    let target = &line[method.len() + 1..];
    if line.len() < head.len() {
        let t = target.strip_suffix(b"\r").unwrap_or(target);
        let (_, end) = t.split_at_checked(t.len().checked_sub(9)?)?;
        if !end.starts_with(b" HTTP/1.") {
            return None;
        }
    } else if head.len() < 512 || !(target.starts_with(b"/") || target.starts_with(b"http://")) || !target.iter().all(u8::is_ascii_graphic) {
        // no end of the line: only a very long address looks like that
        return None;
    }
    let (mut name, mut login) = (None, false);
    for (k, v) in headers(b) {
        if k.eq_ignore_ascii_case(b"host") {
            name = host(v);
        } else if k.eq_ignore_ascii_case(b"authorization") || k.eq_ignore_ascii_case(b"proxy-authorization") {
            // RFC 7617: name and password, only turned into base64
            login |= v.get(..6).is_some_and(|x| x.eq_ignore_ascii_case(b"basic "));
        }
    }
    if name.is_none() && *method == b"CONNECT" {
        name = host(target.split(|c| *c == b' ').next()?);
    }
    let mut s = seen("http", String::from_utf8_lossy(method));
    if login {
        s.note += ", login in the clear";
    }
    s.names.extend(name.map(|n| (NameBy::Http, n)));
    Some(s)
}

/// SSH's first line, "SSH-protoversion-softwareversion comments" (RFC 4253 4.2): the software.
fn ssh(b: &[u8], c: &Ctx) -> Option<Seen> {
    let r = b.strip_prefix(b"SSH-2.0-").or_else(|| b.strip_prefix(b"SSH-1.99-")).or_else(|| b.strip_prefix(b"SSH-1.5-"))?;
    let end = r.iter().position(|c| b" \r\n".contains(c));
    let r = &r[..end.unwrap_or(0)];
    let fits = r.len() <= 48 && r.iter().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(c));
    (c.l4 == TCP).then(|| seen("ssh", if fits { String::from_utf8_lossy(r) } else { "".into() }))
}

/// DHCP (RFC 2131 2, 3): 236 octets, the magic cookie, options. The type of message only: other
/// options hold host names, and addresses with passwords for telephones to start from.
fn dhcp(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != UDP || !matches!(b.first(), Some(1 | 2)) || b.get(2).is_none_or(|l| *l > 16) || be32(b, 236)? != 0x6382_5363 {
        return None;
    }
    let (mut pos, mut kind) = (240, 0);
    for _ in 0..64 {
        // RFC 2132 3.1, 3.2, 9.6: 0 fills up, 255 ends, 53 is the type
        match (b.get(pos), b.get(pos + 1), b.get(pos + 2)) {
            (Some(0), ..) => pos += 1,
            (Some(53), Some(1), Some(t)) => kind = *t,
            (Some(o), Some(l), _) if *o != 255 => pos += 2 + usize::from(*l),
            _ => break,
        }
        if kind != 0 {
            break;
        }
    }
    let note = ["", "DISCOVER", "OFFER", "REQUEST", "DECLINE", "ACK", "NAK", "RELEASE", "INFORM"].get(usize::from(kind)).copied().unwrap_or("");
    Some(Seen { reply: b[0] == 2, ..seen("dhcp", note) })
}

/// NTP on port 123 (RFC 5905 7.3): 48 octets and perhaps more in fours, with values a clock has. Its
/// control messages (modes 6 and 7) have another shape and stay the port's guess.
fn ntp(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != UDP || !on(c, &[123]) || b.len() < 48 || !b.len().is_multiple_of(4) {
        return None;
    }
    let (version, mode, stratum) = (b[0] >> 3 & 7, b[0] & 7, b[1]);
    // the delay and the dispersion are 16.16 seconds, 16 at most (MAXDISP)
    if !(1..=4).contains(&version) || !(1..=5).contains(&mode) || stratum > 16 || be16(b, 4)? > 16 || be16(b, 8)? > 16 {
        return None;
    }
    let role = ["", "active", "passive", "client", "server", "broadcast"][usize::from(mode)];
    let mut note = format!("version {version}, {role}");
    if mode == 4 {
        let _ = write!(note, ", stratum {stratum}");
    }
    Some(Seen { reply: mode == 4, ..seen("ntp", note) })
}

/// QUIC's number of 1, 2, 4 or 8 octets (RFC 9000 16) and where it ends.
fn varint(b: &[u8], i: usize) -> Option<(u64, usize)> {
    let n = 1usize << (*b.get(i)? >> 6);
    let v = b.get(i..i + n)?.iter().fold(0, |v, c| v << 8 | u64::from(*c));
    Some((v & (u64::MAX >> (66 - 8 * n)), i + n))
}

/// QUIC by its long header (RFC 9000 17.2; version 2 counts its types from another start, RFC 9369
/// 3.2; the drafts 29 to 34 have version 1's layout). A short header says nothing by itself: it
/// counts only in a connection already known.
fn quic(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != UDP {
        return None;
    }
    let first = *b.first()?;
    if first & 0x80 == 0 {
        return (first & 0x40 != 0 && c.known == Some("quic")).then(|| seen("quic", ""));
    }
    let version = be32(b, 1)?;
    let to = usize::from(*b.get(5)?);
    let from = usize::from(*b.get(6 + to)?);
    let at = 7 + to + from;
    if to > 20 || from > 20 {
        return None;
    }
    let v = match version {
        0 => {
            // 17.2.1: the versions the server speaks, here with one that we know
            let list = b.get(at..)?;
            let known = list.as_chunks::<4>().0.iter().take(64).any(|v| matches!(u32::from_be_bytes(*v), 1 | 0x6b33_43cf | 0xff00_001d..=0xff00_0022));
            return (known && list.len().is_multiple_of(4) && list.len() <= 256).then(|| answer("quic", "version negotiation"));
        }
        1 => "version 1".to_string(),
        0x6b33_43cf => "version 2".to_string(),
        0xff00_001d..=0xff00_0022 => format!("draft {}", version & 0xff),
        _ => return None,
    };
    if first & 0x40 == 0 {
        return None;
    }
    let kind = usize::from(first >> 4 & 3);
    let kind = if version == 0x6b33_43cf { ["Retry", "Initial", "0-RTT", "Handshake"][kind] } else { ["Initial", "0-RTT", "Handshake", "Retry"][kind] };
    if kind == "Retry" {
        // a token, then 16 octets that prove it; no length (17.2.5)
        return (b.len() > at + 16).then(|| answer("quic", format!("{v}, Retry")));
    }
    let at = if kind == "Initial" {
        let (token, p) = varint(b, at)?;
        p.checked_add(usize::try_from(token).ok()?)?
    } else {
        at
    };
    // the length covers the number, the content and 16 octets that prove it
    let (len, at) = varint(b, at)?;
    (len >= 20 && len <= b.len().saturating_sub(at) as u64).then(|| seen("quic", format!("{v}, {kind}")))
}

// ---- databases and brokers

/// MySQL and MariaDB. Every packet: 3 octets of length, low first, a number, then the content.
/// https://github.com/mysql/mysql-server sql/auth/sql_authentication.cc (HandshakeV10), sql-common/client.cc
/// (SSLRequest, HandshakeResponse41), sql/protocol_classic.cc (ERR_Packet), include/mysql_com.h (flags);
/// https://mariadb.com/docs/server/reference/clientserver-protocol/1-connecting/connection
fn mysql(b: &[u8], c: &Ctx) -> Option<Seen> {
    let n = usize::from(le16(b, 0)?) | usize::from(*b.get(2)?) << 16;
    let (seq, p) = (*b.get(3)?, b.get(4..)?);
    if c.l4 != TCP || n != p.len() {
        return None;
    }
    let to_server = up(c, &[3306]);
    if seq == 0 && p.first() == Some(&10) && to_server != Some(true) {
        // the greeting: version of the server, 0, number, 8 octets of scramble, 0, flags, ...
        let v = &p[1..p.len().min(81)];
        let v = &v[..v.iter().position(|c| *c == 0)?];
        let i = v.len() + 2;
        let flags = le16(p, i + 13)?;
        // 0x200: the protocol of 4.1. Of the ten reserved octets MariaDB uses the last four
        if !printable(v) || !v.first()?.is_ascii_digit() || p.get(i + 12) != Some(&0) || flags & 0x200 == 0 || !zero(p, i + 21, i + 27) {
            return None;
        }
        // MariaDB before 11 puts "5.5.5-" in front of its own version
        let maria = find(v, b"MariaDB").is_some();
        let v = v.strip_prefix(b"5.5.5-").filter(|_| maria).unwrap_or(v);
        let v: String = v.iter().take(12).take_while(|c| c.is_ascii_digit() || **c == b'.').map(|c| char::from(*c)).collect();
        return Some(answer("mysql", format!("{} {v}, {}", if maria { "MariaDB" } else { "MySQL" }, if flags & 0x800 != 0 { "TLS offered" } else { "no TLS" })));
    }
    if seq == 1 && p.len() >= 32 && zero(p, 9, 28) && to_server != Some(false) {
        let flags = le16(p, 0)?;
        if flags & 0x200 != 0 && p.len() == 32 && flags & 0x800 != 0 {
            return Some(seen("mysql", "TLS asked for"));
        }
        // the user's name stands at 32 and ends with a zero; it stays there
        if flags & 0x200 != 0 && p.len() > 33 && p[32..].iter().take(256).any(|c| *c == 0) {
            return Some(seen("mysql", "login in the clear"));
        }
    }
    // an error: 0xff, its number (the server's start at 1000), text
    let code = le16(p, 1)?;
    (p[0] == 0xff && (1000..10_000).contains(&code) && p.len() > 9 && printable(&p[3..9]) && to_server != Some(true)).then(|| answer("mysql", format!("error {code}")))
}

/// PostgreSQL. The first messages: 4 octets of length, then a code or the version. Later ones: a letter, the length, the content.
/// https://www.postgresql.org/docs/current/protocol-message-formats.html , src/include/libpq/pqcomm.h (codes, 10,000 octets at most)
fn postgresql(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != TCP {
        return None;
    }
    let to_server = up(c, &[5432]);
    if to_server != Some(false) && b.len() >= 8 && be32(b, 0)? as usize == b.len() {
        match be32(b, 4)? {
            80_877_103 if b.len() == 8 => return Some(seen("postgresql", "TLS asked for")),
            80_877_104 if b.len() == 8 => return Some(seen("postgresql", "GSS encryption asked for")),
            80_877_102 if (16..=268).contains(&b.len()) => return Some(seen("postgresql", "cancel request")),
            // 3.0, 3.2, and 3.9999, which only tests the server; 3.1 was skipped
            v @ (0x0003_0000 | 0x0003_0001 | 0x0003_0002 | 0x0003_270f) if b.len() <= 10_000 && b.ends_with(&[0, 0]) => {
                // names and values in turns, "user" among the names
                let mut texts = b.get(8..b.len() - 1).unwrap_or(&[]).split(|c| *c == 0);
                while let Some(name) = texts.next() {
                    if name == b"user" {
                        return Some(seen("postgresql", format!("protocol 3.{}", v & 0xffff)));
                    }
                    texts.next();
                }
            }
            _ => {}
        }
    }
    if to_server == Some(true) {
        return None;
    }
    if b.len() == 1 && c.known == Some("postgresql") {
        // one octet answers the wish for encryption
        return Some(answer("postgresql", match b[0] {
            b'S' => "TLS granted",
            b'G' => "GSS encryption granted",
            b'N' => "encryption refused",
            _ => return None,
        }));
    }
    let len = be32(b, 1)? as usize;
    let p = b.get(5..len.checked_add(1)?)?;
    match b[0] {
        b'R' => {
            let how = match (be32(p, 0)?, p.len()) {
                (0, 4) => "login accepted",
                (3, 4) => "password in the clear asked for",
                (5, 8) => "MD5 password asked for",
                (7, 4) => "GSSAPI login asked for",
                (9, 4) => "SSPI login asked for",
                (10, 6..) if p[4..].starts_with(b"SCRAM-SHA-") => "SCRAM login asked for",
                (10, 6..) if p[4..].starts_with(b"OAUTHBEARER") => "OAuth login asked for",
                _ => return None,
            };
            Some(answer("postgresql", how))
        }
        b'E' => {
            // fields: a letter, a text, 0. The severity (S) comes first; C is the SQLSTATE, five digits or capitals
            let mut fields = p.split(|c| *c == 0).take(20);
            let first = fields.next()?;
            let state = fields.find_map(|f| f.strip_prefix(b"C"))?;
            let fits = first.starts_with(b"S") && state.len() == 5 && state.iter().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
            fits.then(|| answer("postgresql", format!("error {}", String::from_utf8_lossy(state))))
        }
        _ => None,
    }
}

/// The commands of Redis 7.4 and 8.0 and of Valkey 8.0 (src/commands.def in each), in order.
#[rustfmt::skip]
const REDIS: [&str; 254] = [
    "ACL", "APPEND", "ASKING", "AUTH", "BGREWRITEAOF", "BGSAVE", "BITCOUNT", "BITFIELD", "BITFIELD_RO", "BITOP", "BITPOS", "BLMOVE", "BLMPOP", "BLPOP", "BRPOP", "BRPOPLPUSH", "BZMPOP",
    "BZPOPMAX", "BZPOPMIN", "CLIENT", "CLUSTER", "COMMAND", "CONFIG", "COPY", "DBSIZE", "DEBUG", "DECR", "DECRBY", "DEL", "DISCARD", "DUMP", "ECHO", "EVAL", "EVALSHA", "EVALSHA_RO",
    "EVAL_RO", "EXEC", "EXISTS", "EXPIRE", "EXPIREAT", "EXPIRETIME", "FAILOVER", "FCALL", "FCALL_RO", "FLUSHALL", "FLUSHDB", "FUNCTION", "GEOADD", "GEODIST", "GEOHASH", "GEOPOS",
    "GEORADIUS", "GEORADIUSBYMEMBER", "GEORADIUSBYMEMBER_RO", "GEORADIUS_RO", "GEOSEARCH", "GEOSEARCHSTORE", "GET", "GETBIT", "GETDEL", "GETEX", "GETRANGE", "GETSET", "HDEL", "HELLO",
    "HEXISTS", "HEXPIRE", "HEXPIREAT", "HEXPIRETIME", "HGET", "HGETALL", "HGETDEL", "HGETEX", "HINCRBY", "HINCRBYFLOAT", "HKEYS", "HLEN", "HMGET", "HMSET", "HPERSIST", "HPEXPIRE",
    "HPEXPIREAT", "HPEXPIRETIME", "HPTTL", "HRANDFIELD", "HSCAN", "HSET", "HSETEX", "HSETNX", "HSTRLEN", "HTTL", "HVALS", "INCR", "INCRBY", "INCRBYFLOAT", "INFO", "KEYS", "LASTSAVE",
    "LATENCY", "LCS", "LINDEX", "LINSERT", "LLEN", "LMOVE", "LMPOP", "LOLWUT", "LPOP", "LPOS", "LPUSH", "LPUSHX", "LRANGE", "LREM", "LSET", "LTRIM", "MEMORY", "MGET", "MIGRATE",
    "MODULE", "MONITOR", "MOVE", "MSET", "MSETNX", "MULTI", "OBJECT", "PERSIST", "PEXPIRE", "PEXPIREAT", "PEXPIRETIME", "PFADD", "PFCOUNT", "PFDEBUG", "PFMERGE", "PFSELFTEST", "PING",
    "PSETEX", "PSUBSCRIBE", "PSYNC", "PTTL", "PUBLISH", "PUBSUB", "PUNSUBSCRIBE", "QUIT", "RANDOMKEY", "READONLY", "READWRITE", "RENAME", "RENAMENX", "REPLCONF", "REPLICAOF", "RESET",
    "RESTORE", "RESTORE-ASKING", "ROLE", "RPOP", "RPOPLPUSH", "RPUSH", "RPUSHX", "SADD", "SAVE", "SCAN", "SCARD", "SCRIPT", "SDIFF", "SDIFFSTORE", "SELECT", "SENTINEL", "SET", "SETBIT",
    "SETEX", "SETNX", "SETRANGE", "SHUTDOWN", "SINTER", "SINTERCARD", "SINTERSTORE", "SISMEMBER", "SLAVEOF", "SLOWLOG", "SMEMBERS", "SMISMEMBER", "SMOVE", "SORT", "SORT_RO", "SPOP",
    "SPUBLISH", "SRANDMEMBER", "SREM", "SSCAN", "SSUBSCRIBE", "STRLEN", "SUBSCRIBE", "SUBSTR", "SUNION", "SUNIONSTORE", "SUNSUBSCRIBE", "SWAPDB", "SYNC", "TIME", "TOUCH", "TTL", "TYPE",
    "UNLINK", "UNSUBSCRIBE", "UNWATCH", "WAIT", "WAITAOF", "WATCH", "XACK", "XADD", "XAUTOCLAIM", "XCLAIM", "XDEL", "XGROUP", "XINFO", "XLEN", "XPENDING", "XRANGE", "XREAD",
    "XREADGROUP", "XREVRANGE", "XSETID", "XTRIM", "ZADD", "ZCARD", "ZCOUNT", "ZDIFF", "ZDIFFSTORE", "ZINCRBY", "ZINTER", "ZINTERCARD", "ZINTERSTORE", "ZLEXCOUNT", "ZMPOP", "ZMSCORE",
    "ZPOPMAX", "ZPOPMIN", "ZRANDMEMBER", "ZRANGE", "ZRANGEBYLEX", "ZRANGEBYSCORE", "ZRANGESTORE", "ZRANK", "ZREM", "ZREMRANGEBYLEX", "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE", "ZREVRANGE",
    "ZREVRANGEBYLEX", "ZREVRANGEBYSCORE", "ZREVRANK", "ZSCAN", "ZSCORE", "ZUNION", "ZUNIONSTORE",
];

/// Redis and Valkey (https://redis.io/docs/latest/develop/reference/protocol-spec/). A command is an array of texts:
/// `*N`, then for each text `$length` and the text. Its first text must be in our list, and only
/// that is shown. An answer can look the same, so a command is named only towards the server.
fn redis(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != TCP {
        return None;
    }
    let to_server = up(c, &[6379]);
    let known = |w: &[u8]| {
        // the longest command has 20 letters
        let w = std::str::from_utf8(w.get(..w.len().min(24))?).ok()?.to_ascii_uppercase();
        REDIS.binary_search(&w.as_str()).ok().map(|i| REDIS[i])
    };
    if let Some(r) = b.strip_prefix(b"*") {
        let (n, r) = number(r, 7)?;
        let (len, r) = number(r.strip_prefix(b"\r\n$")?, 2)?;
        let r = r.strip_prefix(b"\r\n")?;
        let word = r.get(..len as usize)?;
        if n == 0 || !r[len as usize..].starts_with(b"\r\n") {
            return None;
        }
        let word = known(word)?;
        // HELLO 3 AUTH name password, too
        let login = word == "AUTH" || (word == "HELLO" && n > 3);
        return Some(match to_server {
            Some(true) if login => seen("redis", format!("{word}, login in the clear")),
            Some(true) => seen("redis", word),
            _ => seen("redis", ""),
        });
    }
    if !(on(c, &[6379]) || c.known == Some("redis")) || !b.ends_with(b"\r\n") {
        return None;
    }
    let first = b.split(|c| b" \r".contains(c)).next()?;
    if to_server != Some(true) {
        const ERRORS: [&str; 16] = [
            "ERR", "NOAUTH", "WRONGPASS", "NOPERM", "WRONGTYPE", "MOVED", "ASK", "LOADING", "READONLY", "MISCONF", "OOM", "BUSY", "NOSCRIPT", "EXECABORT", "CLUSTERDOWN", "MASTERDOWN",
        ];
        if let Some(e) = first.strip_prefix(b"-").and_then(|f| ERRORS.iter().find(|e| e.as_bytes() == f)) {
            return Some(answer("redis", *e));
        }
        if matches!(first, b"+OK" | b"+PONG" | b"+QUEUED") {
            return Some(answer("redis", ""));
        }
    }
    // a command as a person types it, on one line
    let word = known(first).filter(|_| to_server == Some(true))?;
    Some(seen("redis", if word == "AUTH" { "AUTH, login in the clear" } else { word }))
}

/// MQTT (https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html 2.2, 3.1 and 3.2; 5.0 the same; 3.1:
/// https://public.dhe.ibm.com/software/dw/webservices/ws-mqtt/mqtt-v3r1.html). CONNECT: type, length, name and level of the protocol, flags, keep alive.
fn mqtt(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != TCP {
        return None;
    }
    // the length: 7 bits an octet, low first, 4 octets at most (2.2.3)
    let (mut len, mut i) = (0, 1);
    loop {
        let x = *b.get(i)?;
        len |= usize::from(x & 0x7f) << (7 * (i - 1));
        i += 1;
        if x & 0x80 == 0 {
            break;
        }
        if i > 4 {
            return None;
        }
    }
    let p = b.get(i..)?;
    if b[0] == 0x20 && (c.known == Some("mqtt") || on(c, &[1883])) && up(c, &[1883]) != Some(true) {
        // CONNACK: whether a session was kept, then the result; more follows only in 5.0
        let (session, code) = (*p.first()?, *p.get(1)?);
        let fits = match len {
            2 => code <= 5,
            // 5.0: from 128 on it is refused; then the properties behind their length
            _ => (code == 0 || code >= 128) && len > 2 && p.get(2).is_some_and(|x| usize::from(*x) == len - 3 || (*x >= 128 && len > 131)),
        };
        if !fits || session > 1 || len > p.len() || (c.known.is_none() && len != p.len()) {
            return None;
        }
        return Some(answer("mqtt", match (code, len) {
            (0, _) => "login accepted".to_string(),
            (4, 2) | (134, _) => "wrong user or password".to_string(),
            (5, 2) | (135, _) => "not authorised".to_string(),
            _ => format!("refused ({code})"),
        }));
    }
    let (level, r) = p.strip_prefix(b"\x00\x04MQTT").or_else(|| p.strip_prefix(b"\x00\x06MQIsdp"))?.split_first()?;
    let version = match (level & 0x7f, p[1]) {
        // brokers that join each other set the top bit (mosquitto, lib/send_connect.c)
        (3, 6) => "3.1",
        (4, 4) => "3.1.1",
        (5, 4) => "5.0",
        _ => return None,
    };
    let (flags, alive) = (*r.first()?, be16(r, 1)?);
    // bit 0 is reserved; quality 3 doesn't exist; without a will neither quality nor retain (3.1.2)
    if b[0] != 0x10 || flags & 1 != 0 || flags & 0x18 == 0x18 || (flags & 4 == 0 && flags & 0x38 != 0) || len < usize::from(p[1]) + 8 {
        return None;
    }
    let login = if flags & 0xc0 != 0 { ", login in the clear" } else { ", no login" };
    Some(seen("mqtt", format!("version {version}, keep alive {alive} s{login}")))
}

/// The commands of RFC 959 4.1, 2228 3, 2389 3 and 4, 2428 2 and 3, 3659 3 to 7.
const FTP: [&str; 44] = [
    "ABOR", "ACCT", "ADAT", "ALLO", "APPE", "AUTH", "CCC", "CDUP", "CWD", "DELE", "EPRT", "EPSV", "FEAT", "HELP", "LIST", "MDTM", "MKD", "MLSD", "MLST", "MODE", "NLST", "NOOP",
    "OPTS", "PASS", "PASV", "PBSZ", "PORT", "PROT", "PWD", "QUIT", "REIN", "REST", "RETR", "RMD", "RNFR", "RNTO", "SITE", "SIZE", "STAT", "STOR", "STRU", "SYST", "TYPE", "USER",
];

/// FTP's control connection (RFC 959 4, 5.3; RFC 4217; RFC 2428): whole lines. Away from port 21 only the lines that
/// no other protocol has, and a greeting that names FTP. The argument of a command is never shown: people type passwords where the user name goes.
fn ftp(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != TCP || !b.first()?.is_ascii_alphanumeric() {
        return None;
    }
    let home = on(c, &[21]) || c.known == Some("ftp");
    let to_server = up(c, &[21]);
    let head = &b[..b.len().min(1024)];
    let line = head.split(|c| *c == b'\n').next().filter(|l| l.len() < head.len())?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if !line.is_ascii() || line.len() > 512 {
        return None;
    }
    let (word, arg) = line.split_at(line.iter().position(|c| *c == b' ').unwrap_or(line.len()));
    if to_server != Some(true) && line.len() > 3 {
        // a reply: three digits, a space, or a hyphen when more lines follow (4.2)
        let code = number(line, 3).filter(|n| (100..660).contains(&n.0) && n.1.len() == line.len() - 3 && matches!(n.1.first(), Some(b' ' | b'-'))).map(|n| n.0);
        // 227 ... (h1,h2,h3,h4,p1,p2) and 229 ... (|||port|) say where the data goes
        let inside = line.split(|c| *c == b'(').nth(1).and_then(|x| x.split(|c| *c == b')').next()).unwrap_or(&[]);
        let place = match code {
            Some(227) => inside.split(|c| *c == b',').filter(|n| number(n, 3).is_some_and(|v| v.0 < 256 && v.1.is_empty())).count() == 6,
            Some(229) => inside.strip_prefix(b"|||").and_then(|x| number(x, 5)).is_some_and(|v| v.1 == b"|"),
            _ => false,
        };
        // a mail server greets with 220 as well, and may have "ftp" in its name
        let greeting = if code == Some(220) { head.to_ascii_uppercase() } else { vec![] };
        let (names_it, mail) = (find(&greeting, b"FTP").is_some(), find(&greeting, b"SMTP").is_some());
        if let Some(n) = code.filter(|_| place || ((home || names_it) && !mail)) {
            return Some(answer("ftp", format!("reply {n}")));
        }
    }
    if to_server == Some(false) {
        return None;
    }
    let word = std::str::from_utf8(word).ok()?.to_ascii_uppercase();
    let word = FTP[FTP.binary_search(&word.as_str()).ok()?];
    let arg = arg.trim_ascii();
    let tls = word == "AUTH" && (arg.eq_ignore_ascii_case(b"TLS") || arg.eq_ignore_ascii_case(b"SSL"));
    if !(home || tls || (matches!(word, "PASV" | "EPSV" | "FEAT") && arg.is_empty())) {
        return None;
    }
    Some(seen("ftp", match word {
        "AUTH" if tls => "TLS asked for",
        "USER" if arg.eq_ignore_ascii_case(b"anonymous") || arg.eq_ignore_ascii_case(b"ftp") => "anonymous login",
        "USER" => "login in the clear",
        w => w,
    }))
}

// ---- tunnels

/// WireGuard (https://www.wireguard.com/protocol/ ; Linux drivers/net/wireguard/messages.h): a type and three zero octets. Its
/// three handshake messages have fixed lengths. A data packet begins with "4, 0, 0, 0" and nothing
/// else, so it counts only in a connection already known. Its length is a multiple of 16 only as
/// long as the padding fits into the tunnel's MTU (send.c, calculate_skb_padding), so that isn't asked.
fn wireguard(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != UDP || !zero(b, 1, 4) {
        return None;
    }
    match (b[0], b.len()) {
        (1, 148) => Some(seen("wireguard", "handshake")),
        (2, 92) => Some(answer("wireguard", "handshake answered")),
        (3, 64) => Some(answer("wireguard", "cookie, the other end is busy")),
        (4, 32..) if c.known == Some("wireguard") => Some(seen("wireguard", "data")),
        _ => None,
    }
}

/// OpenVPN (https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html 4, 5 and 6.2; src/openvpn/ssl_pkt.h): an opcode in the upper
/// five bits and a key number, 0 at the start; then the client's session number, 8 octets. TCP puts two octets of
/// length in front. Only a client's first packet is known by its shape; the rest counts in a known connection.
fn openvpn(b: &[u8], c: &Ctx) -> Option<Seen> {
    let b = if c.l4 == TCP { b.get(2..2 + usize::from(be16(b, 0)?))? } else { b };
    let op = *b.first()? >> 3;
    if c.known == Some("openvpn") {
        return Some(match op {
            7 | 10 => seen("openvpn", "client starts"),
            8 => answer("openvpn", "server answers"),
            3 => seen("openvpn", "new key"),
            4 | 5 | 11..=14 => seen("openvpn", "handshake"),
            6 | 9 => seen("openvpn", "data"),
            _ => return None,
        });
    }
    // the packet's number (replay_packet_id: from 1; 0x0f on top offers early negotiation) and a clock after 2010
    let numbered = |i: usize| be32(b, i).is_some_and(|n| matches!(n >> 24, 0 | 0x0f) && (1..=64).contains(&(n & 0xff_ffff))) && be32(b, i + 4).is_some_and(|t| t >= 1_262_304_000);
    let how = match (b[0], b.len()) {
        // nothing acknowledged, packet 0
        (0x38, 14) if zero(b, 9, 14) => "without a shared key",
        // tls-crypt hides those five octets behind a tag of 32
        (0x38, 54) if numbered(9) => "tls-crypt",
        // tls-auth: a digest first, of 16 to 64 octets
        (0x38, n) if [16, 20, 28, 32, 48, 64].iter().any(|h| n == 22 + h && numbered(9 + h) && zero(b, 17 + h, n)) => "tls-auth",
        // the client's own key follows, wrapped, its length last (5.4.3)
        (0x50, n) if n > 88 && numbered(9) && be16(b, n - 2) == u16::try_from(n - 54).ok() => "tls-crypt-v2",
        _ => return None,
    };
    matches!(c.l4, TCP | UDP).then(|| seen("openvpn", format!("client starts, {how}")))
}

// ---- management, discovery, sharing

/// One element of BER: its tag, and where its content begins and ends. Only definite lengths, which
/// may be longer than needed (RFC 3417 8).
fn ber(b: &[u8], i: usize) -> Option<(u8, usize, usize)> {
    let (tag, l) = (*b.get(i)?, usize::from(*b.get(i + 1)?));
    let (len, at) = match l {
        0..=0x7f => (l, i + 2),
        0x81..=0x84 => {
            let n = l & 0x7f;
            (b.get(i + 2..i + 2 + n)?.iter().fold(0, |v, c| v << 8 | usize::from(*c)), i + 2 + n)
        }
        _ => return None,
    };
    let end = at.checked_add(len)?;
    (end <= b.len()).then_some((tag, at, end))
}

/// SNMP 1, 2c and 3 (RFC 1157 4, RFC 1901 3, RFC 3416 3, RFC 3412 6). The community is stepped over.
fn snmp(b: &[u8], c: &Ctx) -> Option<Seen> {
    if c.l4 != UDP || b.first() != Some(&0x30) {
        return None;
    }
    let (_, at, end) = ber(b, 0)?;
    let (tag, v, next) = ber(b, at)?;
    if end != b.len() || tag != 2 || next != v + 1 {
        return None;
    }
    let version = b[v];
    let (tag, at, next) = ber(b, next)?;
    if version == 3 {
        // msgID, msgMaxSize, msgFlags (one octet), msgSecurityModel; then the security parameters
        let (t1, _, i) = ber(b, at)?;
        let (t2, _, i) = ber(b, i)?;
        let (t3, flags, i) = ber(b, i)?;
        let (t4, _, last) = ber(b, i)?;
        let (t5, ..) = ber(b, next)?;
        let level = match b.get(flags)? & 3 {
            0 => "not signed, not encrypted",
            1 => "signed, not encrypted",
            3 => "signed and encrypted",
            _ => return None,
        };
        return ((tag, t1, t2, t3, t4, t5) == (0x30, 2, 2, 4, 2, 4) && i == flags + 1 && last == next).then(|| seen("snmp", format!("version 3, {level}")));
    }
    let (pdu, first, last) = ber(b, next)?;
    let name = *["get", "get next", "answer", "set", "trap", "get bulk", "inform", "trap", "report"].get(usize::from(pdu.checked_sub(0xa0)?))?;
    // the old trap (4) exists only in version 1, all after it only in 2c; it begins with an object's number, the others with the request's
    let fits = match version {
        0 => pdu <= 0xa4,
        1 => pdu != 0xa4,
        _ => return None,
    };
    let kind = if pdu == 0xa4 { 6 } else { 2 };
    if !fits || tag != 4 || last != end || ber(b, first)?.0 != kind {
        return None;
    }
    Some(Seen { reply: pdu == 0xa2, ..seen("snmp", format!("version {}, {name}, community in the clear", if version == 0 { "1" } else { "2c" })) })
}

/// STUN and TURN (RFC 8489 5 and 14, RFC 8656 17; methods: https://www.iana.org/assignments/stun-parameters): two zero bits, class
/// and method mixed in 14, the length in fours, the cookie, 12 octets of transaction, attributes.
fn stun(b: &[u8], c: &Ctx) -> Option<Seen> {
    // between two browsers over TCP each message has its length in front (RFC 4571, used by RFC 6544 3)
    let b = if c.l4 == TCP && usize::from(be16(b, 0)?) + 2 == b.len() && be32(b, 6) == Some(0x2112_a442) { &b[2..] } else { b };
    let kind = be16(b, 0)?;
    // TURN's channels carry data in a connection already known (RFC 8656 12.4)
    if c.known == Some("stun") && (0x4000..0x5000).contains(&kind) {
        return Some(seen("stun", "TURN, relayed data"));
    }
    let end = 20 + usize::from(be16(b, 2)?);
    // over TCP more may follow (RFC 8489 6.2.2)
    if !matches!(c.l4, TCP | UDP) || kind & 0xc000 != 0 || !end.is_multiple_of(4) || end > b.len() || (c.l4 == UDP && end != b.len()) || be32(b, 4)? != 0x2112_a442 {
        return None;
    }
    let method = match kind & 0xf | kind >> 1 & 0x70 | kind >> 2 & 0xf80 {
        1 => "Binding",
        3 => "TURN Allocate",
        4 => "TURN Refresh",
        6 => "TURN Send",
        7 => "TURN Data",
        8 => "TURN CreatePermission",
        9 => "TURN ChannelBind",
        10 => "TURN Connect",
        11 => "TURN ConnectionBind",
        12 => "TURN ConnectionAttempt",
        _ => "",
    };
    let class = kind >> 4 & 1 | kind >> 7 & 2;
    let mut note = [method, ["", " indication", " answered", " refused"][usize::from(class)]].concat();
    let mut at = 20;
    // 32 attributes at most: type, length, content, filled up to fours
    for _ in 0..32 {
        let (Some(t), Some(len)) = (be16(b, at), be16(b, at + 2)) else { break };
        let v = b.get(at + 4..at + 4 + usize::from(len)).unwrap_or(&[]);
        match (t, v) {
            // the address the server saw, XORed with the cookie and the transaction (14.2)
            (0x20, [_, family, p1, p2, addr @ ..]) if class == 2 => {
                let port = u16::from_be_bytes([*p1, *p2]) ^ 0x2112;
                let plain: Vec<u8> = addr.iter().zip(&b[4..20]).map(|(a, k)| a ^ k).collect();
                let ip = match family {
                    1 => <[u8; 4]>::try_from(plain).ok().map(IpAddr::from),
                    2 => <[u8; 16]>::try_from(plain).ok().map(IpAddr::from),
                    _ => None,
                };
                let _ = match ip {
                    Some(IpAddr::V6(ip)) => write!(note, ", seen as [{ip}]:{port}"),
                    Some(ip) => write!(note, ", seen as {ip}:{port}"),
                    None => Ok(()),
                };
            }
            // the hundreds, then the rest (14.8)
            (9, [_, _, h, n, ..]) if class == 3 && (3..=6).contains(&(h & 7)) && *n < 100 => {
                let _ = write!(note, " ({})", u16::from(h & 7) * 100 + u16::from(*n));
            }
            _ => {}
        }
        at += 4 + usize::from(len).next_multiple_of(4);
    }
    Some(Seen { reply: class >= 2, ..seen("stun", note) })
}

/// BitTorrent: between peers (BEP 3; inside uTP, BEP 29), its distributed table (BEP 5, BEP 42), trackers over UDP
/// (BEP 15) and the search in the local network (BEP 14): https://www.bittorrent.org/beps/bep_0000.html . What is fetched is never shown.
fn bittorrent(b: &[u8], c: &Ctx) -> Option<Seen> {
    const HELLO: &[u8] = b"\x13BitTorrent protocol";
    // 8 octets of options, 20 that say what is fetched, 20 of the peer's own, which begin with its client
    let peer = |b: &[u8]| seen("bittorrent", ["peer", b.get(48..56).and_then(client).unwrap_or("")].concat());
    match c.l4 {
        TCP => b.starts_with(HELLO).then(|| peer(b)),
        UDP if b.starts_with(b"d") && b.ends_with(b"e") => {
            // the letters stand in order, so a message begins with "a" (asked), "r" (answered), "e" (error) or "ip"
            let starts: [&[u8]; 4] = [b"d1:ad2:id20:", b"d1:rd2:id20:", b"d1:eli", b"d2:ip"];
            let end = &b[b.len().saturating_sub(64)..];
            let kind = [b"1:y1:q", b"1:y1:r", b"1:y1:e"].iter().position(|k| find(end, *k).is_some())?;
            if !starts.iter().any(|s| b.starts_with(s)) {
                return None;
            }
            const ASKED: [(&[u8], &str); 5] = [
                (b"1:q4:ping", "table, ping"),
                (b"1:q9:find_node", "table, looks for a node"),
                (b"1:q9:get_peers", "table, looks for peers"),
                (b"1:q13:announce_peer", "table, announces itself"),
                (b"1:q17:sample_infohashes", "table, asks for samples"),
            ];
            let head = &b[..b.len().min(1500)];
            Some(match kind {
                0 => seen("bittorrent", ASKED.iter().find(|a| find(head, a.0).is_some()).map_or("table", |a| a.1)),
                1 => answer("bittorrent", "table, answer"),
                _ => answer("bittorrent", "table, error"),
            })
        }
        // connect: a fixed number, action 0, a number of its own
        UDP if b.len() == 16 && b.starts_with(&[0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0]) => Some(seen("bittorrent", "tracker asked")),
        // uTP: type 0 (data) and version 1, no extension, 20 octets of header
        UDP if b.starts_with(&[1, 0]) && b.get(20..).is_some_and(|r| r.starts_with(HELLO)) => Some(peer(&b[20..])),
        UDP if b.starts_with(b"BT-SEARCH * HTTP/1.1\r\n") => Some(seen("bittorrent", "looks for peers in this network")),
        _ => None,
    }
}

/// The client by its mark, "-XX1234-" (BEP 20) or aria2's "A2-1-37-0-" (its --peer-id-prefix): only names from our list.
fn client(id: &[u8]) -> Option<&'static str> {
    const CLIENTS: [(&[u8], &str); 12] = [
        (b"qB", ", qBittorrent"),
        (b"TR", ", Transmission"),
        (b"DE", ", Deluge"),
        (b"LT", ", libtorrent"),
        (b"lt", ", libTorrent"),
        (b"UT", ", uTorrent"),
        (b"UW", ", uTorrent Web"),
        (b"AZ", ", Azureus"),
        (b"KT", ", KTorrent"),
        (b"BC", ", BitComet"),
        (b"WW", ", WebTorrent"),
        (b"XL", ", Xunlei"),
    ];
    if id.starts_with(b"A2-") {
        return Some(", aria2");
    }
    let mark = id.strip_prefix(b"-")?.get(..2)?;
    CLIENTS.iter().find(|c| c.0 == mark).map(|c| c.1)
}

/// SSDP (UPnP Device Architecture 2.0, 1.2.2, 1.3.2, 1.3.3: https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf):
/// HTTP's form over UDP, with the headers that make it SSDP. LOCATION is not read: its address can hold a token.
fn ssdp(b: &[u8], c: &Ctx) -> Option<Seen> {
    let kind = [&b"M-SEARCH * HTTP/1.1\r\n"[..], b"NOTIFY * HTTP/1.1\r\n", b"HTTP/1.1 200 OK\r\n"].iter().position(|s| b.starts_with(s))?;
    if c.l4 != UDP {
        return None;
    }
    let get = |name: &str| headers(b).find(|h| h.0.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.1);
    // what is searched or offered: "ssdp:all", "upnp:rootdevice", "urn:domain:device:type:1", or one device by its number
    let what = |v: Option<&[u8]>| match v {
        Some(v) if v.starts_with(b"uuid:") => ", one device".to_string(),
        Some(v) if v.len() <= 100 && v.contains(&b':') && v.iter().all(|c| c.is_ascii_alphanumeric() || b":.-_".contains(c)) => format!(", {}", String::from_utf8_lossy(v)),
        _ => String::new(),
    };
    match kind {
        0 => get("MAN").map(|_| seen("ssdp", format!("search{}", what(get("ST"))))),
        1 => {
            let how = match get("NTS")? {
                b"ssdp:alive" => "offer",
                b"ssdp:byebye" => "goodbye",
                b"ssdp:update" => "change",
                _ => "notice",
            };
            Some(seen("ssdp", format!("{how}{}", what(get("NT")))))
        }
        _ => get("ST").and(get("USN")).map(|_| answer("ssdp", format!("answer{}", what(get("ST"))))),
    }
}

/// A NetBIOS name on the wire: 0x20, then its 16 octets as 32 letters from A to P (RFC 1001 14.1).
fn nb_name(b: &[u8], at: usize) -> Option<[u8; 16]> {
    let l = b.get(at + 1..at + 33).filter(|l| b[at] == 0x20 && l.iter().all(|c| (b'A'..=b'P').contains(c)))?;
    Some(std::array::from_fn(|i| (l[2 * i] - b'A') << 4 | (l[2 * i + 1] - b'A')))
}

/// Such a name as Windows and Samba write it: 15 characters without the spaces that fill it up, then the kind in <>.
/// Kind 03 can be the name of the person logged on, so it is left out
/// (https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nbte/6dbf0972-bb15-4f29-afeb-baaae98416ed).
fn nb_text(n: [u8; 16]) -> String {
    if n[15] == 3 {
        return "a name of kind <03>".into();
    }
    let name: String = n[..15].trim_ascii_end().iter().filter(|c| **c != 0).map(|c| if c.is_ascii_graphic() || *c == b' ' { char::from(*c) } else { '.' }).collect();
    format!("{name}<{:02x}>", n[15])
}

/// NetBIOS over TCP/IP (RFC 1002): names (4.2) and datagrams (4.4) over UDP, sessions (4.3) over TCP, where a request
/// says both names; on port 139 file sharing follows, each message behind four octets.
fn netbios(b: &[u8], c: &Ctx) -> Option<Seen> {
    let home = on(c, &[139]) || c.known == Some("netbios");
    if c.l4 == TCP {
        return match (*b.first()?, be16(b, 2)?) {
            (0x81, 68) if b.get(1) == Some(&0) => nb_name(b, 4).and_then(|to| nb_name(b, 38).map(|_| seen("netbios", format!("session to {}", nb_text(to))))),
            (0x82, 0) if home && b.len() == 4 => Some(answer("netbios", "session accepted")),
            (0x83, 1) if home && b.len() == 5 => Some(answer("netbios", "session refused")),
            (0, _) if home && matches!(b.get(4..8), Some(b"\xffSMB" | b"\xfeSMB" | b"\xfdSMB")) => Some(seen("netbios", "file sharing")),
            _ => None,
        };
    }
    if c.l4 != UDP {
        return None;
    }
    // a datagram: 0x10 to 0x12, the upper flags zero, 14 octets, both names, data that is not looked at
    if matches!(b.first(), Some(0x10..=0x12)) && b.get(1).is_some_and(|f| f & 0xf0 == 0)
        && let Some(from) = nb_name(b, 14)
    {
        return (usize::from(be16(b, 10)?) + 14 == b.len()).then(|| seen("netbios", format!("datagram from {}", nb_text(from))));
    }
    let name = nb_name(b, 12)?;
    // the scope, a name's further parts, up to its zero; then the type: NB, NBSTAT, or in answers also A, NS, NULL
    let (_, at) = dns_name(b, 12)?;
    let (kind, fl) = (be16(b, at)?, be16(b, 2)?);
    let counts: usize = (0..4).filter_map(|i| be16(b, 4 + 2 * i)).map(usize::from).sum();
    if !(1..=8).contains(&counts) || !(matches!(kind, 0x20 | 0x21) || (fl & 0x8000 != 0 && matches!(kind, 1 | 2 | 10))) {
        return None;
    }
    let what = match (fl >> 11 & 15, kind) {
        (0, 0x21) => "status",
        (0, _) => "query",
        (5 | 15, _) => "registration",
        (6, _) => "release",
        (7, _) => "wait",
        (8 | 9, _) => "refresh",
        _ => return None,
    };
    let mut note = format!("{what} {}", nb_text(name));
    if fl & 0x8000 != 0 {
        note += if fl & 15 == 0 { ", answered" } else { ", refused" };
    }
    Some(Seen { reply: fl & 0x8000 != 0, ..seen("netbios", note) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let d: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).map(|c| char::from(c).to_digit(16).unwrap() as u8).collect();
        d.as_chunks::<2>().0.iter().map(|p| p[0] << 4 | p[1]).collect()
    }

    /// A packet from the client, port 40000, to this port, on a connection seen from its start.
    fn to(l4: u8, port: u16) -> Ctx {
        Ctx { l4, sport: 40_000, dport: port, to_server: Some(true), known: None }
    }

    /// The answer to it.
    fn from(l4: u8, port: u16) -> Ctx {
        Ctx { l4, sport: port, dport: 40_000, to_server: Some(false), known: None }
    }

    fn known(c: Ctx, word: &'static str) -> Ctx {
        Ctx { known: Some(word), ..c }
    }

    /// Everything a recogniser gives away, as one text.
    fn all(s: &Seen) -> String {
        format!("{} {} {:?} {:?} {:?}", s.word, s.note, s.names, s.answers, s.question)
    }

    fn note(b: &[u8], c: &Ctx) -> String {
        recognise(b, c).filter(|s| s.sure).map(|s| format!("{}: {}", s.word, s.note)).unwrap_or_default()
    }

    /// A DNS message of one question with these records after it (names written out, no compression).
    fn dns_msg(flags: u16, name: &str, t: u16, records: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let enc = |n: &str| -> Vec<u8> { n.split('.').filter(|l| !l.is_empty()).flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).chain([0]).collect() };
        let mut b = [&[0x12, 0x34][..], &flags.to_be_bytes(), &[0, 1, 0, records.len() as u8, 0, 0, 0, 0], &enc(name), &t.to_be_bytes(), &[0, 1]].concat();
        for (n, t, d) in records {
            b.extend([&enc(n)[..], &t.to_be_bytes(), &[0, 1, 0, 0, 0, 60], &(d.len() as u16).to_be_bytes(), d].concat());
        }
        b
    }

    /// HandshakeResponse41 as sql-common/client.cc of MySQL shows it: user pam, database test.
    const LOGIN: &str = "54000001 8da60f00 00000001 08 0000000000000000000000000000000000000000000000 70616d00 14ab09eef6bcb1323e61143865c0991d957d75d447 7465737400 6d7973716c\
        5f6e61746976655f70617373776f726400";
    /// The greeting of MariaDB 11.8, from a capture.
    const MARIA: &str = "5b0000000a31312e382e31302d4d6172696144422d7562753234303400050000003e3d59275556323400feff2d0200ff81150000000000003d0000004d663d3b4f5c615359483e3a006d79\
        73716c5f6e61746976655f70617373776f726400";
    /// SNMP 3, signed and encrypted, user "canaryuser", from net-snmp.
    const SNMP3: &str = "30818e0201033011020409998028020300ffe3040107020103043f303d041180001f8880302629047af52f6b00000000020101020107040a63616e61727975736572040c4b6bdf2c5ac272\
        8fae3ff3cc04088ff7c855b82d813804351a2acc1a2cf2f2e7a3e14a007c22813e6200e81da84366857584f16cec5f98d8b1dfda15f6745e67cf7d2675c03e0445ec27c6a67d";
    /// RFC 5769 2.1: user evtj:h6vY.
    const STUN_ASK: &str = "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74002400046e0001ff80290008932ff9b151263b36000600096576746a3a683676592020\
        20000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf";
    /// RFC 5769 2.2 and 2.3.
    const STUN_V4: &str = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7802800\
        04c07d4c96";
    const STUN_V6: &str = "010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c9\
        7c8292c275bfe3ed4180280004c8fb0b4c";
    /// The server's Initial of RFC 9001 A.3 and of RFC 9369 A.3, and a Retry, RFC 9001 A.4.
    const QUIC_INITIAL: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3\
        548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";
    const QUIC2_INITIAL: &str = "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17\
        f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca84bed8521e2e140";
    const QUIC_RETRY: &str = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba";
    /// RFC 1001 14.1, there said to be "The NetBIOS name". Two pairs are wrong by the RFC's own rule (GH is "g", HE is "t"); the sixteenth octet is "e".
    const NB_NAME: &str = "FEGHGFCAEOGFHEECEJEPFDCAHEGBGNGF";

    /// One message for each kind that is known by its shape: what it is, the bytes, where it was sent, what must be said.
    /// Those of the ports' own protocols stand on another port on purpose.
    fn vectors() -> Vec<(Vec<u8>, Ctx, &'static str)> {
        let wg = |t: u8, n: usize| [vec![t, 0, 0, 0], vec![0xa5; n - 4]].concat();
        let nbns = [&hex("0c2a011000010000000000002 0")[..], NB_NAME.as_bytes(), &hex("0000200001")].concat();
        let startup = {
            let p = b"\0\x03\0\x02user\0app\0database\0shop\0application_name\0web\0\0";
            [&(p.len() as u32 + 4).to_be_bytes()[..], p].concat()
        };
        let hello = [&hex("160301002f 0100002b 0303")[..], &[7; 32], &hex("00 0002 1301 0100")].concat();
        let dhcp = [&[1, 1, 6, 0][..], &[9; 24], &[0; 208], &hex("63825363 350101 ff")].concat();
        let mut own_key = hex("506e1edbca4d5517ac0f0000016b2ff5d0");
        own_key.resize(54 + 290, 0x77);
        let n = own_key.len();
        own_key[n - 2..].copy_from_slice(&290u16.to_be_bytes());
        vec![
            (dns_msg(0x0100, "www.example.com", 28, &[]), to(UDP, 5300), "dns: query AAAA"),
            (dns_msg(0x8183, "nosuch.example.com", 1, &[]), from(UDP, 53), "dns: answer A, NXDOMAIN"),
            ([&[0, 23][..], &dns_msg(0x0100, "a.lab", 1, &[])].concat(), to(TCP, 53), "dns: query A"),
            (dns_msg(0, "printer.local", 1, &[]), Ctx { l4: UDP, sport: 5353, dport: 5353, to_server: None, known: None }, "mdns: query A"),
            (dns_msg(0, "wpad", 1, &[]), to(UDP, 5355), "llmnr: query A"),
            (hello, to(TCP, 5544), "tls: ClientHello"),
            (hex("1503030002 0100 1503030002 0100"), to(TCP, 9000), "tls: "),
            // RFC 9112 2.1
            (b"GET /hello.txt HTTP/1.1\r\nUser-Agent: curl/7.64.1\r\nHost: www.example.com\r\n\r\n".to_vec(), to(TCP, 9000), "http: GET"),
            (b"HTTP/1.1 302 Found\r\nLocation: /x?token=CanaryPw99\r\n\r\n".to_vec(), from(TCP, 9000), "http: 302"),
            // RFC 4253 4.2
            (b"SSH-2.0-billsSSH_3.6.3q3\r\n".to_vec(), from(TCP, 2222), "ssh: billsSSH_3.6.3q3"),
            (dhcp, to(UDP, 67), "dhcp: DISCOVER"),
            // chrony's question (it says nothing about its clock) and ntpd's answer
            (hex("e3000000000000000000000000000000000000000000000000000000000000000000000000000000eeda77099c7c5000"), to(UDP, 123), "ntp: version 4, client"),
            (hex("240300e700000000000000007f7f0101eeda77085afbda27eeda77099c7c5000eeda77099c802385eeda77099cde6390"), from(UDP, 123), "ntp: version 4, server, stratum 3"),
            (hex(QUIC_INITIAL), from(UDP, 4433), "quic: version 1, Initial"),
            (hex(QUIC_RETRY), from(UDP, 4433), "quic: version 1, Retry"),
            // RFC 9369 A.3 and A.4: version 2 counts from another start
            (hex(QUIC2_INITIAL), from(UDP, 4433), "quic: version 2, Initial"),
            (hex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6"), from(UDP, 4433), "quic: version 2, Retry"),
            (hex("80 00000000 00 00 00000001 6b3343cf"), from(UDP, 4433), "quic: version negotiation"),
            (hex(MARIA), from(TCP, 4407), "mysql: MariaDB 11.8.10, TLS offered"),
            (hex("200000018dae0f00 00000001 08 0000000000000000000000000000000000000000000000"), to(TCP, 4407), "mysql: TLS asked for"),
            (hex(LOGIN), to(TCP, 4407), "mysql: login in the clear"),
            ([&hex("17000000ff1004")[..], b"Too many connections"].concat(), from(TCP, 4407), "mysql: error 1040"),
            (hex("0000000804d2162f"), to(TCP, 5544), "postgresql: TLS asked for"),
            (hex("0000000804d21630"), to(TCP, 5544), "postgresql: GSS encryption asked for"),
            (hex("0000001004d2162e0000002a01020304"), to(TCP, 5544), "postgresql: cancel request"),
            (startup, to(TCP, 5544), "postgresql: protocol 3.2"),
            (hex("520000000c00000005deadbeef"), from(TCP, 5544), "postgresql: MD5 password asked for"),
            ([&hex("45 00000029")[..], b"SFATAL\0VFATAL\0C28P01\0Mno CanaryUser\0\0"].concat(), from(TCP, 5544), "postgresql: error 28P01"),
            // the example of Redis's own document
            (b"*2\r\n$4\r\nLLEN\r\n$6\r\nmylist\r\n".to_vec(), to(TCP, 6399), "redis: LLEN"),
            (hex("101a00044d51545404c2003c0001610003626f620006736563726574"), to(TCP, 2883), "mqtt: version 3.1.1, keep alive 60 s, login in the clear"),
            (hex("101400064d514973647003020014000661626364 6566"), to(TCP, 2883), "mqtt: version 3.1, keep alive 20 s, no login"),
            (b"PASV\r\n".to_vec(), to(TCP, 2121), "ftp: PASV"),
            (b"227 Entering Passive Mode (127,0,0,1,201,8).\r\n".to_vec(), from(TCP, 2121), "ftp: reply 227"),
            // RFC 2428 3
            (b"229 Entering Extended Passive Mode (|||6446|)\r\n".to_vec(), from(TCP, 2121), "ftp: reply 229"),
            (b"220 (vsFTPd 3.0.5)\r\n".to_vec(), from(TCP, 2121), "ftp: reply 220"),
            (b"AUTH TLS\r\n".to_vec(), to(TCP, 2121), "ftp: TLS asked for"),
            (wg(1, 148), to(UDP, 443), "wireguard: handshake"),
            (wg(2, 92), from(UDP, 443), "wireguard: handshake answered"),
            (wg(3, 64), from(UDP, 443), "wireguard: cookie, the other end is busy"),
            // from OpenVPN 2.6
            (hex("3898ccc30251db69900000000000"), to(UDP, 443), "openvpn: client starts, without a shared key"),
            (hex("38370fd98334b60fbf66571a5598b4df6aba6ddc2edf058c74077faf63000000016b2ff5c10000000000"), to(UDP, 443), "openvpn: client starts, tls-auth"),
            (hex("0036 388f9e3a2c1d7895b0000000016b2ff5cb4c2bc8f182f44bacfa4ccf53bb88e5273d8e1155e66ad8d1131730c768a2252b39f4b41a9a"), to(TCP, 443), "openvpn: client starts, tls-crypt"),
            (own_key, to(UDP, 443), "openvpn: client starts, tls-crypt-v2"),
            (hex("302902010104067075626c6963a01c020401020304020100020100300e300c06082b060102010101000500"), to(UDP, 1610), "snmp: version 2c, get, community in the clear"),
            (hex(SNMP3), to(UDP, 1610), "snmp: version 3, signed and encrypted"),
            (hex(STUN_ASK), to(UDP, 4500), "stun: Binding"),
            (hex(STUN_V4), from(UDP, 4500), "stun: Binding answered, seen as 192.0.2.1:32853"),
            ([&hex("006c")[..], &hex(STUN_ASK)].concat(), to(TCP, 42_000), "stun: Binding"),
            (hex(STUN_V6), from(TCP, 4500), "stun: Binding answered, seen as [2001:db8:1234:5678:11:2233:4455:6677]:32853"),
            (b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\x01CanaryInfoHashCanary-qB4650-CanarySecret".to_vec(), to(TCP, 51_413), "bittorrent: peer, qBittorrent"),
            // BEP 5
            (b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe".to_vec(), to(UDP, 9999), "bittorrent: table, ping"),
            // BEP 29: the same greeting between peers inside a data packet of uTP
            ([&hex("0100 1234 00000001 00000001 00100000 0001 0001")[..], b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\x01CanaryInfoHashCanary-TR4050-CanarySecret"].concat(), to(UDP, 51_413), "bittorrent: peer, Transmission"),
            (b"d1:rd2:id20:mnopqrstuvwxyz123456e1:t2:aa1:y1:re".to_vec(), from(UDP, 9999), "bittorrent: table, answer"),
            (b"d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee".to_vec(), from(UDP, 9999), "bittorrent: table, error"),
            (hex("0000041727101980 00000000 0badcafe"), to(UDP, 6969), "bittorrent: tracker asked"),
            (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(), to(UDP, 1900), "ssdp: search, ssdp:all"),
            (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nLOCATION: http://10.0.0.1/d.xml?token=CanaryPw99\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: uuid:1::upnp:rootdevice\r\n\r\n".to_vec(), to(UDP, 1900), "ssdp: offer, upnp:rootdevice"),
            (b"HTTP/1.1 200 OK\r\nST: uuid:1234\r\nUSN: uuid:1234\r\nLOCATION: http://10.0.0.1/?token=CanaryPw99\r\n\r\n".to_vec(), from(UDP, 1900), "ssdp: answer, one device"),
            (nbns, to(UDP, 137), "netbios: query Tge NetBIOS tam<65>"),
            ([&hex("81000044 20")[..], NB_NAME.as_bytes(), &hex("0020"), NB_NAME.as_bytes(), &[0]].concat(), to(TCP, 1390), "netbios: session to Tge NetBIOS tam<65>"),
            ([&hex("110a4d0aac110005008a004a0000 20")[..], NB_NAME.as_bytes(), &hex("0020"), NB_NAME.as_bytes(), &hex("00 43616e617279")].concat(), to(UDP, 138), "netbios: datagram from Tge NetBIOS tam<65>"),
        ]
    }

    #[test]
    fn every_message_of_the_documents_is_named_and_described() {
        for (b, c, want) in vectors() {
            assert_eq!(note(&b, &c), want);
        }
    }

    /// Were two to take the same bytes, the order of the table would decide.
    #[test]
    fn no_two_recognisers_take_the_same_message() {
        for (b, c, want) in vectors() {
            let words: Vec<&str> = APPS.iter().filter_map(|a| (a.test)(&b, &c)).map(|s| s.word).collect();
            assert_eq!(words, [want.split(':').next().unwrap()], "{want}");
        }
    }

    /// Hostile and shortened packets: no panic, and never the word of another protocol.
    #[test]
    fn messages_cut_at_every_length_are_the_same_protocol_or_none() {
        for (b, c, want) in vectors() {
            for n in 0..b.len() {
                if let Some(s) = recognise(&b[..n], &c).filter(|s| s.sure) {
                    assert_eq!(s.word, want.split(':').next().unwrap(), "{want}, {n} octets");
                }
            }
        }
    }

    /// Vigna's xorshift64*, as in fuzz_tests.rs.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn octets(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| (self.next() >> 32) as u8).collect()
        }
        /// Any port, or one of the table's.
        fn ctx(&mut self) -> Ctx {
            let l4 = [TCP, UDP][self.below(2)];
            let ports: Vec<u16> = APPS.iter().flat_map(|a| if l4 == TCP { a.tcp } else { a.udp }).copied().collect();
            let mut port = || if self.below(2) == 0 { self.next() as u16 } else { ports[self.below(ports.len())] };
            let (sport, dport) = (port(), port());
            Ctx { l4, sport, dport, to_server: [None, Some(true), Some(false)][self.below(3)], known: None }
        }
    }

    #[test]
    fn random_payloads_are_never_named_for_sure() {
        // the lengths that some protocol asks for, often
        const LENGTHS: [usize; 14] = [8, 12, 14, 16, 20, 36, 48, 54, 64, 86, 92, 148, 1200, 1472];
        let mut r = Rng(0x1234_5677);
        for i in 0..100_000 {
            let n = if r.below(2) == 0 { LENGTHS[r.below(LENGTHS.len())] } else { 1 + r.below(300) };
            let (b, c) = (r.octets(n), r.ctx());
            let s = recognise(&b, &c);
            assert!(s.as_ref().is_none_or(|s| !s.sure), "round {i}: {} for {b:02x?}", s.map(|s| all(&s)).unwrap_or_default());
        }
    }

    /// The same bytes with a few changed, cut or added, in any connection: nothing panics.
    #[test]
    fn damaged_messages_do_no_harm() {
        let (mut r, v) = (Rng(77), vectors());
        for _ in 0..200_000 {
            let mut b = v[r.below(v.len())].0.clone();
            for _ in 0..1 + r.below(6) {
                let (at, x) = (r.below(b.len()), r.next() as u8);
                match r.below(4) {
                    0 => b.truncate(at + 1),
                    1 => b.insert(at, x),
                    2 => b[at] = [0, 0xff, 0x7f, 0x80][r.below(4)],
                    _ => b[at] = x,
                }
            }
            let c = r.ctx();
            let c = if r.below(2) == 0 { known(c, APPS[r.below(APPS.len())].word) } else { c };
            if let Some(s) = recognise(&b, &c) {
                assert!(s.note.len() <= 200 && all(&s).chars().all(|c| (' '..='~').contains(&c)), "{}", all(&s));
            }
        }
    }

    /// Messages whose own numbers contradict each other: each of these made a reader slice backwards or past the end.
    #[test]
    fn messages_that_contradict_themselves_do_no_harm() {
        for (b, port) in [
            (hex("0000000800030000"), 5432),
            (hex("5200000004"), 5432),
            (hex("52ffffffff00000000"), 5432),
            (b"227 )1,2,3,4,5,6(\r\n".to_vec(), 2121),
            (b"229 (\r\n".to_vec(), 2121),
            (b"*1\r\n$99\r\nPING\r\n".to_vec(), 6379),
            (b"*1\r\n$\r\n\r\n".to_vec(), 6379),
            (hex("0100000a0a"), 3306),
            (hex("010000010a"), 3306),
            (hex("010000 01 ff"), 3306),
            (hex("20ffffff7f"), 1883),
            (hex("1000"), 1883),
            (hex("0000 0000"), 139),
            (hex("ffff"), 53),
            (hex("000c 0000000000010000000000"), 53),
        ] {
            for c in [to(TCP, port), from(TCP, port)] {
                assert!(recognise(&b, &c).is_none_or(|s| !s.sure), "{b:02x?}");
            }
        }
        for b in [hex("30 84ffffffff 020100"), hex("30 80 020100"), hex("30 03 020100"), hex("0001ffff2112a442"), hex("c000000001ff"), hex("c00000000100 00 ffffffffffffffff"), hex("0c2a01100001000000000000 20")] {
            for port in [161, 3478, 443, 137] {
                assert!(recognise(&b, &to(UDP, port)).is_none_or(|s| !s.sure), "{b:02x?}");
            }
        }
    }

    /// Passwords, user names, queries, keys, topics, communities, addresses of pages and cookies: the word
    /// "canary" stands where each protocol carries one, and must come out nowhere.
    #[test]
    fn secrets_come_out_nowhere() {
        let pg = |t: u8, p: &[u8]| [&[t][..], &(p.len() as u32 + 4).to_be_bytes(), p].concat();
        let my = |seq: u8, p: &[u8]| [&(p.len() as u32).to_le_bytes()[..3], &[seq], p].concat();
        let tlv = |t: u8, p: &[u8]| [&[t, p.len() as u8][..], p].concat();
        let user = b"canary_user\0database\0canary_db\0options\0canary\0\0";
        let startup = [&b"\0\x03\0\0user\0"[..], user].concat();
        let startup = [&(startup.len() as u32 + 4).to_be_bytes()[..], &startup].concat();
        let login = [&hex("8da60f00 00000001 08")[..], &[0; 23], b"canary_user\0\x06canarycanary_db\0"].concat();
        let connect = [&hex("0004")[..], b"MQTT\x04\xc6\0\x3c", b"\0\x06canary\0\x0bcanary/will\0\x06canary\0\x0bcanary_user\0\x06canary"].concat();
        let pdu = |community: &[u8]| tlv(0x30, &[&[2, 1, 1][..], &tlv(4, community), &tlv(0xa0, &[&[2, 1, 7, 2, 1, 0, 2, 1, 0][..], &tlv(0x30, &tlv(0x30, &[&tlv(6, b"canary")[..], &tlv(4, b"canary")].concat()))].concat())].concat());
        let stun = |t: &[u8], attr: &[u8]| [t, &(attr.len() as u16).to_be_bytes(), &hex("2112a442 000102030405060708090a0b"), attr].concat();
        let redis = |v: &[&str]| v.iter().fold(format!("*{}\r\n", v.len()), |s, a| s + &format!("${}\r\n{a}\r\n", a.len())).into_bytes();
        let messages: Vec<(&'static str, u8, u16, Vec<u8>)> = vec![
            ("mysql", TCP, 3306, my(1, &login)),
            ("mysql", TCP, 3306, my(0, b"\x03select 'canary' from canary")),
            ("mysql", TCP, 3306, my(2, b"\xff\x15\x04#28000Access denied for user 'canary_user'@'canary'")),
            ("postgresql", TCP, 5432, startup),
            ("postgresql", TCP, 5432, pg(b'p', b"canary\0")),
            ("postgresql", TCP, 5432, pg(b'Q', b"select 'canary'\0")),
            ("postgresql", TCP, 5432, pg(b'K', b"\0\0\0\x07canary")),
            ("postgresql", TCP, 5432, pg(b'E', b"SFATAL\0VFATAL\0C28P01\0Mpassword authentication failed for user \"canary_user\"\0\0")),
            ("postgresql", TCP, 5432, pg(b'E', b"SFATAL\0CCANARY\0Mx\0\0")),
            ("redis", TCP, 6379, redis(&["AUTH", "canary_user", "canary"])),
            ("redis", TCP, 6379, redis(&["HELLO", "3", "AUTH", "canary_user", "canary"])),
            ("redis", TCP, 6379, redis(&["SET", "canary:key", "canary"])),
            ("redis", TCP, 6379, redis(&["CANARY", "canary"])),
            ("redis", TCP, 6379, b"AUTH canary\r\n".to_vec()),
            ("redis", TCP, 6379, b"-CANARY canary\r\n".to_vec()),
            ("mqtt", TCP, 1883, tlv(0x10, &connect)),
            ("mqtt", TCP, 1883, tlv(0x30, b"\0\x0ccanary/topiccanary")),
            ("ftp", TCP, 21, b"USER canary_user\r\n".to_vec()),
            ("ftp", TCP, 21, b"PASS canary\r\n".to_vec()),
            ("ftp", TCP, 21, b"RETR canary.txt\r\n".to_vec()),
            ("ftp", TCP, 21, b"331 Password required for canary_user\r\n".to_vec()),
            ("ftp", TCP, 21, b"CANARY canary\r\n".to_vec()),
            ("snmp", UDP, 161, pdu(b"canary")),
            ("snmp", UDP, 161, hex(SNMP3)),
            ("stun", UDP, 3478, stun(&[0, 3], b"\0\x06\0\x06canary\0\0\0\x14\0\x06canary\0\0\x80\x22\0\x06canary\0\0\0\x15\0\x06canary\0\0")),
            ("stun", UDP, 3478, stun(&[1, 0x13], b"\0\x09\0\x0a\0\0\x04\x01canary\0\0")),
            ("stun", UDP, 3478, b"\x40\0\0\x06canary".to_vec()),
            ("bittorrent", TCP, 6881, b"\x13BitTorrent protocol\0\0\0\0\0\0\0\0canarycanarycanary12-CA1234-canarycanary".to_vec()),
            ("bittorrent", UDP, 6881, b"d1:ad2:id20:canarycanarycanary129:info_hash20:canarycanarycanary125:token6:canarye1:q13:announce_peer1:t2:aa1:y1:qe".to_vec()),
            ("bittorrent", UDP, 6771, b"BT-SEARCH * HTTP/1.1\r\nInfohash: canary\r\ncookie: canary\r\n\r\n\r\n".to_vec()),
            ("ssdp", UDP, 1900, b"NOTIFY * HTTP/1.1\r\nNTS: ssdp:alive\r\nNT: urn:x?token=canary\r\nLOCATION: http://10.0.0.1/?token=canary\r\nUSN: uuid:canary\r\nSERVER: canary\r\n\r\n".to_vec()),
            ("http", TCP, 80, b"GET http://canary_user:canary@x/canary?password=canary HTTP/1.1\r\nHost: x.lab\r\nCookie: sid=canary\r\nAuthorization: Basic canary\r\nX-Api-Key: canary\r\nReferer: http://x/canary\r\n\r\n".to_vec()),
            ("http", TCP, 80, b"POST /canary HTTP/1.1\r\nHost: canary_user:canary@x.lab\r\n\r\npassword=canary".to_vec()),
            ("http", TCP, 80, b"HTTP/1.1 302 canary\r\nLocation: /?token=canary\r\nSet-Cookie: sid=canary\r\n\r\n".to_vec()),
            ("dhcp", UDP, 67, [&[1, 1, 6, 0][..], &[0; 232], &hex("63825363 350103"), &tlv(12, b"canary"), &tlv(66, b"https://canary:canary@x"), &[255]].concat()),
            ("ssh", TCP, 22, b"SSH-2.0-x@y canary\r\n".to_vec()),
            // the name of a person logged on, kind 03, and a datagram's content
            ("netbios", UDP, 137, [&hex("0c2a29100001000000000000 20")[..], b"EDEBEOEBFCFJCACACACACACACACACAAD", &hex("0000200001")].concat()),
            ("netbios", UDP, 138, [&hex("110a4d0aac110005008a004a0000 20")[..], NB_NAME.as_bytes(), &hex("0020"), NB_NAME.as_bytes(), b"\0canary"].concat()),
            ("openvpn", UDP, 1194, b"\x38canary01\0\0\0\0\0".to_vec()),
            ("openvpn", UDP, 1194, b"\x48canary, a tunnel without encryption".to_vec()),
            ("wireguard", UDP, 51_820, b"\x04\0\0\0canarycanarycanarycanarycanary".to_vec()),
        ];
        for (word, l4, port, b) in messages {
            // cut everywhere, too: a text that ends early must not come out either
            for n in 1..=b.len() {
                for c in [to(l4, port), from(l4, port), known(to(l4, port), word), known(from(l4, port), word), Ctx { l4, sport: 40_000, dport: 40_001, to_server: None, known: None }] {
                    if let Some(s) = recognise(&b[..n], &c) {
                        assert!(!all(&s).to_ascii_lowercase().contains("canary"), "{}", all(&s));
                    }
                }
            }
        }
        // and the raw bytes of these may not be shown
        for word in ["mysql", "postgresql", "redis", "mqtt", "ftp", "snmp", "stun", "bittorrent", "ssdp", "http", "dhcp", "netbios", "openvpn"] {
            assert!(APPS.iter().any(|a| a.word == word && !a.payload_ok), "{word}");
        }
    }

    #[test]
    fn some_messages_count_only_in_a_known_connection() {
        let data = [&hex("04000000 01020304 0000000000000000")[..], &[9; 16]].concat();
        // 1420 octets in a tunnel of that MTU are not filled up to a multiple of 16
        let full = [&data[..16], &[9; 1436]].concat();
        for (word, up, l4, b, want) in [
            ("wireguard", true, UDP, data, "wireguard: data"),
            ("wireguard", true, UDP, full, "wireguard: data"),
            ("openvpn", true, UDP, hex("48000001 0000000100"), "openvpn: data"),
            ("openvpn", false, UDP, hex("40010203040506070801000000000102030405060708 00000000"), "openvpn: server answers"),
            ("quic", true, UDP, vec![0x41; 40], "quic: "),
            ("mysql", true, TCP, hex("1703030010 00112233445566778899aabbccddeeff"), "mysql: inside TLS from here on"),
            ("postgresql", false, TCP, b"S".to_vec(), "postgresql: TLS granted"),
            ("redis", false, TCP, b"-WRONGPASS invalid username-password pair\r\n".to_vec(), "redis: WRONGPASS"),
            ("mqtt", false, TCP, hex("20020005"), "mqtt: not authorised"),
            ("mqtt", false, TCP, hex("2003008600"), "mqtt: wrong user or password"),
            ("ftp", true, TCP, b"USER anonymous\r\n".to_vec(), "ftp: anonymous login"),
            ("ftp", true, TCP, b"USER bob\r\n".to_vec(), "ftp: login in the clear"),
            ("stun", true, UDP, hex("4001000401020304"), "stun: TURN, relayed data"),
        ] {
            let c = || if up { to(l4, 9999) } else { from(l4, 9999) };
            assert_eq!(note(&b, &c()), if l4 == TCP && b[0] == 0x17 { "tls: " } else { "" }, "{want} without a known connection");
            assert_eq!(note(&b, &known(c(), word)), want);
        }
    }

    /// Nearly right is not right: each differs from a message above in one place.
    #[test]
    fn look_alikes_are_not_taken() {
        let v = vectors();
        let of = |want: &str| v.iter().find(|x| x.2 == want).unwrap_or_else(|| panic!("{want}"));
        // where, and the octets that go there; at the end: one more
        for (want, at, x) in [
            // the packet's number 65, a clock of 1970, another key number
            ("openvpn: client starts, tls-crypt", 14, 65),
            ("openvpn: client starts, tls-crypt", 15, 0),
            ("openvpn: client starts, tls-crypt", 2, 0x39),
            ("openvpn: client starts, tls-auth", 41, 1),
            ("openvpn: client starts, tls-crypt-v2", 343, 0),
            ("snmp: version 2c, get, community in the clear", 43, 0),
            ("snmp: version 2c, get, community in the clear", 13, 0xa4),
            ("snmp: version 2c, get, community in the clear", 4, 2),
            ("stun: Binding", 108, 0),
            ("wireguard: handshake", 1, 1),
            ("mysql: login in the clear", 3, 2),
            ("mysql: MariaDB 11.8.10, TLS offered", 5, b'x'),
            ("postgresql: protocol 3.2", 7, 3),
            ("mqtt: version 3.1.1, keep alive 60 s, login in the clear", 9, 0xc3),
            ("quic: version 1, Initial", 4, 3),
            ("bittorrent: tracker asked", 11, 1),
            ("dns: query AAAA", 5, 2),
        ] {
            let (b, c, _) = of(want);
            let mut b = b.clone();
            if at < b.len() { b[at] = x } else { b.push(x) }
            assert_eq!(note(&b, c), "", "{want} with {x} at {at}");
        }
    }

    /// Redis's own example of an answer reads as the command HELLO.
    #[test]
    fn an_answer_of_redis_is_no_command() {
        let b = b"*2\r\n$5\r\nhello\r\n$5\r\nworld\r\n";
        let unknown = |sport, dport| Ctx { l4: TCP, sport, dport, to_server: None, known: None };
        assert_eq!((note(b, &from(TCP, 6399)), note(b, &unknown(6379, 40_000)), note(b, &unknown(1, 2))), ("redis: ".into(), "redis: ".into(), "redis: ".into()));
        assert_eq!((note(b, &to(TCP, 6399)), note(b, &unknown(40_000, 6379))), ("redis: HELLO".into(), "redis: HELLO".into()));
    }

    /// On UDP 443 today's decoder said QUIC for every octet with the bit 0x40.
    #[test]
    fn a_port_alone_is_a_guess_and_gives_way_to_the_bytes() {
        let s = |b: &[u8], c: Ctx| recognise(b, &c).map(|s| (s.word, s.sure));
        assert_eq!(s(b"\x01\x02\x03 something", to(TCP, 3306)), Some(("mysql", false)));
        assert_eq!(s(b"\x01\x02\x03 something", from(TCP, 3306)), Some(("mysql", false)));
        assert_eq!(s(b"SSH-2.0-OpenSSH_9.6\r\n", from(TCP, 443)), Some(("ssh", true)));
        assert_eq!(s(&hex("3898ccc30251db69900000000000"), to(UDP, 443)), Some(("openvpn", true)));
        assert_eq!(s(&[0x41; 40], to(UDP, 443)), Some(("quic", false)));
        // not a short header: the fixed bit is missing, or it is too short to be one; a long one of no version
        assert_eq!(s(&[0x16; 40], to(UDP, 443)), None);
        assert_eq!(s(&[0x41; 20], to(UDP, 443)), None);
        assert_eq!(s(&[0xc1; 40], to(UDP, 443)), None);
        // the client's own port says nothing where it is known who began
        assert_eq!(s(b"\x01\x02\x03 something", Ctx { l4: TCP, sport: 3306, dport: 40_000, to_server: Some(true), known: None }), None);
        assert_eq!(s(b"\x01\x02\x03 something", Ctx { l4: TCP, sport: 3306, dport: 40_000, to_server: None, known: None }), Some(("mysql", false)));
        // over UDP the first packet seen may be an answer
        assert_eq!(s(&[0x41; 40], to(UDP, 40_000)), None);
        assert_eq!(s(&[0x41; 40], Ctx { l4: UDP, sport: 443, dport: 40_000, to_server: Some(true), known: None }), Some(("quic", false)));
        assert_eq!(s(b"", to(TCP, 3306)), None);
        assert_eq!(s(b"\x01\x02", to(1, 3306)), None);
    }

    #[test]
    fn a_dns_answer_counts_only_for_the_name_that_was_asked() {
        let a = [192, 0, 2, 7];
        let m = dns_msg(0x8180, "WWW.Example.com", 1, &[("www.example.com", 5, b"\x03cdn\x04test\0"), ("cdn.test", 1, &a), ("bank.example", 1, &[6, 6, 6, 6]), ("www.example.com", 1, &[6, 6, 6, 7])]);
        let s = recognise(&m, &from(UDP, 53)).unwrap();
        assert_eq!(s.answers, [(IpAddr::from(a), "www.example.com".to_string())]);
        assert_eq!((s.question, s.reply, s.names), (Some((0x1234, "www.example.com".into())), true, vec![(NameBy::Dns, "www.example.com".into())]));
        // the port that is asked decides, not the one that somebody asks from
        for (sport, dport, m, word) in [(53, 5353, &m, "dns"), (5353, 40_000, &m, "mdns"), (5355, 40_000, &m, "llmnr"), (5353, 5355, &dns_msg(0, "wpad", 1, &[]), "llmnr")] {
            assert_eq!(recognise(m, &Ctx { l4: UDP, sport, dport, to_server: Some(true), known: None }).unwrap().word, word);
        }
        // away from port 53: nothing may follow, the type must be one we know
        let odd = [&m[..], &[0]].concat();
        assert_eq!((note(&m, &from(UDP, 5300)), note(&odd, &from(UDP, 5300)), note(&dns_msg(0, "a.lab", 777, &[]), &to(UDP, 5300))), ("dns: answer A, 4 records".into(), String::new(), String::new()));
        // an answer that nobody asked for (mDNS) names no address
        let m = hex("000084000000000100000000 01 61 05 6c6f63616c 00 0001 8001 00000078 0004 c0000207");
        let s = recognise(&m, &from(UDP, 5353)).unwrap();
        assert_eq!((s.word, s.answers.len(), s.question), ("mdns", 0, None));
        // a name that points at itself, or forward, is no name
        for to in [12, 14] {
            let m = [&hex("0000 0000 0001 0000 0000 0000 c0")[..], &[to], &hex("0001 0001")].concat();
            assert!(recognise(&m, &from(UDP, 5353)).is_some_and(|s| !s.sure));
        }
        // odd octets are written out: no escape sequence and no false dot
        let m = dns_msg(0x0100, "a\x1b[31m\\", 1, &[]);
        assert_eq!(recognise(&m, &to(UDP, 53)).unwrap().names[0].1, "a\\x1b[31m\\x5c");
    }

    #[test]
    fn http_gives_the_host_and_nothing_else() {
        let names = |b: &str| recognise(b.as_bytes(), &to(TCP, 80)).map(|s| s.names.into_iter().map(|n| n.1).collect::<Vec<_>>());
        assert_eq!(names("GET / HTTP/1.1\r\nhost:  WWW.Example.com:8080\r\n\r\n"), Some(vec!["www.example.com".to_string()]));
        assert_eq!(names("GET / HTTP/1.1\r\nHost: [2001:DB8::1]:80\r\n\r\n"), Some(vec!["2001:db8::1".to_string()]));
        assert_eq!(names("CONNECT db.lab:5432 HTTP/1.1\r\n\r\n"), Some(vec!["db.lab".to_string()]));
        for odd in ["a b", "a@b", "x\x1b[31m", "", "a:b", "[::1", &"a".repeat(254)] {
            assert_eq!(names(&format!("GET / HTTP/1.1\r\nHost: {odd}\r\n\r\n")), Some(vec![]), "{odd}");
        }
        // an address longer than the packet
        assert_eq!(names(&format!("GET /{}", "a".repeat(1400))), Some(vec![]));
        assert_eq!(note(b"GET / HTTP/1.1\r\nAuthorization: Basic Y2FuYXJ5\r\n\r\n", &to(TCP, 80)), "http: GET, login in the clear");
        assert_eq!(note(b"GET lost\r\n", &to(TCP, 9000)), "");
    }

    #[test]
    fn the_tables_are_in_order_and_say_each_thing_once() {
        assert!(REDIS.is_sorted_by(|a, b| a < b) && FTP.is_sorted_by(|a, b| a < b));
        for (i, a) in APPS.iter().enumerate() {
            for b in &APPS[..i] {
                assert!(a.word != b.word && !a.tcp.iter().any(|p| b.tcp.contains(p)) && !a.udp.iter().any(|p| b.udp.contains(p)), "{} and {}", a.word, b.word);
            }
            assert!(!a.tcp.is_empty() || !a.udp.is_empty(), "{}", a.word);
            // every word can come out, and for sure
            assert!(vectors().iter().any(|v| v.2.starts_with(&format!("{}:", a.word))), "{} has no example", a.word);
        }
    }

    /// Payloads made to keep each recogniser busy: 64 KiB that begin well and never end.
    #[test]
    fn no_payload_takes_long() {
        let fill = |head: &[u8], with: &[u8]| -> Vec<u8> { head.iter().copied().chain(with.iter().copied().cycle()).take(65_000).collect() };
        let many = |qd: u8, an: u16| [&[0, 1, 0x81, 0x80, 0, qd][..], &an.to_be_bytes(), &[0, 0, 0, 0]].concat();
        let hostile = [
            fill(b"GET /", b"a"),
            fill(b"GET / HTTP/1.1\r\n", b"a:\n"),
            fill(b"M-SEARCH * HTTP/1.1\r\n", b"a:\n"),
            fill(&many(16, 1000), &[1, b'a']),
            fill(&many(1, 1000), &[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]),
            // pointers to pointers
            fill(&many(16, 1000), &[0, 0, 1, 0, 1]),
            fill(b"d1:ad2:id20:", b"1:q"),
            fill(&hex("0001fde4 2112a442"), &[0]),
            fill(b"220 FTP", b"("),
            fill(&hex("fde80000 0a38"), b"8"),
        ];
        let start = std::time::Instant::now();
        for b in &hostile {
            for a in APPS {
                for c in &[to(TCP, 21), to(UDP, 53), to(UDP, 1900), from(TCP, 21)] {
                    for _ in 0..10 {
                        let _ = std::hint::black_box(recognise(b, &Ctx { known: Some(a.word), ..*c }));
                    }
                }
            }
        }
        let each = start.elapsed() / (hostile.len() * APPS.len() * 40) as u32;
        assert!(each.as_micros() < 2000, "{each:?} for one payload");
    }

    /// What only a port says is a guess: the octets may be anything, a password too.
    #[test]
    fn octets_are_shown_only_when_they_said_what_they_are() {
        let form = b"user=admin&password=CANARY-pass&next=%2F";
        for (l4, port) in [(TCP, 8443), (TCP, 443), (TCP, 22), (TCP, 5355), (UDP, 443), (UDP, 123)] {
            let s = recognise(&[&form[..], &[b'a'; 40]].concat(), &Ctx { l4, sport: 40_000, dport: port, to_server: None, known: None });
            assert!(s.as_ref().is_none_or(|s| !s.sure) && !may_show(s.as_ref()), "{port}");
        }
        let s = recognise(b"SSH-2.0-OpenSSH_9.6\r\n", &Ctx { l4: TCP, sport: 22, dport: 40_000, to_server: None, known: None });
        assert!(may_show(s.as_ref()));
        let s = recognise(b"POST / HTTP/1.1\r\nHost: a.example\r\n\r\n", &Ctx { l4: TCP, sport: 40_000, dport: 8443, to_server: None, known: None });
        assert!(s.is_some() && !may_show(s.as_ref()) && !may_show(None));
    }

    /// The names of the records are compared as they stand: capitals, pointers, a CNAME on the way, an odd octet.
    #[test]
    fn an_answer_with_capitals_pointers_and_another_name() {
        let ctx = || Ctx { l4: UDP, sport: 53, dport: 40_000, to_server: Some(false), known: None };
        let mut b = hex("0007 8180 0001 0004 0000 0000");
        b.extend(b"\x03wWw\x07Example\x00\x00\x01\x00\x01");
        // www.example is another name of x.example (the pointer leads to "Example")
        b.extend(b"\xc0\x0c\x00\x05\x00\x01\0\0\0\0\x00\x04\x01x\xc0\x10");
        let x = (b.len() - 4) as u8;
        b.extend([&[0xc0, x][..], &[0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 7]].concat());
        b.extend(b"\x01X\x07eXAMPLE\x00\x00\x01\x00\x01\0\0\0\0\x00\x04\xc0\x00\x02\x08");
        // an address of another name
        b.extend(b"\x01y\x07example\x00\x00\x01\x00\x01\0\0\0\0\x00\x04\xc0\x00\x02\x09");
        let s = recognise(&b, &ctx()).unwrap();
        assert_eq!(s.answers.iter().map(|a| (a.0.to_string(), a.1.as_str())).collect::<Vec<_>>(), [("192.0.2.7".into(), "www.example"), ("192.0.2.8".into(), "www.example")]);
        // a pointer in a circle, and one that leads forward, are no name
        assert!(!dns_same(b"\xc0\x00", 0, 0) && !dns_same(b"\x01a\x00\xc0\x05\x01a\x00", 0, 3) && dns_same(b"\x01a\x00\x01A\xc0\x02", 0, 3));
    }
}
