// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The ClientHello, the first message of TLS (and of QUIC, which carries the same one): put together from
//! pieces that arrive in any order, and read for the site's name, the protocols and the version it offers.
//!
//! With a post-quantum key it no longer fits in one packet: some 1,800 octets, in two QUIC datagrams or two
//! TCP segments. A client may also cut it into small pieces on purpose, and shuffle them.
//!
//! Of what a ClientHello holds, nothing but the four fields of [`Hello`] leaves this file: not the keys, the
//! random numbers, the session or its ticket.
//!
//! Sources: RFC 8446 4.1.2 (ClientHello), 4.2.1 (supported_versions) and 5.1 (records), RFC 6066 3 (server_name),
//! RFC 7301 3.1 (ALPN), RFC 9849 5 and 6 (Encrypted ClientHello), RFC 9000 19.6 (CRYPTO).

use std::borrow::Cow;
use std::fmt::Write as _;

/// The longest ClientHello put together. The longest one in nDPI's captures has 11,418 octets.
pub const LONGEST: usize = 16_384;
/// Pieces that don't touch each other, at most.
const APART: usize = 64;

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])))
}

/// A stream's first octets, put together from pieces.
#[derive(Clone, Debug, Default)]
pub struct Pieces {
    buf: Vec<u8>,
    /// What is there, from and to: in order, and no two of them touch.
    have: Vec<(usize, usize)>,
}

impl Pieces {
    /// Add what stands at `at` in the stream. Where something is there already, that stays: whoever sends a second
    /// version of the same octets later changes nothing. What is beyond [`LONGEST`] is left out.
    pub fn put(&mut self, at: u64, data: &[u8]) {
        let Some(from) = usize::try_from(at).ok().filter(|a| *a < LONGEST) else { return };
        let to = (from + data.len()).min(LONGEST);
        // the ranges it touches: they become one with it
        let (first, last) = (self.have.partition_point(|r| r.1 < from), self.have.partition_point(|r| r.0 <= to));
        if from == to || first == last && self.have.len() >= APART {
            return;
        }
        if self.buf.len() < to {
            self.buf.resize(to, 0);
        }
        let mut span = (from, to);
        let mut x = from;
        for (a, z) in self.have.splice(first..last, []) {
            // the gap before it
            if a > x {
                copy(&mut self.buf, data, from, x, a);
            }
            x = x.max(z);
            span = (span.0.min(a), span.1.max(z));
        }
        copy(&mut self.buf, data, from, x, to);
        self.have.insert(first, span);
    }

    /// What is there without a gap, from the first octet on.
    pub fn head(&self) -> &[u8] {
        match self.have.first() {
            Some((0, to)) => self.buf.get(..*to).unwrap_or(&[]),
            _ => &[],
        }
    }
}

/// `data` begins at `at`: its octets from `from` to `to` into `buf`.
fn copy(buf: &mut [u8], data: &[u8], at: usize, from: usize, to: usize) {
    if from < to
        && let (Some(b), Some(d)) = (buf.get_mut(from..to), data.get(from - at..to - at))
    {
        b.copy_from_slice(d);
    }
}

/// Whether a segment is the start of a TLS record with a ClientHello: a handshake record of a possible length, a
/// message 1 of less than 64 KiB, and version 3.something, as far as the octets are there.
pub fn begins(b: &[u8]) -> bool {
    let is = |i: usize, test: fn(u8) -> bool| b.get(i).is_none_or(|x| test(*x));
    b.len() >= 6 && b[0] == 22 && b[1] == 3 && b[2] <= 4 && matches!(be16(b, 3), Some(1..=16_384)) && b[5] == 1 && (be16(b, 3) < Some(6) || is(6, |x| x == 0) && is(9, |x| x == 3))
}

/// The handshake's octets in the TLS records at the start of `b`, without the records' headers. A message can go over
/// more than one record (RFC 8446 5.1), and the last one may be cut.
pub fn records(b: &[u8]) -> Cow<'_, [u8]> {
    let mut all = Cow::Borrowed(&[][..]);
    let mut at = 0;
    // nobody cuts a hello into more records: with one octet in each, this would go through thousands for every segment that comes
    for _ in 0..512 {
        let (Some(22), Some(len @ 1..=16_384)) = (b.get(at), be16(b, at + 3)) else { break };
        let part = b.get(at + 5..(at + 5 + len).min(b.len())).unwrap_or(&[]);
        if all.is_empty() { all = Cow::Borrowed(part) } else { all.to_mut().extend_from_slice(part) }
        at += 5 + len;
    }
    all
}

/// What a ClientHello says that is worth showing. All of it is only what the client claims.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hello {
    /// All of it was there.
    pub whole: bool,
    /// The site asked for (server_name).
    pub name: Option<String>,
    /// The protocols offered inside: h2, http/1.1, h3...
    pub alpn: Vec<String>,
    /// The highest version offered: 0x0304 is TLS 1.3.
    pub version: u16,
    /// It has the extension of an Encrypted ClientHello. Then the name can be that of a front, with the real one
    /// encrypted; clients also send it filled with noise, and nobody but the server can tell which it is.
    pub ech: bool,
}

impl Hello {
    /// The version in words.
    pub fn version_word(&self) -> &'static str {
        match self.version {
            0x0300 => "SSL 3.0",
            0x0301 => "TLS 1.0",
            0x0302 => "TLS 1.1",
            0x0303 => "TLS 1.2",
            0x0304 => "TLS 1.3",
            _ => "TLS of an unknown version",
        }
    }
}

/// How long the handshake message at the start of `b` is, with its header; None until that is there.
pub fn length(b: &[u8]) -> Option<usize> {
    Some(4 + (usize::from(*b.get(1)?) << 16 | be16(b, 2)?))
}

/// Read a ClientHello from its first octet (the message type) on. Where it is cut short, what stands before the cut
/// is read; a name that isn't there to its end is left out, because half of a name is another name.
pub fn read(b: &[u8]) -> Option<Hello> {
    let whole = length(b).filter(|n| b[0] == 1 && *n >= 4 + 38 && b.get(4).is_none_or(|v| *v == 3))?;
    let mut h = Hello { whole: b.len() >= whole, ..Default::default() };
    extensions(b.get(4..whole.min(b.len()))?, &mut h);
    Some(h)
}

fn extensions(b: &[u8], h: &mut Hello) -> Option<()> {
    h.version = be16(b, 0)? as u16;
    // the version, 32 octets of random, then three lists, each with its length: session, ciphers, compression
    let mut at = 34;
    at += 1 + usize::from(*b.get(at)?);
    at += 2 + be16(b, at)?;
    at += 1 + usize::from(*b.get(at)?);
    let end = (at + 2 + be16(b, at)?).min(b.len());
    at += 2;
    // no client sends more than some twenty; no kind may come twice, and the first one counts
    for _ in 0..64 {
        if at + 4 > end {
            break;
        }
        let (kind, len) = (be16(b, at)?, be16(b, at + 2)?);
        let x = b.get(at + 4..(at + 4 + len).min(end))?;
        if x.len() < len {
            break;
        }
        match kind {
            0 if h.name.is_none() => h.name = host_name(x),
            16 if h.alpn.is_empty() => h.alpn = protocols(x),
            // the values that are made up on purpose (0x0a0a, 0x1a1a... RFC 8701) are no versions
            43 => h.version = x.get(1..)?.as_chunks::<2>().0.iter().map(|v| u16::from_be_bytes(*v)).filter(|v| v >> 8 == 3).max().unwrap_or(h.version),
            0xfe0d => h.ech = true,
            _ => {}
        }
        at += 4 + len;
    }
    Some(())
}

/// The name in a server_name extension: a list with one entry of kind 0.
fn host_name(x: &[u8]) -> Option<String> {
    let n = x.get(5..5 + be16(x, 3)?)?;
    (*x.get(2)? == 0 && !n.is_empty() && n.len() <= 255).then(|| clean(n).trim_end_matches('.').to_ascii_lowercase())
}

/// The first eight names in an ALPN extension.
fn protocols(x: &[u8]) -> Vec<String> {
    let (mut all, mut at) = (vec![], 2);
    while let Some(&n) = x.get(at)
        && let Some(p) = x.get(at + 1..at + 1 + usize::from(n))
        && all.len() < 8
    {
        // made up on purpose (RFC 8701): two equal octets that end in a
        if !matches!(p, [a, b] if a == b && a & 0x0f == 0x0a) && n > 0 {
            all.push(clean(p.get(..32).unwrap_or(p)));
        }
        at += 1 + usize::from(n);
    }
    all
}

/// Octets from the wire as one word: printable ASCII stays, anything else (blanks and the backslash too) is written
/// as \xHH, so that a name can't pass for something else beside it.
fn clean(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        if (0x21..0x7f).contains(&c) && c != b'\\' {
            s.push(c as char);
        } else {
            let _ = write!(s, "\\x{c:02x}");
        }
    }
    s
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::sys::quic::tests::{HELLO_FRAME, hex};

    /// The ClientHello of RFC 9001 A.2: example.com, TLS 1.3, ALPN "alpn".
    pub fn of_the_rfc() -> Vec<u8> {
        hex(HELLO_FRAME)[4..].to_vec()
    }

    fn list(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u16).to_be_bytes()[..], b].concat()
    }

    /// A ClientHello with these extensions (kind and content), 1.2 in its old version field.
    pub fn with(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let all = extensions.iter().flat_map(|(k, v)| [&k.to_be_bytes()[..], &list(v)].concat()).collect::<Vec<_>>();
        let body = [&[3, 3][..], &[7; 32], &[0], &list(&[0x13, 1, 0x13, 2]), &[1, 0], &list(&all)].concat();
        [&[1, 0][..], &list(&body)].concat()
    }

    pub fn name_is(name: &str) -> (u16, Vec<u8>) {
        (0, list(&[&[0][..], &list(name.as_bytes())].concat()))
    }

    /// The same in TLS records of `size` octets each.
    pub fn in_records(message: &[u8], size: usize) -> Vec<u8> {
        message.chunks(size).flat_map(|c| [&[22, 3, 1][..], &list(c)].concat()).collect()
    }

    /// 16 KiB of records with one octet in each would be gone through again for each segment that comes.
    #[test]
    fn so_many_records_and_no_more() {
        assert_eq!(records(&in_records(&[1; 2700], 1)).len(), 512);
    }

    #[test]
    fn what_a_hello_says() {
        let h = read(&of_the_rfc()).unwrap();
        assert_eq!(h, Hello { whole: true, name: Some("example.com".into()), alpn: vec!["alpn".into()], version: 0x0304, ech: false });
        // made-up values among the versions and protocols (RFC 8701), Encrypted ClientHello, an odd name
        let h = read(&with(&[
            (0x1a1a, vec![]),
            name_is("Front.Example.NET."),
            (16, list(b"\x02\x1a\x1a\x02h2\x08http/1.1")),
            (43, vec![6, 0x3a, 0x3a, 3, 4, 3, 3]),
            (0xfe0d, vec![0; 200]),
        ]))
        .unwrap();
        assert_eq!((h.name.as_deref(), h.alpn.join(" ").as_str(), h.version_word(), h.ech), (Some("front.example.net"), "h2 http/1.1", "TLS 1.3", true));
        let h = read(&with(&[name_is("a b\x1b[2J\\\u{e9}")])).unwrap();
        assert_eq!((h.name.as_deref(), h.version_word()), (Some(r"a\x20b\x1b[2j\x5c\xc3\xa9"), "TLS 1.2"));
        // no name, an empty one, one of another kind, one that is longer than it says
        for x in [vec![], list(&[0, 0, 0]), list(&[1, 0, 1, b'x']), list(&[0, 0, 9, b'x'])] {
            assert_eq!(read(&with(&[(0, x)])).unwrap().name, None);
        }
        // a ServerHello and other things are none
        assert_eq!(read(&[2, 0, 0, 80, 3, 3]), None);
        assert_eq!(read(b""), None);
    }

    /// Nothing but the four fields leaves: neither the session, the random number, a key or a ticket.
    #[test]
    fn no_secret_in_what_is_read() {
        let mut m = with(&[name_is("x.test"), (51, list(b"\x00\x1d\x00\x06CANARY")), (41, list(b"\x00\x06CANARY\x00\x00\x00\x00")), (35, b"CANARY".to_vec()), (0x4469, b"CANARY".to_vec())]);
        m[10..16].copy_from_slice(b"CANARY");
        let h = read(&m).unwrap();
        assert_eq!(h.name.as_deref(), Some("x.test"));
        assert!(!format!("{h:?}").contains("CANARY"));
    }

    /// The pieces of the plan's Appendix C: the name is there after the third only, whichever comes when.
    #[test]
    fn pieces_in_any_order() {
        let m = of_the_rfc();
        assert_eq!(m.len(), 241);
        let cuts = [150..241, 60..151, 0..61];
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let mut p = Pieces::default();
            for (n, i) in order.into_iter().enumerate() {
                assert!(n == 0 || p.head().len() < 241);
                p.put(cuts[i].start as u64, &m[cuts[i].clone()]);
            }
            assert_eq!(p.head(), m);
            assert_eq!(p.have, [(0, 241)]);
        }
        let mut p = Pieces::default();
        p.put(150, &m[150..]);
        p.put(60, &m[60..151]);
        assert_eq!(p.head(), b"");
        // cut before the name's end: a name that isn't whole is not shown
        let end = m.windows(11).position(|w| w == b"example.com").unwrap() + 11;
        let cut = read(&m[..end - 1]).unwrap();
        assert_eq!((cut.whole, cut.name), (false, None));
        assert_eq!(read(&m[..end]).unwrap().name.as_deref(), Some("example.com"));
    }

    /// Against a slow and simple model: the first octet to come for a place stays.
    #[test]
    fn pieces_that_overlap() {
        let mut seed = 1u32;
        let mut next = |n: u32| {
            seed = seed.wrapping_mul(0x915f_77f5).wrapping_add(0x3c6e_f372);
            (seed >> 16) % n
        };
        for _ in 0..300 {
            let (mut p, mut model) = (Pieces::default(), vec![None; 400]);
            for n in 0..30u8 {
                let (at, len) = (next(300) as usize, next(60) as usize);
                p.put(at as u64, &vec![n; len]);
                for m in &mut model[at..at + len] {
                    m.get_or_insert(n);
                }
                let head: Vec<u8> = model.iter().map_while(|m| *m).collect();
                assert_eq!(p.head(), head);
                assert!(p.have.windows(2).all(|w| w[0].1 < w[1].0));
            }
        }
    }

    #[test]
    fn pieces_have_limits() {
        let mut p = Pieces::default();
        for at in 0..500 {
            p.put(at * 10, b"x");
        }
        assert_eq!((p.have.len(), p.buf.len()), (APART, 631));
        // one that touches others still goes in, one beyond the end does not
        p.put(1, &[b'y'; 9]);
        assert_eq!((p.head().len(), p.have.len()), (11, APART - 1));
        p.put(u64::MAX, b"z");
        p.put(LONGEST as u64, b"z");
        p.put(0, &vec![0; 100_000]);
        assert_eq!((p.head().len(), p.buf.len()), (LONGEST, LONGEST));
    }

    #[test]
    fn tls_records() {
        let m = of_the_rfc();
        for size in [1, 5, 100, 240, 241, 9000] {
            let r = in_records(&m, size);
            assert!(begins(&r), "{size}");
            assert_eq!(records(&r), m);
            assert_eq!(length(&records(&r)), Some(241));
            assert!(m.starts_with(&records(&r[..r.len() - 1])));
        }
        // the next record is something else
        assert_eq!(records(&[in_records(&m, 100), vec![20, 3, 3, 0, 1, 1]].concat()), m);
        // another message, another record, too short, too long, cut, no TLS, a hello of 65 KiB
        for no in ["16030100 0502", "1703030005 01", "1603010000 01", "1603014001 01", "16030100", "474554202f20", "1603010200 010101fc03"] {
            let no = hex(no);
            assert!(!begins(&no), "{no:x?}");
        }
    }

    /// Cut anywhere, and any octet changed: an answer, and never a panic.
    #[test]
    fn hostile_hellos() {
        let m = with(&[name_is("example.org"), (16, list(b"\x02h2")), (43, vec![2, 3, 4]), (0xfe0d, vec![])]);
        for n in 0..m.len() {
            let h = read(&m[..n]);
            assert!(h.is_none_or(|h| !h.whole && h.name.is_none_or(|n| n == "example.org")));
            let _ = records(&in_records(&m, 7)[..n]);
        }
        for at in 0..m.len() {
            for x in 0..=255 {
                let mut c = m.clone();
                c[at] = x;
                let _ = read(&c);
                let _ = records(&c[at..]);
            }
        }
    }
}
