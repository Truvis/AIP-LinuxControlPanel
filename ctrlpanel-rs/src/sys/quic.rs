// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The beginning of a QUIC connection: long headers of versions 1 and 2, and what is inside the
//! client's Initial packets, where the ClientHello with the site's name is.
//!
//! An Initial is encrypted with a key that follows from the packet itself (RFC 9001 5.2: a salt
//! everybody knows and the connection ID in the client's first packet), so whoever sees it can read
//! it. That the tag fits proves the key was right and the bytes are whole. It proves nothing about
//! the sender, and the name inside is only what the client asked for.
//!
//! AES-128, HMAC and GHASH stand here because the crate has only sha2, and one direction for a few
//! packets a second is little code. It does not run in constant time and need not: there is no secret.
//!
//! Sources: RFC 9000 12.2, 16, 17.2 and 19, RFC 9001 5 (keys and protection), RFC 9369 3 (version 2:
//! other packet types, salt and labels), RFC 5869 and RFC 8446 7.1 (HKDF), RFC 2104 (HMAC), FIPS 197
//! (AES), NIST SP 800-38D 6.3, 6.4 and 7.2 (GCM).

use sha2::{Digest, Sha256};

/// RFC 9000 15, RFC 9369 3.1.
pub const V1: u32 = 1;
pub const V2: u32 = 0x6b33_43cf;
/// The longest Initial that is opened. A client's fits in one datagram, so in 1,500 octets as a rule.
const LARGEST: usize = 9000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// A connection ID: 20 octets at most in both versions (RFC 9000 17.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cid {
    id: [u8; 20],
    len: u8,
}

impl Cid {
    fn read(b: &[u8]) -> Option<Cid> {
        let mut id = [0; 20];
        id.get_mut(..b.len())?.copy_from_slice(b);
        Some(Cid { id, len: b.len() as u8 })
    }
    pub fn octets(&self) -> &[u8] {
        self.id.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

/// The readable part of a long header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Long {
    pub version: u32,
    pub kind: Kind,
    /// The connection ID it is addressed to.
    pub dcid: Cid,
    /// Where the packet number begins (not in a Retry, which has none).
    number: usize,
    /// Where the packet ends: another one can follow in the same datagram.
    pub end: usize,
}

/// A number of 1, 2, 4 or 8 octets, as its two top bits say, and where the next field begins (RFC 9000 16).
fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let end = at.checked_add(1 << (b.get(at)? >> 6))?;
    let (first, rest) = b.get(at..end)?.split_first()?;
    Some((rest.iter().fold(u64::from(first & 0x3f), |n, x| n << 8 | u64::from(*x)), end))
}

/// The long header at the start of `b`, a datagram or what is left of it, which was `wire` octets long before
/// the capture cut it. None unless it is a sound one of version 1 or 2. That also recognises QUIC on any port: four
/// octets have to be one of two versions, and the lengths have to fit.
pub fn long_header(b: &[u8], wire: usize) -> Option<Long> {
    let first = *b.first()?;
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(b.get(1..5)?.try_into().ok()?);
    // the same four types, numbered differently (RFC 9000 17.2, RFC 9369 3.2)
    let kind = match (version, first >> 4 & 3) {
        (V1, 0) | (V2, 1) => Kind::Initial,
        (V1, 1) | (V2, 2) => Kind::ZeroRtt,
        (V1, 2) | (V2, 3) => Kind::Handshake,
        (V1, 3) | (V2, 0) => Kind::Retry,
        _ => return None,
    };
    let to = 6 + usize::from(*b.get(5)?);
    let dcid = Cid::read(b.get(6..to)?)?;
    let from = to + 1 + usize::from(*b.get(to)?);
    Cid::read(b.get(to + 1..from)?)?;
    if kind == Kind::Retry {
        // a token, which can't be empty, and a tag of 16 octets, up to the end of the datagram
        return (wire >= from + 17).then_some(Long { version, kind, dcid, number: from, end: wire });
    }
    let mut at = from;
    if kind == Kind::Initial {
        let (token, next) = varint(b, at)?;
        at = next.checked_add(usize::try_from(token).ok()?)?;
    }
    let (len, number) = varint(b, at)?;
    // the packet number and the payload: 4 octets, then the 16 that unmask the header (RFC 9001 5.4.2)
    let end = number.checked_add(usize::try_from(len).ok().filter(|n| *n >= 20)?)?;
    (end <= wire).then_some(Long { version, kind, dcid, number, end })
}

/// What is inside a client's Initial: `b` begins with it, `l` is its header, `first_dcid` the connection ID that the
/// client addressed its first Initial to, or its first one after a Retry. None when the tag doesn't fit, so when it
/// was another ID, it isn't a client's, or the capture cut it.
pub fn open_client(b: &[u8], l: &Long, first_dcid: &Cid) -> Option<Vec<u8>> {
    open(b, l, first_dcid, "client in")
}

fn open(b: &[u8], l: &Long, first_dcid: &Cid, side: &str) -> Option<Vec<u8>> {
    if l.kind != Kind::Initial || l.end > LARGEST {
        return None;
    }
    let packet = b.get(..l.end)?;
    let k = Keys::new(l.version, first_dcid, side);
    // the header's own protection first (RFC 9001 5.4.1): the sample is taken as if the number had 4 octets
    let mask = k.hp.block(packet.get(l.number + 4..)?.first_chunk()?);
    let mut head = packet.get(..l.number + 4)?.to_vec();
    head[0] ^= mask[0] & 0x0f;
    // the reserved bits are 0 (RFC 9000 17.2): three of four wrong keys end here
    if head[0] & 0x0c != 0 {
        return None;
    }
    let start = l.number + usize::from(head[0] & 3) + 1;
    head.truncate(start);
    let mut nonce = k.iv;
    for ((h, m), at) in head[l.number..].iter_mut().zip(&mask[1..]).zip(12 - (start - l.number)..) {
        *h ^= m;
        // the number itself: a client that knows of no answer yet has to send all of it (RFC 9000 17.1)
        nonce[at] ^= *h;
    }
    let (text, tag) = packet.get(start..)?.split_last_chunk::<16>()?;
    if k.tag(&nonce, &head, text) != u128::from_be_bytes(*tag) {
        return None;
    }
    let mut plain = text.to_vec();
    k.stream(&nonce, &mut plain);
    Some(plain)
}

/// The pieces of the handshake in an Initial's payload, each with its offset. None when anything stands there that
/// isn't allowed in an Initial (RFC 9000 12.4 and 17.2.2): then nothing of it is to be believed.
pub fn crypto(plain: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut found = vec![];
    let mut at = 0;
    while let Some(&kind) = plain.get(at) {
        at += 1;
        let next = |at: &mut usize| -> Option<u64> {
            let (n, end) = varint(plain, *at)?;
            *at = end;
            Some(n)
        };
        match kind {
            // PADDING, PING
            0 | 1 => {}
            // ACK: largest, delay, how many ranges, the first one; then the ranges, and three counts in 03. The
            // claimed number costs nothing: each range takes octets that have to be there
            2 | 3 => {
                next(&mut at)?;
                next(&mut at)?;
                let ranges = next(&mut at)?;
                next(&mut at)?;
                for _ in 0..ranges {
                    next(&mut at)?;
                    next(&mut at)?;
                }
                for _ in 0..if kind == 3 { 3 } else { 0 } {
                    next(&mut at)?;
                }
            }
            // CRYPTO: offset, length, data
            6 => {
                let offset = next(&mut at)?;
                let end = usize::try_from(next(&mut at)?).ok()?.checked_add(at)?;
                found.push((offset, plain.get(at..end)?));
                at = end;
            }
            // CONNECTION_CLOSE: the error, the frame that led to it, and a text
            0x1c => {
                next(&mut at)?;
                next(&mut at)?;
                let end = usize::try_from(next(&mut at)?).ok()?.checked_add(at)?;
                plain.get(at..end)?;
                at = end;
            }
            _ => return None,
        }
    }
    Some(found)
}

// ---------------------------------------------------------------- keys

struct Keys {
    key: Aes,
    iv: [u8; 12],
    hp: Aes,
}

impl Keys {
    fn new(version: u32, first_dcid: &Cid, side: &str) -> Keys {
        /// RFC 9001 5.2 and RFC 9369 3.3.1.
        const SALT1: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
        const SALT2: [u8; 20] = [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];
        // the labels: RFC 9001 5.1, RFC 9369 3.3.2
        let (salt, [key, iv, hp]) = if version == V2 { (SALT2, ["quicv2 key", "quicv2 iv", "quicv2 hp"]) } else { (SALT1, ["quic key", "quic iv", "quic hp"]) };
        let secret: [u8; 32] = expand(&hmac(&salt, &[first_dcid.octets()]), side);
        Keys { key: Aes::new(&expand(&secret, key)), iv: expand(&secret, iv), hp: Aes::new(&expand(&secret, hp)) }
    }

    /// AES-GCM's key stream over `text`, both ways the same: the counter begins at 2 (SP 800-38D 7.2).
    fn stream(&self, nonce: &[u8; 12], text: &mut [u8]) {
        for (part, n) in text.chunks_mut(16).zip(2u32..) {
            for (t, k) in part.iter_mut().zip(self.key.block(&counter(nonce, n))) {
                *t ^= k;
            }
        }
    }

    /// AES-GCM's tag over the header and the encrypted text.
    fn tag(&self, nonce: &[u8; 12], head: &[u8], text: &[u8]) -> u128 {
        let h = Times::new(u128::from_be_bytes(self.key.block(&[0; 16])));
        let mut y = 0;
        for part in head.chunks(16).chain(text.chunks(16)) {
            let mut b = [0; 16];
            b[..part.len()].copy_from_slice(part);
            y = h.times(y ^ u128::from_be_bytes(b));
        }
        y = h.times(y ^ (((head.len() as u128 * 8) << 64) | (text.len() as u128 * 8)));
        y ^ u128::from_be_bytes(self.key.block(&counter(nonce, 1)))
    }
}

fn counter(nonce: &[u8; 12], n: u32) -> [u8; 16] {
    let mut b = [0; 16];
    b[..12].copy_from_slice(nonce);
    b[12..].copy_from_slice(&n.to_be_bytes());
    b
}

/// HMAC-SHA256 (RFC 2104). The keys here have 20 or 32 octets, never more than SHA-256's block of 64.
fn hmac(key: &[u8], message: &[&[u8]]) -> [u8; 32] {
    let pad = |with: u8| {
        let mut b = [with; 64];
        for (p, k) in b.iter_mut().zip(key) {
            *p ^= k;
        }
        b
    };
    let inner = message.iter().fold(Sha256::new_with_prefix(pad(0x36)), |h, part| h.chain_update(part)).finalize();
    Sha256::new_with_prefix(pad(0x5c)).chain_update(inner).finalize().into()
}

/// HKDF-Expand-Label without a context (RFC 8446 7.1), for 32 octets at most: one round of HKDF-Expand (RFC 5869 2.3).
fn expand<const N: usize>(secret: &[u8; 32], label: &str) -> [u8; N] {
    const { assert!(N <= 32) };
    let all = hmac(secret, &[&[0, N as u8, 6 + label.len() as u8], b"tls13 ", label.as_bytes(), &[0, 1]]);
    std::array::from_fn(|i| all[i])
}

/// Multiplication by one number in GCM's field (SP 800-38D 6.3), where the first bit of a block is the lowest power: four bits at a
/// time, with that number's products by 1, x, x^2, x^3 and their sums.
struct Times([u128; 16]);

/// Times x.
const fn up(y: u128) -> u128 {
    (y >> 1) ^ ((y & 1) * (0xe1 << 120))
}

/// What the last four bits of a number become when it is multiplied by x^4.
static CARRY: [u128; 16] = {
    let (mut t, mut i) = ([0; 16], 0);
    while i < 16 {
        t[i] = up(up(up(up(i as u128))));
        i += 1;
    }
    t
};

impl Times {
    fn new(h: u128) -> Times {
        let by = [up(up(up(h))), up(up(h)), up(h), h];
        Times(std::array::from_fn(|n| (0..4).filter(|bit| n >> bit & 1 == 1).fold(0, |sum, bit| sum ^ by[bit])))
    }
    fn times(&self, x: u128) -> u128 {
        (0..32).fold(0, |z: u128, i| (z >> 4) ^ CARRY[(z & 15) as usize] ^ self.0[(x >> (4 * i) & 15) as usize])
    }
}

// ---------------------------------------------------------------- AES-128 (FIPS 197), encryption only

/// Times x in AES's field (4.2).
const fn xtime(b: u8) -> u8 {
    (b << 1) ^ ((b >> 7) * 0x1b)
}

/// SubBytes' table (5.1.1): each octet's inverse in the field, then the affine transformation. It is found by going through
/// the powers of 3 in `p` and those of its inverse in `q`, so that q is always p's inverse.
static SBOX: [u8; 256] = {
    let (mut s, mut p, mut q) = ([0; 256], 1u8, 1u8);
    loop {
        p ^= xtime(p);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        s[p as usize] = 0x63 ^ q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        if p == 1 {
            break;
        }
    }
    s[0] = 0x63;
    s
};

/// SubBytes and MixColumns (5.1.3) in one: what an octet in a column's first row gives to the new column.
static MIX: [u32; 256] = {
    let (mut t, mut i) = ([0; 256], 0);
    while i < 256 {
        let s = SBOX[i];
        t[i] = u32::from_be_bytes([xtime(s), s, s, xtime(s) ^ s]);
        i += 1;
    }
    t
};

/// The eleven round keys, four words each.
struct Aes([[u32; 4]; 11]);

impl Aes {
    /// The key schedule (5.2).
    fn new(key: &[u8; 16]) -> Aes {
        let mut k = [words(key); 11];
        let mut round = 1;
        for r in 1..11 {
            let before = k[r - 1];
            let t = before[3].rotate_left(8).to_be_bytes().map(|b| SBOX[usize::from(b)]);
            let mut w = u32::from_be_bytes(t) ^ u32::from(round) << 24;
            for (new, old) in k[r].iter_mut().zip(before) {
                w ^= old;
                *new = w;
            }
            round = xtime(round);
        }
        Aes(k)
    }

    fn block(&self, b: &[u8; 16]) -> [u8; 16] {
        let mut s = words(b);
        for i in 0..4 {
            s[i] ^= self.0[0][i];
        }
        // ShiftRows (5.1.2): row r of a column comes from r columns further on
        let row = |s: &[u32; 4], c: usize, r: usize| usize::from(s[(c + r) % 4].to_be_bytes()[r]);
        for k in &self.0[1..10] {
            s = std::array::from_fn(|c| k[c] ^ MIX[row(&s, c, 0)] ^ MIX[row(&s, c, 1)].rotate_right(8) ^ MIX[row(&s, c, 2)].rotate_right(16) ^ MIX[row(&s, c, 3)].rotate_right(24));
        }
        let mut out = [0; 16];
        for (c, o) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *o = (self.0[10][c] ^ u32::from_be_bytes(std::array::from_fn(|r| SBOX[row(&s, c, r)]))).to_be_bytes();
        }
        out
    }
}

fn words(b: &[u8; 16]) -> [u32; 4] {
    std::array::from_fn(|i| u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s = s.replace(' ', "").into_bytes();
        s.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()
    }
    fn text(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    pub fn cid(b: &[u8]) -> Cid {
        Cid::read(b).unwrap()
    }

    /// The other way round, for tests: `head` is a header with its number at the end, in the clear.
    fn seal(head: &[u8], plain: &[u8], version: u32, first_dcid: &Cid, side: &str) -> Vec<u8> {
        let k = Keys::new(version, first_dcid, side);
        let number = head.len() - usize::from(head[0] & 3) - 1;
        let mut nonce = k.iv;
        for (n, h) in nonce.iter_mut().rev().zip(head[number..].iter().rev()) {
            *n ^= h;
        }
        let mut all = [head, plain].concat();
        k.stream(&nonce, &mut all[head.len()..]);
        let tag = k.tag(&nonce, head, &all[head.len()..]);
        all.extend(tag.to_be_bytes());
        let mask = k.hp.block(all[number + 4..number + 20].try_into().unwrap());
        all[0] ^= mask[0] & 0x0f;
        for i in 0..head.len() - number {
            all[number + i] ^= mask[1 + i];
        }
        all
    }

    /// A client's Initial of version 1 or 2, addressed to `dcid`, with these CRYPTO frames, filled up to 1,200 octets.
    pub fn initial(version: u32, dcid: &[u8], first_dcid: &[u8], token: &[u8], number: u8, frames: &[(usize, &[u8])]) -> Vec<u8> {
        let mut plain = vec![];
        for (at, data) in frames {
            plain.extend([6, 0x40 | (at >> 8) as u8, *at as u8, 0x40 | (data.len() >> 8) as u8, data.len() as u8]);
            plain.extend(*data);
        }
        let mut head = vec![if version == V2 { 0xd0 } else { 0xc0 }];
        head.extend(version.to_be_bytes());
        head.push(dcid.len() as u8);
        head.extend(dcid);
        head.extend([3, 0xaa, 0xbb, 0xcc, token.len() as u8]);
        head.extend(token);
        plain.resize(plain.len().max(1200 - head.len() - 2 - 1 - 16), 0);
        let len = plain.len() + 1 + 16;
        head.extend([0x40 | (len >> 8) as u8, len as u8, number]);
        seal(&head, &plain, version, &cid(first_dcid), "client in")
    }

    /// FIPS 197 Appendix B, and C.1 of its first edition; RFC 4231 4.3; the third test case of the GCM specification, which
    /// the kernel's crypto/testmgr.h has too.
    #[test]
    fn aes_hmac_and_gcm_as_published() {
        let aes = |key: &str, block: &str| text(&Aes::new(hex(key).as_slice().try_into().unwrap()).block(hex(block).as_slice().try_into().unwrap()));
        assert_eq!(aes("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734"), "3925841d02dc09fbdc118597196a0b32");
        assert_eq!(aes("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff"), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(text(&hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let k = Keys { key: Aes::new(hex("feffe9928665731c6d6a8f9467308308").as_slice().try_into().unwrap()), iv: [0; 12], hp: Aes::new(&[0; 16]) };
        let nonce = hex("cafebabefacedbaddecaf888").as_slice().try_into().unwrap();
        let mut t = hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
        k.stream(&nonce, &mut t);
        assert_eq!(text(&t), "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985");
        assert_eq!(format!("{:032x}", k.tag(&nonce, &[], &t)), "4d5c2af327cd64a62cf35abd2ba6fab4");
    }

    /// RFC 9001 A.1 and RFC 9369 A.1: the keys of both sides, for the connection ID 8394c8f03e515708.
    #[test]
    fn keys_of_both_versions() {
        let first = cid(&hex("8394c8f03e515708"));
        assert_eq!(text(&hmac(&hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), &[first.octets()])), "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");
        assert_eq!(text(&hmac(&hex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), &[first.octets()])), "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba");
        for (version, side, key, iv, hp) in [
            (V1, "client in", "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"),
            (V1, "server in", "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"),
            (V2, "client in", "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"),
            (V2, "server in", "82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652", "edf6d05c83121201b436e16877593c3a"),
        ] {
            let k = Keys::new(version, &first, side);
            // the first round key is the key itself (FIPS 197 5.2)
            let of = |a: &Aes| a.0[0].iter().map(|w| format!("{w:08x}")).collect::<String>();
            assert_eq!((of(&k.key).as_str(), text(&k.iv).as_str(), of(&k.hp).as_str()), (key, iv, hp), "version {version:x}, {side}");
        }
    }

    /// The CRYPTO frame of the client's Initial in RFC 9001 A.2 and RFC 9369 A.2: a ClientHello for example.com.
    pub const HELLO_FRAME: &str = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d00170018 \
        00100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e040305030603020308040805080600 \
        2d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff";

    /// The client's Initial of RFC 9001 A.2.
    pub const CLIENT1: &str = "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad6750 \
        0cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf \
        012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6 \
        a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63 \
        ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac698 \
        90f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699d \
        bfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b76695333 \
        4113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd \
        d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19 \
        896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f35 \
        5e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f \
        76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc852 \
        44259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c \
        8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";

    /// The client's Initial of RFC 9369 A.2, the same in version 2.
    pub const CLIENT2: &str = "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2 \
        053d21f57c5d250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500cb9122faa9f1df66c392079a1b40f0de1c605419 \
        6a11cbea40afb6ef5253cd6818f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f78 \
        4a65e03f2c4fbe11a53c7777c023462239dd6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f \
        697545460c806910d2c355f1d253bc9d2452aaa549e27a1fac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c1216ccce2d0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e54df1 \
        6efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab55 \
        89329de714d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff99c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91abfe43960977c87471cf9ad4074d30e10d6a7f03c63b \
        d5d4317f68ff325ba3bd80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388 \
        d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61f6b5b984d4d3dfa033c1 \
        bb7e4f0037febf406d91c0dccf32acf423cfa1e7071010d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e06ebfde2 \
        06bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d134b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52 \
        fdf1e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e38d209d0fa6536d27a5d6fbb17641cde27525d61093f1b280 \
        72d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b536f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb199a37ddec600545473cfb5a05e08d0b209973 \
        b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc";

    /// RFC 9001 A.2 and RFC 9369 A.2: the packets are opened, and closing them again gives the same octets.
    #[test]
    fn the_clients_initial_of_both_rfcs() {
        let first = cid(&hex("8394c8f03e515708"));
        let mut frame = hex(HELLO_FRAME);
        frame.resize(1162, 0);
        for (version, packet, head) in [(V1, CLIENT1, "c300000001088394c8f03e5157080000449e00000002"), (V2, CLIENT2, "d36b3343cf088394c8f03e5157080000449e00000002")] {
            let b = hex(packet);
            assert_eq!(b.len(), 1200);
            let l = long_header(&b, b.len()).unwrap();
            assert_eq!((l.version, l.kind, l.dcid, l.number, l.end), (version, Kind::Initial, first, 18, 1200));
            let plain = open_client(&b, &l, &first).unwrap();
            assert!(plain == frame);
            let pieces = crypto(&plain).unwrap();
            assert_eq!((pieces.len(), pieces[0].0, pieces[0].1), (1, 0, &frame[4..245]));
            assert!(seal(&hex(head), &frame, version, &first, "client in") == b);
            // the server's own ID, a server's key, another octet anywhere: nothing
            assert_eq!(open_client(&b, &l, &cid(&hex("f067a5502a4262b5"))), None);
            assert_eq!(open(&b, &l, &first, "server in"), None);
            for at in [0, 3, 10, 16, 18, 30, 700, 1199] {
                let mut c = b.clone();
                c[at] ^= 1;
                assert!(long_header(&c, c.len()).and_then(|l| open_client(&c, &l, &first)).is_none(), "octet {at}");
            }
            // cut by the capture: recognised, not opened
            let cut = &b[..1100];
            assert_eq!(long_header(cut, 1200), Some(l));
            assert_eq!(open_client(cut, &l, &first), None);
        }
    }

    /// RFC 9001 A.3 and RFC 9369 A.3: the server's answer has no connection ID, and its key is made of the client's.
    #[test]
    fn the_servers_initial_of_both_rfcs() {
        let first = cid(&hex("8394c8f03e515708"));
        let payload = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304";
        for (version, packet, head) in [
            (V1, "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee", "c1000000010008f067a5502a4262b50040750001"),
            (V2, "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca84bed8521e2e140", "d16b3343cf0008f067a5502a4262b50040750001"),
        ] {
            let b = hex(packet);
            let l = long_header(&b, b.len()).unwrap();
            assert_eq!((l.version, l.kind, l.dcid, l.end), (version, Kind::Initial, Cid::default(), 135));
            assert_eq!(text(&open(&b, &l, &first, "server in").unwrap()), payload);
            assert!(seal(&hex(head), &hex(payload), version, &first, "server in") == b);
            assert_eq!(open_client(&b, &l, &first), None);
            let plain = hex(payload);
            let pieces = crypto(&plain).unwrap();
            assert_eq!((pieces.len(), pieces[0].0, pieces[0].1.len()), (1, 0, 90));
        }
    }

    /// RFC 9001 A.4 and RFC 9369 A.4: a Retry is one in both, though version 2 numbers it 0.
    #[test]
    fn packet_types_of_both_versions() {
        for (packet, version) in [("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba", V1), ("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6", V2)] {
            let b = hex(packet);
            let l = long_header(&b, b.len()).unwrap();
            assert_eq!((l.kind, l.version, l.end), (Kind::Retry, version, 36));
            assert_eq!(long_header(&b[..31], 31), None, "no token");
        }
        // the same header with each type: the length field stands where a token's would only in an Initial
        let kind = |version: u32, n: u8| {
            let mut b = vec![0xc0 | n << 4];
            b.extend(version.to_be_bytes());
            b.extend([0, 0]);
            b.extend([0x15; 60]);
            long_header(&b, b.len()).map(|l| l.kind)
        };
        assert_eq!([0, 1, 2, 3].map(|n| kind(V1, n)), [Kind::Initial, Kind::ZeroRtt, Kind::Handshake, Kind::Retry].map(Some));
        assert_eq!([0, 1, 2, 3].map(|n| kind(V2, n)), [Kind::Retry, Kind::Initial, Kind::ZeroRtt, Kind::Handshake].map(Some));
        // the shortest one that can be: 20 octets behind the length, and all of them there
        let short = |len: u8, there: usize| [&[0xc0, 0, 0, 0, 1, 0, 0, 0, len][..], &vec![0; there]].concat();
        assert_eq!([(20, 20), (19, 20), (20, 19), (21, 20)].map(|(l, n)| long_header(&short(l, n), 9 + n).map(|h| h.end)), [Some(29), None, None, None]);
        assert_eq!([0, 0xff00_001d, 0x709a_50c4, 0x0a0a_0a0a].map(|v| kind(v, 0)), [None; 4]);
    }

    #[test]
    fn frames_of_an_initial() {
        let ok = |b: &str| crypto(&hex(b)).map(|v| v.iter().map(|(at, d)| (*at, text(d))).collect::<Vec<_>>());
        // PADDING, PING, ACK with two ranges, ACK with ECN, a refusal, two pieces
        assert_eq!(ok("00000001 02 05 4010 02 00 0101 0202 03 05 00 00 00 010203 1c 4128 06 02 6e6f 06 05 02 abcd 06 80000001 00"), Some(vec![(5, "abcd".into()), (1, String::new())]));
        assert_eq!(ok(""), Some(vec![]));
        // STREAM, HANDSHAKE_DONE, an application's close: not in an Initial
        for bad in ["08 00", "1e", "1d 00 00", "06 00 05 abcd", "06 00", "02 05 00 ffffffffffffffff 00 0101", "1c 00 00 05 61", "06 00 ffffffffffffffff 00"] {
            assert_eq!(ok(bad), None, "{bad}");
        }
    }

    /// Whatever stands in a packet, and wherever it is cut: an answer, and never a panic; and no QUIC in what is only chance.
    #[test]
    fn hostile_packets() {
        let first = cid(&hex("8394c8f03e515708"));
        for packet in [CLIENT1, CLIENT2] {
            let b = hex(packet);
            for n in 0..b.len() {
                assert_eq!(long_header(&b[..n], n), None);
                if let Some(l) = long_header(&b[..n], b.len()) {
                    assert_eq!(open_client(&b[..n], &l, &first), None);
                }
            }
            for at in 0..30 {
                for x in 0..=255 {
                    let mut c = b.clone();
                    c[at] = x;
                    if let Some(l) = long_header(&c, c.len()) {
                        assert!(l.end <= c.len());
                        let _ = open_client(&c, &l, &first);
                    }
                }
            }
        }
        // chance: SplitMix64
        let mut seed = 7u64;
        let mut next = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (seed ^ seed >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z ^ z >> 27
        };
        for _ in 0..20_000 {
            let b: Vec<u8> = (0..8).flat_map(|_| next().to_be_bytes()).collect();
            assert_eq!(long_header(&b, b.len()), None);
            let _ = crypto(&b);
        }
    }
}
