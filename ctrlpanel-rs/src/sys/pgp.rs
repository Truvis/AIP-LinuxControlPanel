// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! OpenPGP public keys: the primary key fingerprints in a key file, ASCII-armored or binary, so
//! a repository's signing key can be checked against the fingerprint its vendor publishes before
//! the package manager is told to trust it. apt trusts every key in a `Signed-By` file, so a file
//! holding any primary key that isn't pinned is refused whole. What is written is the armor of the
//! packets checked here, never the download itself: gpg, apt and this file needn't agree on what
//! counts as a key in it (apt's gpgv method decodes every "-----BEGIN" block, whatever its kind).
//!
//! RFC 9580: packet headers (4.2), the Public-Key packet (tag 6, 5.5.2), fingerprints (5.5.4):
//! v4 is SHA-1 over 0x99, a two-octet length and the packet body; v6 is SHA-256 over 0x9B, a
//! four-octet length and the body. ASCII armor (6). Version 5 keys (LibrePGP, not in RFC 9580)
//! and anything else are refused rather than guessed at.

use sha1::{Digest, Sha1};
use sha2::Sha256;

/// The primary keys' fingerprints in `data` (one or more keys, armored or binary), upper-case
/// hex in file order: 40 digits for v4 keys, 64 for v6.
pub fn primary_fingerprints(data: &[u8]) -> Result<Vec<String>, String> {
    let bin = if armored(data) { dearmor(data)? } else { data.to_vec() };
    let mut out = Vec::new();
    let mut i = 0;
    while i < bin.len() {
        let (tag, body, next) = packet(&bin, i)?;
        if tag == 6 {
            out.push(fingerprint(body)?);
        }
        i = next;
    }
    if out.is_empty() {
        return Err("there is no OpenPGP public key in it".into());
    }
    Ok(out)
}

/// Each primary key in `data` with how long it can still make signatures that verify (seconds
/// since 1970), or None when that doesn't end. A key's life is its creation time plus the Key
/// Expiration Time (RFC 9580 5.2.3.13) of its most recent self-signature (a certification of one
/// of its user IDs, or a direct-key signature); a subkey's, its own creation time plus that of
/// its most recent binding signature (0x18), and never past the primary's. A signature made by a
/// key past its life is reported by gpgv as EXPKEYSIG, which apt refuses, even while the
/// primary is valid. So this is the latest end among the keys that can sign: the primary unless
/// its Key Flags (5.2.3.29) say it can't, and each bound subkey whose flags allow signing (keys
/// without flags count as able to). A vendor that extends a key's life publishes a new
/// self-signature or binding, so the copy on disk goes stale while the vendor's doesn't.
pub fn expiries(data: &[u8]) -> Result<Vec<(String, Option<u64>)>, String> {
    // the newest signature found so far: (made, Key Expiration Time offset, Key Flags)
    type Sig = Option<(u64, u64, Option<u8>)>;
    struct Key {
        fpr: String,
        created: u64,
        own: Sig,
        // each subkey: created, its newest binding
        subs: Vec<(u64, Sig)>,
    }
    let bin = if armored(data) { dearmor(data)? } else { data.to_vec() };
    let mut keys: Vec<Key> = Vec::new();
    let mut i = 0;
    let newer = |slot: &mut Sig, s: (u64, u64, Option<u8>)| {
        if slot.is_none_or(|(made, _, _)| s.0 >= made) {
            *slot = Some(s);
        }
    };
    let created_of = |body: &[u8]| body.get(1..5).map_or(0, |b| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)));
    while i < bin.len() {
        let (tag, body, next) = packet(&bin, i)?;
        match tag {
            6 => keys.push(Key { fpr: fingerprint(body)?, created: created_of(body), own: None, subs: Vec::new() }),
            14 => {
                if let Some(k) = keys.last_mut() {
                    k.subs.push((created_of(body), None));
                }
            }
            2 => {
                if let Some(k) = keys.last_mut() {
                    match k.subs.last_mut() {
                        Some((_, bind)) => {
                            if let Some(s) = signature(body, &k.fpr, &[0x18]) {
                                newer(bind, s);
                            }
                        }
                        None => {
                            if let Some(s) = signature(body, &k.fpr, &[0x10, 0x11, 0x12, 0x13, 0x1f]) {
                                newer(&mut k.own, s);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i = next;
    }
    if keys.is_empty() {
        return Err("there is no OpenPGP public key in it".into());
    }
    // None: never ends
    let end = |created: u64, s: Sig| s.and_then(|(_, off, _)| (off > 0).then_some(created + off));
    let signs = |s: Sig| s.and_then(|(_, _, f)| f).is_none_or(|f| f & 0x02 != 0);
    Ok(keys
        .into_iter()
        .map(|k| {
            let primary = end(k.created, k.own);
            let mut ends: Vec<Option<u64>> = Vec::new();
            if signs(k.own) {
                ends.push(primary);
            }
            for (created, bind) in &k.subs {
                if bind.is_some() && signs(*bind) {
                    let sub = end(*created, *bind);
                    ends.push(match (sub, primary) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    });
                }
            }
            if ends.is_empty() {
                ends.push(primary);
            }
            let last = if ends.iter().any(Option::is_none) { None } else { ends.into_iter().flatten().max() };
            (k.fpr, last)
        })
        .collect())
}

/// A version 4 or 6 signature of one of `types` by the key with fingerprint `fpr`: when it was
/// made, its Key Expiration Time (0: never) and its Key Flags' first octet, if any. Subpackets
/// per RFC 9580 5.2.3.7; the expiry and flags count only in the hashed area.
fn signature(b: &[u8], fpr: &str, types: &[u8]) -> Option<(u64, u64, Option<u8>)> {
    let ver = *b.first()?;
    let kind = *b.get(1)?;
    if !types.contains(&kind) {
        return None;
    }
    let be = |s: &[u8]| s.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    let n = match ver {
        4 => 2,
        6 => 4,
        _ => return None,
    };
    let hl = usize::try_from(be(b.get(4..4 + n)?)).ok()?;
    let hashed = b.get(4 + n..4 + n + hl)?;
    let ul_at = 4 + n + hl;
    let ul = usize::try_from(be(b.get(ul_at..ul_at + n)?)).ok()?;
    let unhashed = b.get(ul_at + n..ul_at + n + ul)?;
    let (mut made, mut expiry, mut flags, mut issuer_ok) = (0u64, 0u64, None::<u8>, None::<bool>);
    for (area, is_hashed) in [(hashed, true), (unhashed, false)] {
        let mut j = 0;
        while j < area.len() {
            let o1 = usize::from(area[j]);
            let (len, start) = match o1 {
                0..=191 => (o1, j + 1),
                192..=254 => (((o1 - 192) << 8) + usize::from(*area.get(j + 1)?) + 192, j + 2),
                _ => (usize::try_from(be(area.get(j + 1..j + 5)?)).ok()?, j + 5),
            };
            let sub = area.get(start..start + len)?;
            let (t, v) = (sub.first()? & 0x7f, &sub[1..]);
            match t {
                2 if is_hashed && v.len() == 4 => made = be(v),
                9 if is_hashed && v.len() == 4 => expiry = be(v),
                27 if is_hashed && !v.is_empty() => flags = Some(v[0]),
                // issuer key ID: the low 64 bits of a v4 fingerprint, the high 64 of a v6 one
                16 if v.len() == 8 => {
                    let id: String = v.iter().map(|x| format!("{x:02X}")).collect();
                    issuer_ok = Some(issuer_ok.unwrap_or(false) || fpr.ends_with(&id) || fpr.starts_with(&id));
                }
                33 if v.len() > 1 => {
                    let f: String = v[1..].iter().map(|x| format!("{x:02X}")).collect();
                    issuer_ok = Some(issuer_ok.unwrap_or(false) || f == fpr);
                }
                _ => {}
            }
            j = start + len;
        }
    }
    (issuer_ok != Some(false)).then_some((made, expiry, flags))
}

/// One certificate of a keyring: its primary key's fingerprint, its subkeys' and its packets.
#[derive(Clone, Debug, PartialEq)]
pub struct Cert {
    /// The primary key's fingerprint.
    pub fpr: String,
    /// Its subkeys' fingerprints.
    pub subkeys: Vec<String>,
    /// Its packets as they are in the keyring, from the primary key to the next one.
    pub bytes: Vec<u8>,
}

impl Cert {
    /// Whether a signature's issuer (a fingerprint, or a 16-digit key ID: the low 64 bits of a v4
    /// fingerprint, the high 64 of a v6 one) is this certificate's primary key or a subkey.
    pub fn issued(&self, issuer: &str) -> bool {
        std::iter::once(&self.fpr).chain(&self.subkeys).any(|f| f == issuer || (issuer.len() == 16 && (f.ends_with(issuer) || (f.len() == 64 && f.starts_with(issuer)))))
    }
}

/// The certificates in a keyring file (armored or binary), in file order.
pub fn certificates(data: &[u8]) -> Result<Vec<Cert>, String> {
    let bin = if armored(data) { dearmor(data)? } else { data.to_vec() };
    let mut out: Vec<Cert> = Vec::new();
    let mut i = 0;
    while i < bin.len() {
        let (tag, body, next) = packet(&bin, i)?;
        match tag {
            6 => out.push(Cert { fpr: fingerprint(body)?, subkeys: Vec::new(), bytes: Vec::new() }),
            14 => {
                if let Some(c) = out.last_mut() {
                    c.subkeys.push(fingerprint(body)?);
                }
            }
            _ => {}
        }
        if let Some(c) = out.last_mut() {
            c.bytes.extend_from_slice(&bin[i..next]);
        }
        i = next;
    }
    if out.is_empty() {
        return Err("there is no OpenPGP public key in it".into());
    }
    Ok(out)
}

/// Who made the signatures in `data`: an apt InRelease (clear-signed), a Release.gpg (armored or
/// binary) or any armored signature. Each is the issuer's fingerprint (subpacket 33) where the
/// signature names it, else its 16-digit key ID (subpacket 16), upper case.
pub fn signers(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let bin = if text.contains("-----BEGIN PGP SIGNATURE-----") { dearmor_kind(data, "SIGNATURE").unwrap_or_default() } else { data.to_vec() };
    let hex = |d: &[u8]| d.iter().map(|x| format!("{x:02X}")).collect::<String>();
    let be = |s: &[u8]| s.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x));
    let mut out = Vec::new();
    let mut i = 0;
    while i < bin.len() {
        let Ok((tag, b, next)) = packet(&bin, i) else { break };
        i = next;
        if tag != 2 {
            continue;
        }
        let n = match b.first() {
            Some(4) => 2,
            Some(6) => 4,
            _ => continue,
        };
        let (mut fpr, mut id) = (None, None);
        let Some(hl) = b.get(4..4 + n).map(be) else { continue };
        let ul_at = 4 + n + hl;
        let Some(ul) = b.get(ul_at..ul_at + n).map(be) else { continue };
        for area in [b.get(4 + n..4 + n + hl), b.get(ul_at + n..ul_at + n + ul)].into_iter().flatten() {
            let mut j = 0;
            while j < area.len() {
                let o1 = usize::from(area[j]);
                let (len, start) = match o1 {
                    0..=191 => (o1, j + 1),
                    192..=254 => match area.get(j + 1) {
                        Some(o2) => (((o1 - 192) << 8) + usize::from(*o2) + 192, j + 2),
                        None => break,
                    },
                    _ => match area.get(j + 1..j + 5) {
                        Some(x) => (be(x), j + 5),
                        None => break,
                    },
                };
                let Some(sub) = area.get(start..start + len) else { break };
                match (sub.first().map(|t| t & 0x7f), sub.len()) {
                    (Some(33), l) if l > 2 => fpr = Some(hex(&sub[2..])),
                    (Some(16), 9) => id = Some(hex(&sub[1..])),
                    _ => {}
                }
                j = start + len;
            }
        }
        if let Some(who) = fpr.or(id) {
            out.push(who);
        }
    }
    out
}

/// An ASCII-armored public key block of binary packets (RFC 9580 6; base64 padded). The CRC-24 line
/// is optional there, but rpm's own parser (RHEL 8 and 9) looks for it to find the data's end.
pub fn enarmor(bin: &[u8]) -> String {
    let b64 = |b: &[u8]| {
        let mut s = crate::sys::sshkeys::b64_encode(b);
        while !s.len().is_multiple_of(4) {
            s.push('=');
        }
        s
    };
    let data = b64(bin);
    let lines: Vec<&str> = data.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    format!("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n={}\n-----END PGP PUBLIC KEY BLOCK-----\n", lines.join("\n"), b64(&crc24(bin).to_be_bytes()[1..]))
}

/// The armor checksum (RFC 9580 6.1.1).
fn crc24(data: &[u8]) -> u32 {
    data.iter().fold(0xb7_04ce, |crc, b| {
        (0..8).fold(crc ^ (u32::from(*b) << 16), |c, _| {
            let c = c << 1;
            if c & 0x100_0000 != 0 { c ^ 0x186_4cfb } else { c }
        })
    })
}

/// The public key blocks of a vendor's key file as binary packets (a binary file is one block), or
/// why it holds something else. Only what a Transferable Public Key is made of (RFC 9580 10.1) is
/// taken: primary keys (packet type 6) with their subkeys (14), user IDs (13, 17) and signatures
/// (2). gpg would also import a key from inside a compressed packet, and apt one from a block with
/// another title, so those are refused, not skipped.
pub fn transferable(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let blocks = if armored(data) {
        let text = std::str::from_utf8(data).map_err(|_| "the armored data isn't text".to_string())?;
        if let Some(l) = text.lines().map(str::trim).find(|l| l.starts_with("-----BEGIN") && *l != "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
            return Err(format!("it holds a block that isn't a public key: {}", crate::util::sanitize(&crate::util::ellipsize(l, 60))));
        }
        dearmor_blocks(data, "PUBLIC KEY BLOCK")?
    } else {
        vec![data.to_vec()]
    };
    for b in &blocks {
        if b.is_empty() {
            return Err("there is no OpenPGP public key in it".into());
        }
        let mut i = 0;
        while i < b.len() {
            let (tag, _, next) = packet(b, i)?;
            if !matches!(tag, 2 | 6 | 13 | 14 | 17) || (i == 0 && tag != 6) {
                return Err(format!("it holds something that isn't part of a public key (packet type {tag})"));
            }
            // a Legacy header without a length runs to the end of the file here, and could end
            // elsewhere for another reader
            if b[i] & 0x43 == 0x03 {
                return Err("it holds a packet without a length, which key files don't".into());
            }
            i = next;
        }
    }
    Ok(blocks)
}

/// A vendor's key file that passed [`check_pinned`].
#[derive(Clone, Debug, PartialEq)]
pub struct Pinned {
    /// The primary keys' fingerprints, in file order.
    pub fingerprints: Vec<String>,
    /// The file to write: the blocks that were checked, armored again.
    pub armored: String,
}

/// The keys in `data` if it holds nothing but public keys ([`transferable`]) and every primary key
/// there is one of `pinned` (spaces and case ignored), else why not.
pub fn check_pinned(data: &[u8], pinned: &[&str]) -> Result<Pinned, String> {
    let want: Vec<String> = pinned.iter().map(|p| normalize(p)).collect();
    let armored = transferable(data)?.iter().map(|b| enarmor(b)).collect::<String>();
    // read from the text that will be written, so what is checked is what is trusted
    let got = primary_fingerprints(armored.as_bytes())?;
    if let Some(bad) = got.iter().find(|f| !want.contains(f)) {
        return Err(format!("it holds a key that isn't the one published for this repository: {} (expected {})", spaced(bad), want.iter().map(|w| spaced(w)).collect::<Vec<_>>().join(" or ")));
    }
    Ok(Pinned { fingerprints: got, armored })
}

/// A fingerprint as hex digits only, upper case.
pub fn normalize(f: &str) -> String {
    f.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase()
}

/// A fingerprint in groups of four, as vendors print them.
pub fn spaced(f: &str) -> String {
    f.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

fn armored(data: &[u8]) -> bool {
    data.iter().position(|b| !b.is_ascii_whitespace()).is_some_and(|i| data[i..].starts_with(b"-----BEGIN PGP"))
}

/// The binary packets of every public key block in an armored file. Armor headers ("Key:
/// value" lines) and the optional CRC-24 line ("=" and four characters) are skipped.
fn dearmor(data: &[u8]) -> Result<Vec<u8>, String> {
    dearmor_kind(data, "PUBLIC KEY BLOCK")
}

/// The binary packets of every armored block of one kind ("PUBLIC KEY BLOCK", "SIGNATURE").
fn dearmor_kind(data: &[u8], kind: &str) -> Result<Vec<u8>, String> {
    Ok(dearmor_blocks(data, kind)?.concat())
}

/// [`dearmor_kind`], block by block.
fn dearmor_blocks(data: &[u8], kind: &str) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(data).map_err(|_| "the armored data isn't text".to_string())?;
    let (begin, end) = (format!("-----BEGIN PGP {kind}-----"), format!("-----END PGP {kind}-----"));
    let mut out = Vec::new();
    let mut b64: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == begin {
            b64 = Some(String::new());
        } else if line == end {
            let s = b64.take().ok_or("an armor end line without its start")?;
            out.push(crate::sys::sshkeys::b64_decode(&s).ok_or("the armored key isn't valid base64")?);
        } else if let Some(s) = b64.as_mut()
            && !line.is_empty()
            && !line.contains(':')
            && !line.starts_with('=')
        {
            s.push_str(line);
        }
    }
    if b64.is_some() {
        return Err("the armored key block isn't closed".into());
    }
    if out.iter().all(Vec::is_empty) {
        return Err("there is no public key block in it".into());
    }
    Ok(out)
}

/// The packet at `i`: its tag, its body and where the next one starts (RFC 9580 4.2, both the
/// OpenPGP and the Legacy header formats).
fn packet(b: &[u8], i: usize) -> Result<(u8, &[u8], usize), String> {
    let short = || "the key file ends inside a packet header".to_string();
    let at = |n: usize| b.get(n).copied().map(usize::from).ok_or_else(short);
    let be = |from: usize, n: usize| -> Result<usize, String> { b.get(from..from + n).ok_or_else(short).map(|s| s.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x))) };
    let h = b[i];
    if h & 0x80 == 0 {
        return Err("it isn't an OpenPGP key file".into());
    }
    let (tag, len, start) = if h & 0x40 != 0 {
        let o1 = at(i + 1)?;
        match o1 {
            0..=191 => (h & 0x3f, o1, i + 2),
            192..=223 => (h & 0x3f, ((o1 - 192) << 8) + at(i + 2)? + 192, i + 3),
            255 => (h & 0x3f, be(i + 2, 4)?, i + 6),
            _ => return Err("it uses partial body lengths, which key files don't".into()),
        }
    } else {
        let tag = (h >> 2) & 0x0f;
        match h & 3 {
            0 => (tag, at(i + 1)?, i + 2),
            1 => (tag, be(i + 1, 2)?, i + 3),
            2 => (tag, be(i + 1, 4)?, i + 5),
            // indeterminate length: to the end of the file
            _ => (tag, b.len() - (i + 1), i + 1),
        }
    };
    let end = start.checked_add(len).filter(|&e| e <= b.len()).ok_or("a packet runs past the end of the key file")?;
    Ok((tag, &b[start..end], end))
}

/// The fingerprint of a Public-Key packet body (RFC 9580 5.5.4).
fn fingerprint(body: &[u8]) -> Result<String, String> {
    let hex = |d: &[u8]| d.iter().map(|x| format!("{x:02X}")).collect::<String>();
    match body.first() {
        Some(4) => {
            let len = u16::try_from(body.len()).map_err(|_| "a version 4 key packet too long to fingerprint")?;
            let mut h = Sha1::new();
            h.update([0x99]);
            h.update(len.to_be_bytes());
            h.update(body);
            Ok(hex(&h.finalize()))
        }
        Some(6) => {
            let len = u32::try_from(body.len()).map_err(|_| "a version 6 key packet too long to fingerprint")?;
            let mut h = Sha256::new();
            h.update([0x9b]);
            h.update(len.to_be_bytes());
            h.update(body);
            Ok(hex(&h.finalize()))
        }
        Some(v) => Err(format!("it has a version {v} key, which ctrlpanel can't check (versions 4 and 6 only)")),
        None => Err("it has an empty key packet".into()),
    }
}

/// A key that isn't any vendor's (generated for the tests), for other modules' tests.
#[cfg(test)]
pub fn tests_key() -> &'static str {
    tests::ONE
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with GnuPG 2.4.4 (`gpg --quick-gen-key ... ed25519` and `rsa2048`), which
    // printed these fingerprints. The ed25519 key starts with a one-octet Legacy header, the RSA
    // key with a two-octet one.
    pub(super) const ONE: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxjmnBYJKwYBBAHaRw8BAQdAWfrmSsPuJrCLeFVfvBYDSQPtr5ttE/lCyyiN
3YNLp9C0HlRlc3QgT25lIDxvbmVAZXhhbXBsZS5pbnZhbGlkPoiTBBMWCgA7FiEE
dEYmBb7NGq1+HphlBBelpx7k7tkFAmsY5pwCGwMFCwkIBwICIgIGFQoJCAsCBBYC
AwECHgcCF4AACgkQBBelpx7k7tlN8QEAnRGCqzOJnRBqcWHsOwDm/sxHgHHoEhYu
yvo3JikXGuwBAP8lA7JufpBsYCz52bo1ovxnOn2VM5pS15A+dWi4gu8F
=HDTu
-----END PGP PUBLIC KEY BLOCK-----
";
    const ONE_FPR: &str = "74462605BECD1AAD7E1E98650417A5A71EE4EED9";
    const ONE_BIN: &str = "9833046b18e69c16092b06010401da470f0101074059fae64ac3ee26b08b78555fbc16034903edaf9b6d13f942cb288ddd834ba7d0b41e54657374204f6e65203c6f6e65406578616d706c652e696e76616c69643e88930413160a003b16210474462605becd1aad7e1e98650417a5a71ee4eed905026b18e69c021b03050b0908070202220206150a09080b020416020301021e07021780000a09100417a5a71ee4eed94df101009d1182ab33899d106a7161ec3b00e6fecc478071e812162ecafa372629171aec0100ff2503b26e7e906c602cf9d9ba35a2fc673a7d95339a52d7903e7568b882ef05";
    const TWO: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: an armor header, skipped

mQENBGsY5pwBCACyQCuCyK9P7pM15/OrDXFhMUvzp00NIYw3F1IQvltUSscZ6Ucl
ZZTB05ZN17SGhS11+HKH+Vhzyh5RS5V3kkXFlwuX5rQ9+XLoLFSJEz8lZGNNt0Tx
sPCRSwT2cgsLUoY9VHZc8+ecQf183odONR/mDwk5e+mCYd5oibb5mjtLm3jc/DAt
TX7X3qZPFTad24nFgBHF/hyDG3M356RPc9ecxr5uCNX1gsxASH0p5w1XiEYvy1cG
FTyjpbPvcMZ9HD0t/TZrXyMfFCwSRratkd1zz0tC6kr4pSNO/T7Za2bUsqDqdnIy
cBTAHXu5wbAZxOWXZhpU0ZTlTVNYHh70oPTBABEBAAG0HlRlc3QgVHdvIDx0d29A
ZXhhbXBsZS5pbnZhbGlkPokBUQQTAQoAOxYhBEvxUkFLMCcxnhgU6DM6lo4Slz2O
BQJrGOacAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEDM6lo4Slz2O
A4oH/0YLwhhttgzyOVEBjX0YW/WH0TmslwFkdIuALyWIfzoA5E4/kEOiwzfjdJKC
5QESgElvffYv8FjragN7QP+k1rw32Am5Fe9CwxBgpRRRn8RE5r+Fqi9K+lMRVJ8N
CwcyTGivmEEQ0dDcOZp7RoQSiyT8Ft8laFpxuEbUjUgl8KaT0XK56+G4bnHiHzJQ
PmATThi3jKQ7Z+co5QZiMDzi+awWPRxnGi3nNVJC95jZ1Bkakz18pW4xMN1naOAn
nLtcDDYKoET93juOI2kAe4laHbl1LRjFLDPQTkUDvHfNdV9V097c1nB8asYpFxwG
lIXE0VcLGxWoVvAWE6m2ieKGITM=
=GubX
-----END PGP PUBLIC KEY BLOCK-----
";
    const TWO_FPR: &str = "4BF152414B3027319E1814E8333A968E12973D8E";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Fingerprints as GnuPG printed them, from armor and from GnuPG's own binary export.
    #[test]
    fn v4_fingerprints_match_gnupg() {
        assert_eq!(primary_fingerprints(ONE.as_bytes()).unwrap(), [ONE_FPR]);
        assert_eq!(dearmor(ONE.as_bytes()).unwrap(), unhex(ONE_BIN), "armor decodes to gpg --export's bytes");
        assert_eq!(primary_fingerprints(&unhex(ONE_BIN)).unwrap(), [ONE_FPR]);
        assert_eq!(primary_fingerprints(TWO.as_bytes()).unwrap(), [TWO_FPR]);
        let both = format!("{ONE}\n{TWO}");
        assert_eq!(primary_fingerprints(both.as_bytes()).unwrap(), [ONE_FPR, TWO_FPR]);
    }

    /// RFC 9580's own samples (https://www.rfc-editor.org/rfc/rfc9580.txt): A.1, a v4 key given
    /// as a Legacy-header packet in hex and as new-format armor, one fingerprint; A.3, a v6
    /// certificate whose primary fingerprint is stated (its subkey's must not be reported).
    #[test]
    fn rfc9580_samples() {
        let a1 = unhex(&"98 33 04 53 f3 5f 0b 16  09 2b 06 01 04 01 da 47 0f 01 01 07 40 3f 09 89  94 bd d9 16 ed 40 53 19 79 34 e4 a8 7c 80 73 3a  12 80 d6 2f 80 10 99 2e 43 ee 3b 24 06".replace(' ', ""));
        let fpr = normalize("C959 BDBA FA32 A2F8 9A15  3B67 8CFD E121 9796 5A9A");
        assert_eq!(primary_fingerprints(&a1).unwrap(), std::slice::from_ref(&fpr));
        let a1_armor = "   -----BEGIN PGP PUBLIC KEY BLOCK-----

   xjMEU/NfCxYJKwYBBAHaRw8BAQdAPwmJlL3ZFu1AUxl5NOSofIBzOhKA1i+AEJku
   Q+47JAY=
   -----END PGP PUBLIC KEY BLOCK-----
";
        assert_eq!(primary_fingerprints(a1_armor.as_bytes()).unwrap(), [fpr]);
        let a3 = "-----BEGIN PGP PUBLIC KEY BLOCK-----

xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf
GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy
KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw
gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE
QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn
+eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh
BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8
j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805
I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==
-----END PGP PUBLIC KEY BLOCK-----
";
        assert_eq!(primary_fingerprints(a3.as_bytes()).unwrap(), ["CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9"]);
        assert!(check_pinned(a3.as_bytes(), &["12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885"]).is_err(), "a subkey fingerprint isn't a pin for the primary");
    }

    /// Pinning: spaces and case don't matter; a file with an extra key is refused whole, as apt
    /// would trust every key in it.
    #[test]
    fn pinned_keys_only() {
        assert!(check_pinned(ONE.as_bytes(), &["7446 2605 BECD 1AAD 7E1E  9865 0417 A5A7 1EE4 EED9"]).is_ok());
        assert!(check_pinned(ONE.as_bytes(), &[&ONE_FPR.to_lowercase()]).is_ok());
        let both = format!("{ONE}\n{TWO}");
        let e = check_pinned(both.as_bytes(), &[ONE_FPR]).unwrap_err();
        assert!(e.contains("4BF1 5241 4B30 2731 9E18  14E8") || e.contains("4BF1 5241 4B30 2731 9E18 14E8"), "{e}");
        assert!(check_pinned(both.as_bytes(), &[ONE_FPR, TWO_FPR]).is_ok());
        assert!(check_pinned(TWO.as_bytes(), &[ONE_FPR]).is_err());
    }

    /// What is written is what was checked: a second key where gpg or apt would find it but a
    /// reader of public key blocks wouldn't (a block with another title, a compressed packet) gets
    /// the file refused, armored or binary, and nothing of the download outside the key is kept.
    #[test]
    fn only_checked_keys_are_written() {
        let pin = [ONE_FPR];
        // apt's gpgv method decodes every block that starts with -----BEGIN
        for title in ["MESSAGE", "SIGNATURE", "PRIVATE KEY BLOCK"] {
            let e = check_pinned(format!("{ONE}\n{}", TWO.replace("PUBLIC KEY BLOCK", title)).as_bytes(), &pin).unwrap_err();
            assert!(e.contains("isn't a public key") && e.contains(title), "{e}");
        }
        let (one, two) = (unhex(ONE_BIN), dearmor(TWO.as_bytes()).unwrap());
        let new_packet = |tag: u8, body: &[u8]| [&[0xc0 | tag, 0xff][..], &(body.len() as u32).to_be_bytes(), body].concat();
        // compressed data (8) that is a stored key, a secret key (5), a literal (11), a marker (10)
        for tag in [8u8, 5, 11, 10] {
            let file = [&one[..], &new_packet(tag, &[&[0][..], &two].concat())].concat();
            for data in [file.clone(), enarmor(&file).into_bytes()] {
                let e = check_pinned(&data, &pin).unwrap_err();
                assert!(e.contains(&format!("packet type {tag}")), "{e}");
            }
        }
        // a user ID without a length, which another reader could end before the key inside it
        let e = check_pinned(&[&one[..], &[0x80 | (13 << 2) | 3], &two].concat(), &pin).unwrap_err();
        assert!(e.contains("without a length"), "{e}");
        // packets before the first key belong to none
        assert!(check_pinned(&[&new_packet(13, b"x"), &one[..]].concat(), &pin).unwrap_err().contains("packet type 13"));
        // the text around the key isn't written; its packets are, byte for byte
        let p = check_pinned(ONE.replace("-----\n\nmDME", "-----\nComment: x\n\nmDME").as_bytes(), &pin).unwrap();
        assert_eq!((p.fingerprints.as_slice(), p.armored.as_str()), (&[ONE_FPR.to_string()][..], ONE), "GnuPG's own armor, checksum included");
        assert_eq!(check_pinned(&one, &pin).unwrap(), p, "binary and armored: the same file written");
        // several pinned keys: in one block, or a block each, as the vendor has them
        let pins = [ONE_FPR, TWO_FPR];
        let p = check_pinned(format!("{ONE}\n{TWO}").as_bytes(), &pins).unwrap();
        assert_eq!((p.fingerprints.len(), p.armored.matches("-----BEGIN").count()), (2, 2));
        let p = check_pinned(&[one, two].concat(), &pins).unwrap();
        assert_eq!((p.fingerprints.len(), p.armored.matches("-----BEGIN").count()), (2, 1));
    }

    // One ed25519 key generated with GnuPG 2.4.4 to expire 2027-01-01, exported, its expiry
    // moved to 2030-06-01 (`gpg --quick-set-expire`), exported, then set to never, exported:
    // `gpg --with-colons` printed the creation and expiry times used here.
    const THREE_2027: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxoXDxYJKwYBBAHaRw8BAQdApmhr3DTdLoceik8Jo/OA4Y2rotLKNK0oz+am
vlo7MRa0IlRlc3QgVGhyZWUgPHRocmVlQGV4YW1wbGUuaW52YWxpZD6ImQQTFgoA
QRYhBH8UCKcKJkHBJQSBc+3rPjpwFH0dBQJrGhcPAhsDBQkAHNVxBQsJCAcCAiIC
BhUKCQgLAgQWAgMBAh4HAheAAAoJEO3rPjpwFH0dWCsBAJANGmr3QUgF4GbWb1bv
1Xa1+4YykuLbmc/1N+G+zwHjAP9/EZ/s0A+HEH45j+Ar6KzTXTjFFv2yEK7kfrz0
nlHIBA==
=nICm
-----END PGP PUBLIC KEY BLOCK-----
";
    const THREE_2030: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxoXDxYJKwYBBAHaRw8BAQdApmhr3DTdLoceik8Jo/OA4Y2rotLKNK0oz+am
vlo7MRa0IlRlc3QgVGhyZWUgPHRocmVlQGV4YW1wbGUuaW52YWxpZD6ImQQTFgoA
QQIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgBYhBH8UCKcKJkHBJQSBc+3r
PjpwFH0dBQJrGhcQBQkGiNPxAAoJEO3rPjpwFH0dhN4A/isC1vOnot5N9O81yPV/
87xPpXXtwl13eXbAZ8YI2nsMAQCgWp7vI35HuqB3k5dc2EY9bWiu+wa0ToaADDbJ
0uJxCg==
=IBgm
-----END PGP PUBLIC KEY BLOCK-----
";
    // THREE set back to 2027, then certified by another key (`gpg --quick-sign-key`) a second later.
    const THREE_2027_CERTIFIED: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxoXDxYJKwYBBAHaRw8BAQdApmhr3DTdLoceik8Jo/OA4Y2rotLKNK0oz+am
vlo7MRa0IlRlc3QgVGhyZWUgPHRocmVlQGV4YW1wbGUuaW52YWxpZD6ImQQTFgoA
QQIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgBYhBH8UCKcKJkHBJQSBc+3r
PjpwFH0dBQJrGhdoBQkAHNVxAAoJEO3rPjpwFH0dnCoA/3uxZgmpgN8VouGKGk+O
5SAU4ZiQ2SrIqtj/TTAo83agAQDDCXEKyZAWCjHT6n7VUXsa0fpXYB/pIwFy7kzG
BmUFCIh1BBAWCgAdFiEEEWsnB4xj+1TZsEVtswhnsCC/UaUFAmsaF2kACgkQswhn
sCC/UaXBTgEAok7BjFXpil0XDYrm/y1pvWX6piIqLJLzxmtOeecBaoEBAO4LGn+S
kw7BhGPASdMblxF2URric9gLBfk5IP8Kw2cD
=ItuV
-----END PGP PUBLIC KEY BLOCK-----
";
    const THREE_NEVER: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxoXDxYJKwYBBAHaRw8BAQdApmhr3DTdLoceik8Jo/OA4Y2rotLKNK0oz+am
vlo7MRa0IlRlc3QgVGhyZWUgPHRocmVlQGV4YW1wbGUuaW52YWxpZD6IkwQTFgoA
OwIbAwULCQgHAgIiAgYVCgkICwIEFgIDAQIeBwIXgBYhBH8UCKcKJkHBJQSBc+3r
PjpwFH0dBQJrGhcRAAoJEO3rPjpwFH0dVgMA/0vSEKQfsdBafwzzcnGsDp1w9HJD
hoJ5zb7xyZxq8UWIAP9I3pNRu/HIqYEAzG+kC109lTRoSL4nCDi3RG2WhL91BA==
=N8NU
-----END PGP PUBLIC KEY BLOCK-----
";

    /// Expiry as GnuPG reported it; the newest self-signature wins whatever order the packets
    /// come in, as when a vendor extends its key.
    #[test]
    fn expiry_from_the_newest_self_signature() {
        let fpr = "7F1408A70A2641C125048173EDEB3E3A70147D1D".to_string();
        assert_eq!(expiries(THREE_2027.as_bytes()).unwrap(), [(fpr.clone(), Some(1_798_761_600))]);
        assert_eq!(expiries(THREE_2030.as_bytes()).unwrap(), [(fpr.clone(), Some(1_906_502_400))]);
        assert_eq!(expiries(THREE_NEVER.as_bytes()).unwrap(), [(fpr.clone(), None)]);
        assert_eq!(expiries(ONE.as_bytes()).unwrap(), [(ONE_FPR.to_string(), None)]);
        // the 2027 self-signature and the newer never-expiring one, in both orders
        let (old, new) = (dearmor(THREE_2027.as_bytes()).unwrap(), dearmor(THREE_NEVER.as_bytes()).unwrap());
        let (_, _, key_end) = packet(&old, 0).unwrap();
        let (_, _, uid_end) = packet(&old, key_end).unwrap();
        let (_, _, new_uid_end) = packet(&new, key_end).unwrap();
        let (old_sig, new_sig) = (&old[uid_end..], &new[new_uid_end..]);
        for sigs in [[old_sig, new_sig], [new_sig, old_sig]] {
            let mut both = old[..uid_end].to_vec();
            both.extend_from_slice(sigs[0]);
            both.extend_from_slice(sigs[1]);
            assert_eq!(expiries(&both).unwrap(), [(fpr.clone(), None)]);
        }
        // a newer certification by another key (Test Four, B30867B020BF51A5) isn't a
        // self-signature: its lack of an expiry doesn't count
        assert_eq!(expiries(THREE_2027_CERTIFIED.as_bytes()).unwrap(), [(fpr, Some(1_798_761_600))]);
        assert!(expiries(b"").is_err());
    }

    /// A key that only certifies, with a signing subkey: its life is the subkey's. Made with
    /// GnuPG 2.4.4 with its clock at 2020-01-01 (`--faked-system-time`): a primary that never
    /// expires (cert only) and a signing subkey to 2020-02-01, whose signatures gpgv reports as
    /// EXPKEYSIG (checked); then, at the real time, a second signing subkey to 2030-01-01.
    /// Docker's apt key signs with a subkey that doesn't expire.
    #[test]
    fn signing_subkeys() {
        let fpr = "9109393E73251542BF9E12735689E29F7995D5B3".to_string();
        assert_eq!(expiries(include_bytes!("../../tests/fixtures/keys/subkey-expired-2020.asc")).unwrap(), [(fpr.clone(), Some(1_580_515_200))]);
        assert_eq!(expiries(include_bytes!("../../tests/fixtures/keys/subkey-renewed-2030.asc")).unwrap(), [(fpr, Some(1_893_456_000))]);
        let docker = expiries(include_bytes!("../../tests/fixtures/keys/docker-ce-deb.asc")).unwrap();
        assert_eq!(docker, [("9DC858229FC7DD38854AE2D88D81803C0EBFCD88".to_string(), None)]);
        // the vendor keys whose dates the catalog shows keep them
        let k8s = expiries(include_bytes!("../../tests/fixtures/keys/kubernetes-v1.37.asc")).unwrap();
        assert_eq!(k8s.len(), 1);
        assert!(k8s[0].1.is_some_and(|t| t / 86400 == 20816), "2026-12-29: {:?}", k8s[0].1);
        for f in [&include_bytes!("../../tests/fixtures/keys/microsoft.asc")[..], include_bytes!("../../tests/fixtures/keys/pgdg-rhel.asc"), include_bytes!("../../tests/fixtures/keys/docker-ce-rpm.asc")] {
            assert!(expiries(f).unwrap().iter().all(|(_, x)| x.is_none()));
        }
    }

    /// Not a key, or a damaged one: refused with a reason, never a panic.
    #[test]
    fn damaged_files_are_refused() {
        for bad in [&b""[..], b"<html>404</html>", b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDME\n", b"-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n"] {
            assert!(primary_fingerprints(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let bin = unhex(ONE_BIN);
        for cut in [1, 2, 10, bin.len() - 1] {
            assert!(primary_fingerprints(&bin[..cut]).is_err(), "cut at {cut}");
        }
        // a version 5 (LibrePGP) key packet: not guessed at
        assert!(primary_fingerprints(&[0xc6, 0x02, 0x05, 0x00]).unwrap_err().contains("version 5"));
    }
}
