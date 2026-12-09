// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! OpenPGP public keys: the primary key fingerprints in a key file, ASCII-armored or binary, so
//! a repository's signing key can be checked against the fingerprint its vendor publishes before
//! the package manager is told to trust it. apt trusts every key in a `Signed-By` file, so a file
//! holding any primary key that isn't pinned is refused whole.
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

/// The fingerprints in `data` if every primary key there is one of `pinned` (spaces and case
/// ignored), else why not.
pub fn check_pinned(data: &[u8], pinned: &[&str]) -> Result<Vec<String>, String> {
    let want: Vec<String> = pinned.iter().map(|p| normalize(p)).collect();
    let got = primary_fingerprints(data)?;
    if let Some(bad) = got.iter().find(|f| !want.contains(f)) {
        return Err(format!("it holds a key that isn't the one published for this repository: {} (expected {})", spaced(bad), want.iter().map(|w| spaced(w)).collect::<Vec<_>>().join(" or ")));
    }
    Ok(got)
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
    let text = std::str::from_utf8(data).map_err(|_| "the armored key isn't text".to_string())?;
    let mut out = Vec::new();
    let mut b64: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN PGP PUBLIC KEY BLOCK-----" {
            b64 = Some(String::new());
        } else if line == "-----END PGP PUBLIC KEY BLOCK-----" {
            let s = b64.take().ok_or("an armor end line without its start")?;
            out.extend(crate::sys::sshkeys::b64_decode(&s).ok_or("the armored key isn't valid base64")?);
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
    if out.is_empty() {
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
