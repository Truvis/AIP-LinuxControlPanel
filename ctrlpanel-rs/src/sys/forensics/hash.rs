// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The three checksums indicators come in: MD5, SHA-1 and SHA-256, worked out together while a file
//! is read once. MD5 (RFC 1321) and SHA-1 can be forged and prove nothing; they are here because lists
//! of known files still use them. What the panel records as evidence is SHA-256.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use sha1::Digest;

use crate::fsys::untouched;

/// A file's checksums, in lower-case hex.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Sums {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// How many bytes were read.
    pub bytes: u64,
}

/// The constants of MD5: the integer parts of 2^32 times the sine of 1 to 64 (RFC 1321, 3.4).
static SINES: std::sync::LazyLock<[u32; 64]> = std::sync::LazyLock::new(|| std::array::from_fn(|i| (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32));

/// MD5 as it is read: the state, what doesn't fill a block yet, and the length so far.
pub struct Md5 {
    state: [u32; 4],
    rest: Vec<u8>,
    len: u64,
}

impl Default for Md5 {
    fn default() -> Md5 {
        Md5 { state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476], rest: Vec::with_capacity(64), len: 0 }
    }
}

impl Md5 {
    /// Add `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if !self.rest.is_empty() {
            let n = (64 - self.rest.len()).min(data.len());
            self.rest.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.rest.len() < 64 {
                return;
            }
            let block = std::mem::take(&mut self.rest);
            self.block(&block);
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for b in blocks {
            self.block(b);
        }
        self.rest.extend_from_slice(rest);
    }

    /// One block of 64 bytes (RFC 1321, 3.4).
    fn block(&mut self, b: &[u8]) {
        const S: [[u32; 4]; 4] = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];
        let words = b.as_chunks::<4>().0;
        let m: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(words[i]));
        let sines: &[u32; 64] = &SINES;
        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64usize {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let t = a.wrapping_add(f).wrapping_add(sines[i]).wrapping_add(m[g]);
            (a, d, c, b) = (d, c, b, b.wrapping_add(t.rotate_left(S[i / 16][i % 4])));
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }

    /// The checksum in hex.
    pub fn finish(mut self) -> String {
        let bits = self.len.wrapping_mul(8);
        let mut pad = vec![0x80u8];
        pad.resize(1 + (119 - self.rest.len()) % 64, 0);
        pad.extend_from_slice(&bits.to_le_bytes());
        self.update(&pad);
        self.state.iter().flat_map(|s| s.to_le_bytes()).map(|b| format!("{b:02x}")).collect()
    }
}

/// Bytes as lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Open a regular file to read as evidence: its access time stays as it is (O_NOATIME, which the owner
/// and root may ask for), a link at the end isn't followed, and a pipe in its place doesn't hang.
/// /proc/PID/exe is no ordinary link: opened, it is the program itself, also when its file is gone.
pub fn open_quietly(p: &Path) -> io::Result<File> {
    let f = untouched(|quiet| std::fs::OpenOptions::new().read(true).custom_flags(if running(p).is_some() { 0 } else { libc::O_NOFOLLOW } | libc::O_NONBLOCK | quiet).open(p))?;
    regular(f)
}

/// The same for `name` in a directory held open, so that nobody can send it elsewhere on the way.
pub fn open_quietly_in(dir: &File, name: &CStr) -> io::Result<File> {
    regular(untouched(|quiet| crate::fsys::openat(dir, name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | quiet, 0))?)
}

/// `f`, if it is a regular file.
fn regular(f: File) -> io::Result<File> {
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(f)
}

/// The process whose program `p` is, if it is /proc/PID/exe.
pub fn running(p: &Path) -> Option<i32> {
    p.to_str()?.strip_prefix("/proc/")?.strip_suffix("/exe")?.parse().ok()
}

/// Which checksums to work out: MD5, SHA-1, SHA-256. One is three times as fast as all.
pub type Which = [bool; 3];

/// The checksums of what `r` gives, up to `max` bytes; `see` gets every piece on its way. With more than
/// `max`, an error: a checksum of a part is the checksum of nothing. A job that was given up on stops here
/// too.
pub fn sums(r: &mut dyn Read, max: u64, see: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<Sums> {
    sums_of(r, max, [true; 3], see)
}

/// [`sums`], only those asked for; the others stay empty.
pub fn sums_of(r: &mut dyn Read, max: u64, which: Which, mut see: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<Sums> {
    let (mut md5, mut s1, mut s2) = (Md5::default(), sha1::Sha1::new(), sha2::Sha256::new());
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        crate::progress::go_on()?;
        let k = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        n += k as u64;
        if n > max {
            return Err(io::Error::other(format!("larger than {}", crate::util::fmt_bytes(max))));
        }
        if which[0] {
            md5.update(&buf[..k]);
        }
        if which[1] {
            s1.update(&buf[..k]);
        }
        if which[2] {
            s2.update(&buf[..k]);
        }
        see(&buf[..k])?;
    }
    let done = |on: bool, sum: String| if on { sum } else { String::new() };
    Ok(Sums { md5: done(which[0], md5.finish()), sha1: done(which[1], hex(&s1.finalize())), sha256: done(which[2], hex(&s2.finalize())), bytes: n })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5(s: &[u8]) -> String {
        let mut m = Md5::default();
        m.update(s);
        m.finish()
    }

    /// RFC 1321's test suite (A.5), and the same text in pieces of every size.
    #[test]
    fn md5_as_the_rfc_has_it() {
        for (t, h) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
            ("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a"),
        ] {
            assert_eq!(md5(t.as_bytes()), h, "{t}");
        }
        let long: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        for n in [1, 3, 55, 56, 63, 64, 65, 128, 999] {
            let mut m = Md5::default();
            long.chunks(n).for_each(|c| m.update(c));
            assert_eq!(m.finish(), md5(&long), "pieces of {n}");
        }
    }

    #[test]
    fn all_three_at_once() {
        let s = sums(&mut &b"abc"[..], 10, |_| Ok(())).unwrap();
        assert_eq!((s.md5.as_str(), s.sha1.as_str(), s.bytes), ("900150983cd24fb0d6963f7d28e17f72", "a9993e364706816aba3e25717850c26c9cd0d89d", 3));
        assert_eq!(s.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(sums(&mut &b"abc"[..], 2, |_| Ok(())).is_err(), "a part has no checksum");
        assert!(open_quietly(Path::new("/dev/null")).is_err() && open_quietly(Path::new("/")).is_err());
    }

    /// A checksum of something that never ends stops soon after nobody waits for it any more. (The job here
    /// is one that nobody ever waited for.)
    #[test]
    fn hashing_stops_when_it_is_given_up_on() {
        let e = std::thread::spawn(|| {
            crate::progress::enter(u64::MAX);
            sums(&mut io::repeat(0), u64::MAX, |_| Ok(())).unwrap_err().to_string()
        });
        assert_eq!(e.join().unwrap(), crate::progress::CANCELLED);
    }
}
