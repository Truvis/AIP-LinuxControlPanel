// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What an ELF program says about itself (elf(5)): how it is linked, what it loads and from where,
//! whether its names were taken out, and whether parts of it are packed. Every offset in the file is a
//! stranger's word: each is checked against the file's length.

/// One section: its name, its size and how random its bytes are (bits per byte, 0 to 8).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Section {
    pub name: String,
    pub size: u64,
    pub entropy: f64,
}

/// The program.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Elf {
    /// "64-bit x86-64 program", in words.
    pub kind: String,
    /// The program that loads it; empty: statically linked (or a library).
    pub interpreter: String,
    /// The libraries it asks for.
    pub needed: Vec<String>,
    /// Where it looks for them first (RPATH, RUNPATH).
    pub runpath: Vec<String>,
    /// The build's own identifier, for finding the same build elsewhere.
    pub build_id: String,
    /// Its function names were taken out.
    pub stripped: bool,
    /// It has no section table at all: linkers write one, packers and some malware drop it.
    pub no_sections: bool,
    pub sections: Vec<Section>,
    /// How random the whole file is.
    pub entropy: f64,
    /// Bytes after the end of everything the headers describe.
    pub appended: u64,
    /// What made it, where that shows: UPX, Go, Rust.
    pub made_with: Vec<&'static str>,
}

/// Shannon entropy in bits per byte: text is near 4.5, machine code near 6, compressed or encrypted data
/// near 8.
pub fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut n = [0u64; 256];
    b.iter().for_each(|c| n[*c as usize] += 1);
    let len = b.len() as f64;
    n.iter().filter(|c| **c > 0).map(|c| { let p = *c as f64 / len; -p * p.log2() }).sum()
}

/// Reads numbers in the file's own byte order, and nothing beyond its end.
struct Reader<'a> {
    b: &'a [u8],
    big: bool,
    wide: bool,
}

impl Reader<'_> {
    fn n(&self, at: u64, len: usize) -> Option<u64> {
        let at = usize::try_from(at).ok()?;
        let s = self.b.get(at..at.checked_add(len)?)?;
        let fold = |v: u64, x: &u8| v << 8 | u64::from(*x);
        Some(if self.big { s.iter().fold(0, fold) } else { s.iter().rev().fold(0, fold) })
    }

    /// An address or offset: 8 bytes, 4 in a 32-bit file.
    fn word(&self, at: u64) -> Option<u64> {
        self.n(at, if self.wide { 8 } else { 4 })
    }

    fn text(&self, at: u64) -> String {
        let Some(s) = usize::try_from(at).ok().and_then(|a| self.b.get(a..)) else { return String::new() };
        let end = s.iter().take(4096).position(|c| *c == 0).unwrap_or(s.len().min(4096));
        crate::util::sanitize(&String::from_utf8_lossy(&s[..end]))
    }

    fn part(&self, at: u64, len: u64) -> &[u8] {
        let (Ok(a), Ok(n)) = (usize::try_from(at), usize::try_from(len)) else { return &[] };
        self.b.get(a..a.saturating_add(n).min(self.b.len())).unwrap_or(&[])
    }
}

/// Read the program in `b`; None when it isn't one.
pub fn parse(b: &[u8]) -> Option<Elf> {
    if b.get(..4)? != b"\x7fELF" {
        return None;
    }
    let r = Reader { b, big: *b.get(5)? == 2, wide: *b.get(4)? == 2 };
    let machine = match r.n(18, 2)? {
        3 => "x86".into(),
        62 => "x86-64".into(),
        40 => "ARM".into(),
        183 => "ARM64".into(),
        243 => "RISC-V".into(),
        8 => "MIPS".into(),
        20 | 21 => "PowerPC".into(),
        22 => "S/390".into(),
        247 => "eBPF".into(),
        n => format!("machine {n}"),
    };
    // e_phoff, e_shoff, then the sizes and counts
    let (ph, sh, tail) = if r.wide { (r.word(32)?, r.word(40)?, 52) } else { (r.word(28)?, r.word(32)?, 40) };
    let (phsize, phnum, shsize, shnum, shstr) = (r.n(tail + 2, 2)?, r.n(tail + 4, 2)?, r.n(tail + 6, 2)?, r.n(tail + 8, 2)?, r.n(tail + 10, 2)?);
    let mut e = Elf { entropy: entropy(b), ..Default::default() };
    let mut end = ph.saturating_add(phsize * phnum).max(sh.saturating_add(shsize * shnum));

    // the segments: what is loaded, the interpreter, the dynamic table
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum {
        let at = ph.saturating_add(i * phsize);
        let Some(kind) = r.n(at, 4) else { break };
        let (off, addr, size) = if r.wide { (r.word(at + 8), r.word(at + 16), r.word(at + 32)) } else { (r.word(at + 4), r.word(at + 8), r.word(at + 16)) };
        let (Some(off), Some(addr), Some(size)) = (off, addr, size) else { break };
        end = end.max(off.saturating_add(size));
        match kind {
            1 => loads.push((off, addr, size)),
            2 => dynamic = Some((off, size)),
            3 => e.interpreter = r.text(off),
            _ => {}
        }
    }
    let offset = |addr: u64| loads.iter().find(|(_, a, s)| addr >= *a && addr - a < *s).map(|(o, a, _)| o + (addr - a));
    if let Some((off, size)) = dynamic {
        let step = if r.wide { 16 } else { 8 };
        let mut strings = None;
        let mut wants: Vec<(u64, u64)> = Vec::new();
        for i in 0..(size / step).min(4096) {
            let (Some(tag), Some(v)) = (r.word(off + i * step), r.word(off + i * step + step / 2)) else { break };
            match tag {
                0 => break,
                5 => strings = offset(v),
                1 | 15 | 29 => wants.push((tag, v)),
                _ => {}
            }
        }
        if let Some(t) = strings {
            for (tag, v) in wants {
                let s = r.text(t.saturating_add(v));
                if tag == 1 { e.needed.push(s) } else { e.runpath.extend(s.split(':').filter(|p| !p.is_empty()).map(str::to_string)) }
            }
        }
    }

    // the sections: their names and how random each is
    let field = |i: u64, f64_: (u64, usize), f32_: (u64, usize)| {
        let at = sh.checked_add(i.checked_mul(shsize)?)?;
        let (o, n) = if r.wide { f64_ } else { f32_ };
        r.n(at.checked_add(o)?, n)
    };
    let names = field(shstr, (24, 8), (16, 4));
    let mut symbols = false;
    for i in 0..shnum.min(4096) {
        let (Some(name), Some(kind), Some(off), Some(size)) = (field(i, (0, 4), (0, 4)), field(i, (4, 4), (4, 4)), field(i, (24, 8), (16, 4)), field(i, (32, 8), (20, 4))) else { break };
        symbols |= kind == 2;
        // no bits in the file: zeroed memory
        if kind == 0 || kind == 8 {
            continue;
        }
        end = end.max(off.saturating_add(size));
        let name = names.map(|n| r.text(n.saturating_add(name))).unwrap_or_default();
        let data = r.part(off, size);
        if name == ".note.gnu.build-id" && data.len() > 16 {
            e.build_id = super::hash::hex(&data[16..]);
        }
        e.sections.push(Section { name, size, entropy: entropy(data) });
    }
    e.no_sections = shnum == 0 || e.sections.is_empty();
    e.stripped = !symbols;
    e.appended = (b.len() as u64).saturating_sub(end);
    let has = |n: &[u8]| b.windows(n.len()).any(|w| w == n);
    if has(b"UPX!") {
        e.made_with.push("UPX");
    }
    if e.sections.iter().any(|s| s.name == ".gopclntab" || s.name == ".go.buildinfo") || has(b"\xff Go buildinf:") {
        e.made_with.push("Go");
    }
    if has(b"/rustc/") {
        e.made_with.push("Rust");
    }
    let shape = match r.n(16, 2)? {
        1 => "object file",
        2 => "program",
        3 if !e.interpreter.is_empty() => "program (position independent)",
        3 => "shared library",
        4 => "core dump",
        _ => "file",
    };
    e.kind = format!("{}-bit {machine} {shape}", if r.wide { 64 } else { 32 });
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_program_itself() {
        let b = std::fs::read("/proc/self/exe").unwrap();
        let e = parse(&b).unwrap();
        assert!(e.kind.contains("program") && e.interpreter.contains("ld-"), "{} {}", e.kind, e.interpreter);
        assert!(e.needed.iter().any(|n| n.starts_with("libc.so")), "{:?}", e.needed);
        assert!(!e.no_sections && e.sections.iter().any(|s| s.name == ".text" && s.entropy > 4.0));
        assert!(e.made_with.contains(&"Rust") && e.runpath.is_empty());
    }

    #[test]
    fn entropy_tells_text_from_noise() {
        assert_eq!(entropy(b""), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        assert_eq!(entropy(&(0..=255u8).collect::<Vec<_>>()), 8.0);
    }

    /// Cut off anywhere, or with any two bytes of its headers changed: an answer or none, no panic.
    #[test]
    fn broken_programs() {
        assert!(parse(b"").is_none() && parse(b"\x7fELF").is_none() && parse(b"#!/bin/sh\n").is_none());
        // a small one: the headers of the test program, and nothing of what they point to
        let b = std::fs::read("/proc/self/exe").unwrap();
        let small = &b[..4096.min(b.len())];
        for n in 0..small.len() {
            parse(&small[..n]);
        }
        let mut m = small.to_vec();
        for i in 4..200 {
            for v in [0u8, 1, 0x7f, 0xff] {
                let old = (m[i], m[i + 1]);
                (m[i], m[i + 1]) = (v, v);
                parse(&m);
                (m[i], m[i + 1]) = old;
            }
        }
        // 32 bits, big-endian, and tables that lie about their size
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        for (class, order) in [(1, 1), (1, 2), (2, 2), (2, 1)] {
            (h[4], h[5]) = (class, order);
            h[28..64].fill(0xff);
            parse(&h);
        }
    }
}
