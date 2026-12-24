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
    /// Its sections together are longer than the file, so they lie over each other: no linker does that.
    /// Those past the file's length aren't looked at.
    pub overlapping: bool,
    pub sections: Vec<Section>,
    /// How random the whole file is.
    pub entropy: f64,
    /// Bytes after the end of everything the headers describe.
    pub appended: u64,
    /// The file is longer than what was looked at, so what stands at its end isn't known: whether it has a
    /// section table, names, or something after them.
    pub cut: bool,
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

    /// The text at an offset, to its end or `max` bytes of it.
    fn text(&self, at: u64, max: usize) -> String {
        let Some(s) = usize::try_from(at).ok().and_then(|a| self.b.get(a..)) else { return String::new() };
        let end = s.iter().take(max).position(|c| *c == 0).unwrap_or(s.len().min(max));
        crate::util::sanitize(&String::from_utf8_lossy(&s[..end]))
    }

    fn part(&self, at: u64, len: u64) -> &[u8] {
        let (Ok(a), Ok(n)) = (usize::try_from(at), usize::try_from(len)) else { return &[] };
        self.b.get(a..a.saturating_add(n).min(self.b.len())).unwrap_or(&[])
    }
}

/// The longest path a program can name (PATH_MAX), and the longest name of a section that is shown.
const PATH: usize = 4096;
const NAME: usize = 128;
/// The most libraries and the most directories taken from a program: every one read is a stranger's text.
const LIBRARIES: usize = 1000;
const DIRECTORIES: usize = 100;

/// Whether UPX packed it. Four bytes anywhere say nothing (a scanner has them among its strings): UPX
/// writes its mark right behind the program headers, which end at `headers`, and into the header that ends
/// the file. It takes the section table out (`bare`) and leaves bytes that look random.
fn upx(b: &[u8], headers: u64, bare: bool, entropy: f64) -> bool {
    let has = |part: &[u8]| part.windows(4).any(|w| w == b"UPX!");
    let head = usize::try_from(headers).ok().and_then(|at| b.get(at..)).map_or(&[][..], |p| &p[..p.len().min(256)]);
    (bare || entropy > 7.0) && (has(head) || has(&b[b.len().saturating_sub(64)..]))
}

/// Whether these bytes, a writable segment, hold what Go's linker writes about the build: its mark on a
/// multiple of 16 bytes, then the size of a pointer and two flags (debug/buildinfo).
fn go_build(data: &[u8]) -> bool {
    data.chunks(16).any(|c| c.starts_with(b"\xff Go buildinf:") && matches!(c.get(14..), Some([4 | 8, 0..=3])))
}

/// Whether it names a source file of Rust's own library, as the messages of a panic do:
/// `/rustc/`, the compiler's commit in 40 digits, and a slash.
fn rust_library(b: &[u8]) -> bool {
    b.windows(48).any(|w| w.starts_with(b"/rustc/") && w[47] == b'/' && w[7..47].iter().all(u8::is_ascii_hexdigit))
}

/// Read the program in `b`; None when it isn't one. Of a long file `b` can be the start; who has it knows,
/// and sets [`Elf::cut`].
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
    let headers = ph.saturating_add(phsize * phnum);
    let mut end = headers.max(sh.saturating_add(shsize * shnum));

    // the segments: what is loaded, the interpreter, the dynamic table
    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut writable: Vec<(u64, u64)> = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum {
        let at = ph.saturating_add(i * phsize);
        let Some(kind) = r.n(at, 4) else { break };
        let (off, addr, size) = if r.wide { (r.word(at + 8), r.word(at + 16), r.word(at + 32)) } else { (r.word(at + 4), r.word(at + 8), r.word(at + 16)) };
        let (Some(off), Some(addr), Some(size)) = (off, addr, size) else { break };
        end = end.max(off.saturating_add(size));
        match kind {
            1 => {
                loads.push((off, addr, size));
                // written to and not run: PF_W without PF_X
                if r.n(at + if r.wide { 4 } else { 24 }, 4).is_some_and(|f| f & 3 == 2) {
                    writable.push((off, size));
                }
            }
            2 => dynamic = Some((off, size)),
            3 if e.interpreter.is_empty() => e.interpreter = r.text(off, PATH),
            _ => {}
        }
    }
    let offset = |addr: u64| loads.iter().find(|(_, a, s)| addr >= *a && addr - a < *s).map(|(o, a, _)| o.saturating_add(addr - a));
    // a program and not a library, though it can be loaded anywhere
    let mut program = !e.interpreter.is_empty() || dynamic.is_none() && !loads.is_empty();
    if let Some((off, size)) = dynamic {
        let step = if r.wide { 16 } else { 8 };
        let mut strings = None;
        let mut wants: Vec<(u64, u64)> = Vec::new();
        for i in 0..(size / step).min(4096) {
            let at = off.saturating_add(i * step);
            let (Some(tag), Some(v)) = (r.word(at), r.word(at.saturating_add(step / 2))) else { break };
            match tag {
                0 => break,
                5 => strings = offset(v),
                1 | 15 | 29 if wants.len() < LIBRARIES => wants.push((tag, v)),
                // linkers write DT_DEBUG only into programs, and DF_1_PIE into DT_FLAGS_1 of those that can
                // be loaded anywhere
                21 => program = true,
                0x6fff_fffb => program |= v & 0x0800_0000 != 0,
                _ => {}
            }
        }
        if let Some(t) = strings {
            for (tag, v) in wants {
                let s = r.text(t.saturating_add(v), PATH);
                if tag == 1 {
                    e.needed.push(s);
                    continue;
                }
                for p in s.split(':').filter(|p| !p.is_empty()) {
                    if e.runpath.len() < DIRECTORIES && !e.runpath.iter().any(|x| x == p) {
                        e.runpath.push(p.to_string());
                    }
                }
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
    let mut looked = 0;
    for i in 0..shnum.min(4096) {
        let (Some(name), Some(kind), Some(off), Some(size)) = (field(i, (0, 4), (0, 4)), field(i, (4, 4), (4, 4)), field(i, (24, 8), (16, 4)), field(i, (32, 8), (20, 4))) else { break };
        symbols |= kind == 2;
        // no bits in the file: zeroed memory
        if kind == 0 || kind == 8 {
            continue;
        }
        end = end.max(off.saturating_add(size));
        let data = r.part(off, size);
        // each byte of the file is in one section at most: a table that says otherwise would have the same
        // ones read thousands of times
        looked += data.len();
        if looked > b.len() {
            e.overlapping = true;
            continue;
        }
        let name = names.map(|n| r.text(n.saturating_add(name), NAME)).unwrap_or_default();
        if name == ".note.gnu.build-id" && data.len() > 16 {
            e.build_id = super::hash::hex(&data[16..]);
        }
        e.sections.push(Section { name, size, entropy: entropy(data) });
    }
    e.no_sections = !e.overlapping && e.sections.is_empty();
    e.stripped = !symbols;
    e.appended = (b.len() as u64).saturating_sub(end);
    if upx(b, headers, e.no_sections, e.entropy) {
        e.made_with.push("UPX");
    }
    // without a section table, by what the linker leaves where the program's data starts
    if e.sections.iter().any(|s| s.name.ends_with(".gopclntab") || s.name == ".go.buildinfo") || e.no_sections && writable.iter().take(16).any(|(o, n)| go_build(r.part(*o, *n))) {
        e.made_with.push("Go");
    }
    if rust_library(b) {
        e.made_with.push("Rust");
    }
    let shape = match r.n(16, 2)? {
        1 => "object file",
        2 => "program",
        3 if !e.interpreter.is_empty() => "program (position independent)",
        3 if program => "program (static, position independent)",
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

    /// A 64-bit x86-64 file of this type: the segments as (type, flags, offset, size), loaded where they
    /// lie; the sections as (name, type, offset, size); and `data` at offset 0x1000.
    fn made(kind: u16, segments: &[(u32, u32, u64, u64)], sections: &[(&str, u32, u64, u64)], data: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        for (i, (t, f, off, size)) in segments.iter().enumerate() {
            let h = [&(u64::from(*f) << 32 | u64::from(*t)).to_le_bytes()[..], &off.to_le_bytes(), &off.to_le_bytes(), &off.to_le_bytes(), &size.to_le_bytes(), &size.to_le_bytes(), &[0; 8]].concat();
            b[64 + i * 56..][..56].copy_from_slice(&h);
        }
        b.extend_from_slice(data);
        let mut names = vec![0u8];
        let mut table = Vec::new();
        for (name, t, off, size) in sections {
            table.push([&(u64::from(*t) << 32 | names.len() as u64).to_le_bytes()[..], &[0; 16], &off.to_le_bytes(), &size.to_le_bytes(), &[0; 24]].concat());
            names.extend(name.bytes().chain([0]));
        }
        let mut num = 0u16;
        if !sections.is_empty() {
            // the names' own section comes last
            table.push([&(3u64 << 32).to_le_bytes()[..], &[0; 16], &(b.len() as u64).to_le_bytes(), &(names.len() as u64).to_le_bytes(), &[0; 24]].concat());
            num = table.len() as u16;
            b.extend_from_slice(&names);
            let at = b.len() as u64;
            b[40..48].copy_from_slice(&at.to_le_bytes());
            b.extend(table.concat());
        }
        for (at, v) in [(16, kind), (18, 62), (54, 56), (56, segments.len() as u16), (58, 64), (60, num), (62, num.saturating_sub(1))] {
            b[at..at + 2].copy_from_slice(&v.to_le_bytes());
        }
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b
    }

    /// The dynamic table's entries as bytes.
    fn table(v: &[(u64, u64)]) -> Vec<u8> {
        v.iter().flat_map(|(t, v)| [t.to_le_bytes(), v.to_le_bytes()].concat()).collect()
    }

    /// A program that carries the marks of UPX and Go among its strings, as a scanner does, is neither.
    /// What UPX packed has the mark where UPX puts it (after the headers, 36 bytes before the end), no
    /// section table; what Go linked has its sections, or its mark at the start of the data.
    #[test]
    fn made_by_what_it_is_made_by() {
        let text: Vec<u8> = b"machine code \0".iter().copied().cycle().take(4096).collect();
        let strings = [&text[..], b"\0UPX!\0\xff Go buildinf:\x08\x02\0/rustc/ is no compiler\0", &text].concat();
        let n = strings.len() as u64;
        let load = |f| (1, f, 0x1000, n);
        let made_with = |b: &[u8]| parse(b).unwrap().made_with;
        assert!(made_with(&made(2, &[load(5)], &[(".text", 1, 0x1000, n)], &strings)).is_empty());
        // the mark behind the headers, but the file has its sections and reads like a program
        let mut marked = made(2, &[load(5)], &[(".text", 1, 0x1000, n)], &strings);
        marked[64 + 56 + 4..][..4].copy_from_slice(b"UPX!");
        assert!(made_with(&marked).is_empty());
        // no section table, and the text of the marks in the middle of what is only read
        assert!(made_with(&made(2, &[load(4)], &[], &strings)).is_empty());

        let mut packed = made(2, &[load(5)], &[], &text);
        packed[64 + 56 + 4..][..4].copy_from_slice(b"UPX!");
        assert_eq!(made_with(&packed), ["UPX"]);
        let end = [&text[..], b"UPX!\x0e\x16\x02\x08", &[7; 28]].concat();
        assert_eq!(made_with(&made(2, &[load(5)], &[], &end)), ["UPX"]);

        assert_eq!(made_with(&made(2, &[load(5)], &[(".gopclntab", 1, 0x1000, 9)], &text)), ["Go"]);
        assert_eq!(made_with(&made(3, &[load(5)], &[(".data.rel.ro.gopclntab", 1, 0x1000, 9)], &text)), ["Go"]);
        let info = [b"\xff Go buildinf:\x08\x02", &text[..]].concat();
        assert_eq!(made_with(&made(2, &[(1, 6, 0x1000, info.len() as u64)], &[], &info)), ["Go"]);
        assert!(made_with(&made(2, &[(1, 5, 0x1000, info.len() as u64)], &[], &info)).is_empty(), "not in what is written to");
        let std = [&text[..], b"/rustc/0123456789abcdef0123456789abcdef01234567/library/core/src/option.rs\0"].concat();
        assert_eq!(made_with(&made(2, &[load(5)], &[], &std)), ["Rust"]);
    }

    /// A position-independent program that loads no library is a program: by the flag or DT_DEBUG in its
    /// dynamic table, or because it has none (packed ones don't). A library has neither.
    #[test]
    fn a_static_program_isn_t_a_library() {
        let kind = |v: &[(u64, u64)]| {
            let t = table(v);
            parse(&made(3, &[(1, 5, 0, 0x1000), (2, 6, 0x1000, t.len() as u64)], &[], &t)).unwrap().kind
        };
        assert_eq!(kind(&[(0x6fff_fffb, 0x0800_0001), (0, 0)]), "64-bit x86-64 program (static, position independent)");
        assert_eq!(kind(&[(21, 0), (0, 0)]), "64-bit x86-64 program (static, position independent)");
        assert_eq!(kind(&[(0x6fff_fffb, 1), (0, 0)]), "64-bit x86-64 shared library");
        assert_eq!(kind(&[(0, 0), (21, 0)]), "64-bit x86-64 shared library", "what comes after the table's end isn't in it");
        assert!(parse(&made(3, &[(1, 5, 0, 0x1000)], &[], &[])).unwrap().kind.contains("program"));
    }

    /// The table names the whole file 4,000 times: it is read once, and said to lie.
    #[test]
    fn a_section_table_that_lies() {
        let data = vec![1u8; 1 << 20];
        let whole = (".x", 1, 0, 0x1000 + data.len() as u64);
        let e = parse(&made(2, &[(1, 5, 0x1000, 9)], &vec![whole; 4000], &data)).unwrap();
        assert!(e.overlapping && !e.no_sections && e.sections.len() == 1, "{} sections looked at", e.sections.len());
        // and a real one doesn't
        assert!(!parse(&std::fs::read("/proc/self/exe").unwrap()).unwrap().overlapping);
        // the same with the table of what it loads: every entry a long list of directories
        let mut t = table(&[(5, 0x1000 + 16 * 4002)]);
        t.extend(table(&vec![(15, 0); 4000]));
        t.extend(table(&[(0, 0)]));
        t.extend((0..2000).flat_map(|i| format!("/{i}:").into_bytes()));
        let e = parse(&made(3, &[(1, 5, 0, 0x1000 + t.len() as u64), (2, 6, 0x1000, 16 * 4002)], &[], &t)).unwrap();
        assert!(e.runpath.len() == DIRECTORIES && e.runpath[1] == "/1", "{}", e.runpath.len());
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
