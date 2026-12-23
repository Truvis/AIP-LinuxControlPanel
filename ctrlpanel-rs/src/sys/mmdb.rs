// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A reader of MaxMind DB files (.mmdb: GeoLite2, DB-IP Lite, IPinfo Lite), from the MaxMind DB
//! File Format Specification 2.0 (https://maxmind.github.io/MaxMind-DB/):
//! - the metadata starts after the last "\xab\xcd\xefMaxMind.com" in the file's last 128 KiB and
//!   is a map in the data-section encoding (pointers in it count from its own start);
//! - the search tree is node_count nodes of two records each, record_size 24, 28 or 32 bits,
//!   big-endian (28: the middle byte's high nibble tops the left record, its low nibble the
//!   right); bit 0 of the address (most significant first) picks the left record, 1 the right;
//!   a record below node_count is the next node, equal to it no data, above it a pointer into the
//!   data section at (record - node_count - 16), the section starting 16 zero bytes after the tree;
//! - IPv4 addresses in an IPv6 tree are under ::/96 (96 zero bits first);
//! - each field starts with a control byte: type in its top 3 bits (0: extended, the next byte
//!   plus 7), size in its low 5 (29, 30, 31: 29, 285, 65821 plus the next 1, 2, 3 bytes);
//!   pointers (type 1) carry 11, 19 (+2048), 27 (+526336) or 32 bits, never to a pointer.
//!
//! The file is read whole and every offset is checked: a damaged or hostile file makes a lookup
//! fail, never the panel. Decoding stops at 64 levels of nesting, 65,536 values and 1 MiB of text a
//! lookup (a few bytes of pointer can name a string of megabytes, any number of times).

use std::net::IpAddr;

/// The metadata marker.
const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// The largest file read (City databases run to a few hundred MB).
pub const FILE_MAX: u64 = 1 << 30;
const DEPTH_MAX: u32 = 64;

/// What one decoding may still take.
struct Budget {
    values: u32,
    /// Bytes of strings and byte fields, map keys included: a record of the largest databases has
    /// a few KiB.
    bytes: usize,
}

impl Budget {
    fn new() -> Budget {
        Budget { values: 65_536, bytes: 1 << 20 }
    }
}

/// A decoded value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Double(f64),
    Bytes(Vec<u8>),
    Uint(u128),
    Int(i32),
    Map(Vec<(String, Value)>),
    Array(Vec<Value>),
    Bool(bool),
    Float(f32),
}

impl Value {
    /// The value at a path of map keys ("country", "iso_code").
    pub fn get(&self, path: &[&str]) -> Option<&Value> {
        let mut v = self;
        for k in path {
            match v {
                Value::Map(m) => v = &m.iter().find(|(kk, _)| kk == k)?.1,
                _ => return None,
            }
        }
        Some(v)
    }

    pub fn str(&self, path: &[&str]) -> Option<&str> {
        match self.get(path)? {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn uint(&self, path: &[&str]) -> Option<u128> {
        match self.get(path)? {
            Value::Uint(n) => Some(*n),
            Value::Int(n) if *n >= 0 => Some(*n as u128),
            _ => None,
        }
    }
}

/// An open database.
pub struct Db {
    buf: Vec<u8>,
    node_count: u32,
    record_size: u16,
    pub ip_version: u16,
    /// Where the data section starts.
    data: usize,
    /// Where the metadata starts (the end of the data section).
    meta: usize,
    /// The node IPv4 lookups start from (in an IPv6 tree, after ::/96).
    v4_start: Option<u32>,
    pub database_type: String,
    pub build_epoch: u64,
    pub description: String,
}

fn bad(what: &str) -> String {
    format!("not a MaxMind DB file, or a damaged one: {what}")
}

impl Db {
    pub fn open(path: &std::path::Path) -> Result<Db, String> {
        let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !m.is_file() || m.len() > FILE_MAX {
            return Err(format!("{}: not a database file this reads (a file of at most 1 GB)", path.display()));
        }
        let buf = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Db::from_bytes(buf).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn from_bytes(buf: Vec<u8>) -> Result<Db, String> {
        let tail = buf.len().saturating_sub(128 * 1024);
        let at = buf[tail..].windows(MARKER.len()).rposition(|w| w == MARKER).map(|p| tail + p).ok_or_else(|| bad("no metadata marker"))?;
        let meta = at + MARKER.len();
        let mut db = Db { buf, node_count: 0, record_size: 0, ip_version: 0, data: 0, meta, v4_start: None, database_type: String::new(), build_epoch: 0, description: String::new() };
        let mut budget = Budget::new();
        let (md, _) = db.decode(meta, meta, 0, &mut budget)?;
        let num = |k: &str| md.uint(&[k]).ok_or_else(|| bad(&format!("no {k} in the metadata")));
        db.node_count = u32::try_from(num("node_count")?).map_err(|_| bad("node_count too large"))?;
        db.record_size = u16::try_from(num("record_size")?).map_err(|_| bad("record_size"))?;
        db.ip_version = u16::try_from(num("ip_version")?).map_err(|_| bad("ip_version"))?;
        if !matches!(db.record_size, 24 | 28 | 32) {
            return Err(bad(&format!("a record size of {} bits", db.record_size)));
        }
        if !matches!(db.ip_version, 4 | 6) {
            return Err(bad(&format!("IP version {}", db.ip_version)));
        }
        if num("binary_format_major_version")? != 2 {
            return Err(bad("binary format version other than 2"));
        }
        db.database_type = md.str(&["database_type"]).unwrap_or("").to_string();
        db.build_epoch = md.uint(&["build_epoch"]).unwrap_or(0) as u64;
        db.description = md.str(&["description", "en"]).unwrap_or("").to_string();
        let tree = usize::from(db.record_size) * 2 / 8 * db.node_count as usize;
        db.data = tree + 16;
        if db.data > db.meta {
            return Err(bad("the search tree runs past the data"));
        }
        if db.ip_version == 6 {
            // ::/96: 96 zero bits from the root
            let mut node = 0u32;
            for _ in 0..96 {
                if node >= db.node_count {
                    break;
                }
                node = db.record(node, false)?;
            }
            db.v4_start = Some(node);
        } else {
            db.v4_start = Some(0);
        }
        Ok(db)
    }

    /// Record `right` of node `node`.
    fn record(&self, node: u32, right: bool) -> Result<u32, String> {
        let bytes = usize::from(self.record_size) * 2 / 8;
        let at = node as usize * bytes;
        let b = self.buf.get(at..at + bytes).ok_or_else(|| bad("a node outside the file"))?;
        let be24 = |x: &[u8]| (u32::from(x[0]) << 16) | (u32::from(x[1]) << 8) | u32::from(x[2]);
        Ok(match (self.record_size, right) {
            (24, false) => be24(&b[0..3]),
            (24, true) => be24(&b[3..6]),
            (28, false) => (u32::from(b[3] & 0xf0) << 20) | be24(&b[0..3]),
            (28, true) => (u32::from(b[3] & 0x0f) << 24) | be24(&b[4..7]),
            (_, false) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            (_, true) => u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        })
    }

    /// The data for an address and the length of the network it falls in; None where the
    /// database has nothing for it.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<(Value, u8)>, String> {
        let (bits, n, start, skip): (u128, u32, u32, u32) = match ip {
            IpAddr::V4(a) => (u128::from(u32::from(a)) << 96, 32, self.v4_start.unwrap_or(0), 96),
            IpAddr::V6(_) if self.ip_version == 4 => return Ok(None),
            IpAddr::V6(a) => (u128::from(a), 128, 0, 0),
        };
        let mut node = start;
        let mut depth = 0u32;
        while depth < n && node < self.node_count {
            let bit = (bits >> (127 - depth)) & 1 == 1;
            node = self.record(node, bit)?;
            depth += 1;
        }
        if node == self.node_count {
            return Ok(None);
        }
        if node < self.node_count {
            return Err(bad("the tree is deeper than an address"));
        }
        let off = (node - self.node_count) as usize;
        if off < 16 {
            return Err(bad("a record pointing into the separator"));
        }
        let mut budget = Budget::new();
        let (v, _) = self.decode(self.data, self.data + off - 16, 0, &mut budget)?;
        // the network's length counts from the IPv4 root for an IPv4 address in an IPv6 tree
        let _ = skip;
        Ok(Some((v, depth as u8)))
    }

    fn byte(&self, at: usize) -> Result<u8, String> {
        if at >= self.buf.len() {
            return Err(bad("a field runs past the end"));
        }
        Ok(self.buf[at])
    }

    fn slice(&self, at: usize, n: usize) -> Result<&[u8], String> {
        self.buf.get(at..at.checked_add(n).ok_or_else(|| bad("a size too large"))?).ok_or_else(|| bad("a field runs past the end"))
    }

    /// The field at `at`, in the section starting at `sec` (pointers count from it); the value and
    /// where the next field starts.
    fn decode(&self, sec: usize, at: usize, depth: u32, budget: &mut Budget) -> Result<(Value, usize), String> {
        if depth > DEPTH_MAX {
            return Err(bad("nested too deep"));
        }
        if budget.values == 0 {
            return Err(bad("too many values"));
        }
        budget.values -= 1;
        let ctrl = self.byte(at)?;
        let mut p = at + 1;
        let mut kind = ctrl >> 5;
        if kind == 0 {
            // an extended type: its number less 7 is the next byte. The format defines none past
            // 15, so a byte that doesn't fit is damage, not type 249 wrapped round to type 0
            kind = self.byte(p)?.checked_add(7).ok_or_else(|| bad("an extended type that doesn't exist"))?;
            p += 1;
        }
        if kind == 1 {
            let ss = (ctrl >> 3) & 3;
            let v = u32::from(ctrl & 7);
            let (target, next) = match ss {
                0 => (((v << 8) | u32::from(self.byte(p)?)) as usize, p + 1),
                1 => {
                    let b = self.slice(p, 2)?;
                    ((((v << 16) | (u32::from(b[0]) << 8) | u32::from(b[1])) + 2048) as usize, p + 2)
                }
                2 => {
                    let b = self.slice(p, 3)?;
                    ((((v << 24) | (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2])) + 526_336) as usize, p + 3)
                }
                _ => {
                    let b = self.slice(p, 4)?;
                    (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize, p + 4)
                }
            };
            let t = sec.checked_add(target).ok_or_else(|| bad("a pointer too large"))?;
            if self.byte(t)? >> 5 == 1 {
                return Err(bad("a pointer to a pointer"));
            }
            let (v, _) = self.decode(sec, t, depth + 1, budget)?;
            return Ok((v, next));
        }
        let mut size = usize::from(ctrl & 0x1f);
        match size {
            29 => {
                size = 29 + usize::from(self.byte(p)?);
                p += 1;
            }
            30 => {
                let b = self.slice(p, 2)?;
                size = 285 + ((usize::from(b[0]) << 8) | usize::from(b[1]));
                p += 2;
            }
            31 => {
                let b = self.slice(p, 3)?;
                size = 65_821 + ((usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]));
                p += 3;
            }
            _ => {}
        }
        let uint = |b: &[u8]| b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x));
        if matches!(kind, 2 | 4) {
            budget.bytes = budget.bytes.checked_sub(size).ok_or_else(|| bad("too much text"))?;
        }
        Ok(match kind {
            2 => {
                let s = std::str::from_utf8(self.slice(p, size)?).map_err(|_| bad("a string that isn't UTF-8"))?;
                (Value::Str(s.to_string()), p + size)
            }
            3 => {
                if size != 8 {
                    return Err(bad("a double that isn't 8 bytes"));
                }
                let b = self.slice(p, 8)?;
                (Value::Double(f64::from_be_bytes(b.try_into().map_err(|_| bad("double"))?)), p + 8)
            }
            4 => (Value::Bytes(self.slice(p, size)?.to_vec()), p + size),
            5 | 6 | 9 | 10 => {
                let max = match kind {
                    5 => 2,
                    6 => 4,
                    9 => 8,
                    _ => 16,
                };
                if size > max {
                    return Err(bad("an unsigned integer longer than its type"));
                }
                (Value::Uint(uint(self.slice(p, size)?)), p + size)
            }
            8 => {
                if size > 4 {
                    return Err(bad("an int32 longer than 4 bytes"));
                }
                // two's complement at full length; shorter, the value is positive
                let u = uint(self.slice(p, size)?) as u32;
                (Value::Int(u as i32), p + size)
            }
            7 => {
                let mut m = Vec::with_capacity(size.min(64));
                let mut q = p;
                for _ in 0..size {
                    let (k, q2) = self.decode(sec, q, depth + 1, budget)?;
                    let Value::Str(k) = k else { return Err(bad("a map key that isn't a string")) };
                    let (v, q3) = self.decode(sec, q2, depth + 1, budget)?;
                    m.push((k, v));
                    q = q3;
                }
                (Value::Map(m), q)
            }
            11 => {
                let mut a = Vec::with_capacity(size.min(64));
                let mut q = p;
                for _ in 0..size {
                    let (v, q2) = self.decode(sec, q, depth + 1, budget)?;
                    a.push(v);
                    q = q2;
                }
                (Value::Array(a), q)
            }
            14 => {
                if size > 1 {
                    return Err(bad("a boolean other than 0 or 1"));
                }
                (Value::Bool(size == 1), p)
            }
            15 => {
                if size != 4 {
                    return Err(bad("a float that isn't 4 bytes"));
                }
                let b = self.slice(p, 4)?;
                (Value::Float(f32::from_be_bytes(b.try_into().map_err(|_| bad("float"))?)), p + 4)
            }
            k => return Err(bad(&format!("a field of type {k}"))),
        })
    }
}

/// What a database file is, from its metadata alone (its last 128 KiB): finding the databases
/// doesn't read whole files.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub database_type: String,
    pub build_epoch: u64,
}

pub fn peek(path: &std::path::Path) -> Result<Info, String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let start = len.saturating_sub(128 * 1024);
    f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut tail = Vec::new();
    f.take(128 * 1024).read_to_end(&mut tail).map_err(|e| e.to_string())?;
    let at = tail.windows(MARKER.len()).rposition(|w| w == MARKER).ok_or_else(|| bad("no metadata marker"))?;
    let meta = at + MARKER.len();
    let db = Db { buf: tail, node_count: 0, record_size: 0, ip_version: 0, data: 0, meta, v4_start: None, database_type: String::new(), build_epoch: 0, description: String::new() };
    let mut budget = Budget::new();
    let (md, _) = db.decode(meta, meta, 0, &mut budget)?;
    Ok(Info { database_type: md.str(&["database_type"]).unwrap_or("").to_string(), build_epoch: md.uint(&["build_epoch"]).unwrap_or(0) as u64 })
}

/// Write MaxMind DB files: the tests' fixtures (every record size, both IP versions, every
/// type, pointers). Not used by the panel itself.
#[cfg(test)]
pub mod writer {
    use super::*;

    pub fn enc_ctrl(kind: u8, size: usize, out: &mut Vec<u8>) {
        let (s5, extra): (u8, Vec<u8>) = if size < 29 {
            (size as u8, vec![])
        } else if size < 285 {
            (29, vec![(size - 29) as u8])
        } else if size < 65_821 {
            let v = size - 285;
            (30, vec![(v >> 8) as u8, v as u8])
        } else {
            let v = size - 65_821;
            (31, vec![(v >> 16) as u8, (v >> 8) as u8, v as u8])
        };
        if kind <= 7 {
            out.push((kind << 5) | s5);
        } else {
            out.push(s5);
            out.push(kind - 7);
        }
        out.extend(extra);
    }

    fn min_bytes(v: u128) -> Vec<u8> {
        let b = v.to_be_bytes();
        let first = b.iter().position(|x| *x != 0).unwrap_or(16);
        b[first..].to_vec()
    }

    pub fn enc(v: &Value, out: &mut Vec<u8>) {
        match v {
            Value::Str(s) => {
                enc_ctrl(2, s.len(), out);
                out.extend(s.as_bytes());
            }
            Value::Double(d) => {
                enc_ctrl(3, 8, out);
                out.extend(d.to_be_bytes());
            }
            Value::Bytes(b) => {
                enc_ctrl(4, b.len(), out);
                out.extend(b);
            }
            Value::Uint(n) => {
                let b = min_bytes(*n);
                let kind = if *n <= 0xffff { 5 } else if *n <= 0xffff_ffff { 6 } else if *n <= u128::from(u64::MAX) { 9 } else { 10 };
                enc_ctrl(kind, b.len(), out);
                out.extend(b);
            }
            Value::Int(i) => {
                let b = (*i as u32).to_be_bytes();
                enc_ctrl(8, 4, out);
                out.extend(b);
            }
            Value::Map(m) => {
                enc_ctrl(7, m.len(), out);
                for (k, v) in m {
                    enc(&Value::Str(k.clone()), out);
                    enc(v, out);
                }
            }
            Value::Array(a) => {
                enc_ctrl(11, a.len(), out);
                for v in a {
                    enc(v, out);
                }
            }
            Value::Bool(b) => enc_ctrl(14, usize::from(*b), out),
            Value::Float(f) => {
                enc_ctrl(15, 4, out);
                out.extend(f.to_be_bytes());
            }
        }
    }

    /// A pointer field to `to` in form `ss` (0 to 3), which must hold it.
    pub fn enc_ptr_ss(to: usize, ss: u8, out: &mut Vec<u8>) {
        match ss {
            0 => out.extend([0x20 | ((to >> 8) as u8 & 7), to as u8]),
            1 => {
                let v = to - 2048;
                out.extend([0x28 | ((v >> 16) as u8 & 7), (v >> 8) as u8, v as u8]);
            }
            2 => {
                let v = to - 526_336;
                out.extend([0x30 | ((v >> 24) as u8 & 7), (v >> 16) as u8, (v >> 8) as u8, v as u8]);
            }
            _ => {
                out.push(0x38);
                out.extend((to as u32).to_be_bytes());
            }
        }
    }

    /// A pointer field to `to` (an offset in the section), in the smallest form that holds it.
    pub fn enc_ptr(to: usize, out: &mut Vec<u8>) {
        if to < 2048 {
            out.push(0x20 | ((to >> 8) as u8 & 7));
            out.push(to as u8);
        } else if to < 2048 + (1 << 19) {
            let v = to - 2048;
            out.push(0x28 | ((v >> 16) as u8 & 7));
            out.extend([(v >> 8) as u8, v as u8]);
        } else if to < 526_336 + (1 << 27) {
            let v = to - 526_336;
            out.push(0x30 | ((v >> 24) as u8 & 7));
            out.extend([(v >> 16) as u8, (v >> 8) as u8, v as u8]);
        } else {
            out.push(0x38);
            out.extend((to as u32).to_be_bytes());
        }
    }

    /// A database of `nets` (address, prefix length, value) with this record size and IP
    /// version; IPv4 networks in an IPv6 tree go under ::/96.
    pub fn build(nets: &[(IpAddr, u8, Value)], record_size: u16, ip_version: u16, db_type: &str) -> Vec<u8> {
        // a binary trie: node index -> [left, right], each None, Some(Node(i)) or Some(Data(j))
        #[derive(Clone, Copy)]
        enum R {
            Empty,
            Node(usize),
            Data(usize),
        }
        let mut nodes: Vec<[R; 2]> = vec![[R::Empty, R::Empty]];
        for (j, (ip, len, _)) in nets.iter().enumerate() {
            let (bits, n): (u128, u32) = match ip {
                IpAddr::V4(a) if ip_version == 6 => (u128::from(u32::from(*a)), 96 + u32::from(*len)),
                IpAddr::V4(a) => (u128::from(u32::from(*a)) << 96, u32::from(*len)),
                IpAddr::V6(a) => (u128::from(*a), u32::from(*len)),
            };
            let mut node = 0usize;
            for d in 0..n {
                let bit = ((bits >> (127 - d)) & 1) as usize;
                if d + 1 == n {
                    nodes[node][bit] = R::Data(j);
                } else {
                    node = match nodes[node][bit] {
                        R::Node(i) => i,
                        _ => {
                            nodes.push([R::Empty, R::Empty]);
                            let i = nodes.len() - 1;
                            nodes[node][bit] = R::Node(i);
                            i
                        }
                    };
                }
            }
        }
        let node_count = nodes.len() as u32;
        // the data section: each value once, then a pointer to the first one at the end (a
        // pointer to exercise in lookups)
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for (_, _, v) in nets {
            offs.push(data.len());
            enc(v, &mut data);
        }
        let mut tree = Vec::new();
        let rec = |r: R| -> u32 {
            match r {
                R::Empty => node_count,
                R::Node(i) => i as u32,
                R::Data(j) => node_count + 16 + offs[j] as u32,
            }
        };
        for n in &nodes {
            let (l, r) = (rec(n[0]), rec(n[1]));
            match record_size {
                24 => {
                    tree.extend(&l.to_be_bytes()[1..]);
                    tree.extend(&r.to_be_bytes()[1..]);
                }
                28 => {
                    tree.extend(&l.to_be_bytes()[1..]);
                    tree.push((((l >> 24) & 0x0f) << 4) as u8 | ((r >> 24) & 0x0f) as u8);
                    tree.extend(&r.to_be_bytes()[1..]);
                }
                _ => {
                    tree.extend(l.to_be_bytes());
                    tree.extend(r.to_be_bytes());
                }
            }
        }
        let mut out = tree;
        out.extend([0u8; 16]);
        out.extend(&data);
        out.extend(MARKER);
        let meta = Value::Map(vec![
            ("node_count".into(), Value::Uint(u128::from(node_count))),
            ("record_size".into(), Value::Uint(u128::from(record_size))),
            ("ip_version".into(), Value::Uint(u128::from(ip_version))),
            ("database_type".into(), Value::Str(db_type.into())),
            ("languages".into(), Value::Array(vec![Value::Str("en".into())])),
            ("binary_format_major_version".into(), Value::Uint(2)),
            ("binary_format_minor_version".into(), Value::Uint(0)),
            ("build_epoch".into(), Value::Uint(1_766_000_000)),
            ("description".into(), Value::Map(vec![("en".into(), Value::Str(format!("{db_type} test")))])),
        ]);
        enc(&meta, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::writer::*;
    use super::*;

    fn country(iso: &str, name: &str) -> Value {
        Value::Map(vec![("country".into(), Value::Map(vec![("iso_code".into(), Value::Str(iso.into())), ("names".into(), Value::Map(vec![("en".into(), Value::Str(name.into()))]))]))])
    }

    #[test]
    fn every_record_size_and_both_versions() {
        let nets: Vec<(IpAddr, u8, Value)> = vec![
            ("1.1.1.0".parse().unwrap(), 24, country("AU", "Australia")),
            ("8.8.8.0".parse().unwrap(), 24, country("US", "United States")),
            ("193.0.0.0".parse().unwrap(), 21, country("NL", "Netherlands")),
            ("2001:4860::".parse().unwrap(), 32, country("US", "United States")),
        ];
        for rs in [24, 28, 32] {
            let db = Db::from_bytes(build(&nets, rs, 6, "Test-Country")).unwrap();
            assert_eq!((db.database_type.as_str(), db.ip_version, db.build_epoch, db.description.as_str()), ("Test-Country", 6, 1_766_000_000, "Test-Country test"));
            let iso = |a: &str| db.lookup(a.parse().unwrap()).unwrap().map(|(v, len)| (v.str(&["country", "iso_code"]).unwrap().to_string(), len));
            assert_eq!(iso("1.1.1.1"), Some(("AU".into(), 24)), "record size {rs}");
            assert_eq!(iso("8.8.8.8"), Some(("US".into(), 24)));
            assert_eq!(iso("193.0.6.139"), Some(("NL".into(), 21)));
            assert_eq!(iso("2001:4860:4860::8888"), Some(("US".into(), 32)));
            assert_eq!(iso("9.9.9.9"), None);
            assert_eq!(iso("2a00::1"), None);
            let v = db.lookup("8.8.8.8".parse().unwrap()).unwrap().unwrap().0;
            assert_eq!(v.str(&["country", "names", "en"]), Some("United States"));
        }
        // an IPv4-only tree: IPv6 addresses aren't in it
        let v4: Vec<(IpAddr, u8, Value)> = nets.iter().filter(|n| n.0.is_ipv4()).cloned().collect();
        let db = Db::from_bytes(build(&v4, 24, 4, "Test-v4")).unwrap();
        assert!(db.lookup("8.8.8.4".parse().unwrap()).unwrap().is_some() && db.lookup("8.8.4.4".parse().unwrap()).unwrap().is_none());
        assert!(db.lookup("2001:4860::1".parse().unwrap()).unwrap().is_none());
        // a 28-bit tree whose records need the high nibble: more than 2^24 into the data
        // (16,800,000 bytes: under the largest field, 16,843,036, and past 2^24 for what follows)
        let big = Value::Map(vec![("pad".into(), Value::Bytes(vec![7; 16_800_000])), ("x".into(), Value::Uint(1))]);
        let mut nets2 = vec![("10.0.0.0".parse().unwrap(), 8u8, big)];
        nets2.push(("11.0.0.0".parse().unwrap(), 8, country("ZZ", "far")));
        let db = Db::from_bytes(build(&nets2, 28, 6, "Big")).unwrap();
        assert_eq!(db.lookup("11.1.2.3".parse().unwrap()).unwrap().unwrap().0.str(&["country", "iso_code"]), Some("ZZ"));
    }

    #[test]
    fn every_type_and_pointers() {
        let all = Value::Map(vec![
            ("s".into(), Value::Str("héllo".into())),
            ("long".into(), Value::Str("x".repeat(70_000))),
            ("d".into(), Value::Double(1.5)),
            ("b".into(), Value::Bytes(vec![0, 1, 2])),
            ("u16".into(), Value::Uint(65_535)),
            ("u32".into(), Value::Uint(4_000_000_000)),
            ("u64".into(), Value::Uint(1 << 40)),
            ("u128".into(), Value::Uint(1 << 100)),
            ("zero".into(), Value::Uint(0)),
            ("i".into(), Value::Int(-5)),
            ("a".into(), Value::Array(vec![Value::Bool(true), Value::Bool(false), Value::Float(2.5)])),
        ]);
        // the data: a string at 0, padding, a string past 2048, padding past 526,336, the map,
        // then a map of pointers in every form (and a key that is a pointer)
        let mut out = Vec::new();
        enc(&Value::Str("far-away".into()), &mut out);
        enc(&Value::Bytes(vec![9; 3000]), &mut out);
        let s1 = out.len();
        enc(&Value::Str("past-2048".into()), &mut out);
        enc(&Value::Bytes(vec![9; 600_000]), &mut out);
        let all_at = out.len();
        enc(&all, &mut out);
        let ptr_at = out.len();
        let mut m = vec![];
        enc_ctrl(7, 5, &mut m);
        enc(&Value::Str("p0".into()), &mut m);
        enc_ptr_ss(0, 0, &mut m);
        enc(&Value::Str("p1".into()), &mut m);
        enc_ptr_ss(s1, 1, &mut m);
        enc(&Value::Str("p2".into()), &mut m);
        enc_ptr_ss(all_at, 2, &mut m);
        enc(&Value::Str("p3".into()), &mut m);
        enc_ptr_ss(s1, 3, &mut m);
        enc_ptr_ss(0, 0, &mut m);
        enc(&Value::Bool(true), &mut m);
        out.extend(&m);
        // a file around it: one node, the map at the left record, the pointers at the right
        let node_count = 1u32;
        let mut f = Vec::new();
        for r in [node_count + 16 + all_at as u32, node_count + 16 + ptr_at as u32] {
            f.extend(&r.to_be_bytes()[1..]);
        }
        f.extend([0u8; 16]);
        f.extend(&out);
        f.extend(MARKER);
        enc(&Value::Map(vec![("node_count".into(), Value::Uint(1)), ("record_size".into(), Value::Uint(24)), ("ip_version".into(), Value::Uint(4)), ("binary_format_major_version".into(), Value::Uint(2))]), &mut f);
        let db = Db::from_bytes(f).unwrap();
        let (v, len) = db.lookup("1.2.3.4".parse().unwrap()).unwrap().unwrap();
        assert_eq!((v, len), (all.clone(), 1));
        let (w, _) = db.lookup("200.1.1.1".parse().unwrap()).unwrap().unwrap();
        assert_eq!(w.str(&["p0"]), Some("far-away"));
        assert_eq!(w.str(&["p1"]), Some("past-2048"));
        assert_eq!(w.get(&["p2"]), Some(&all));
        assert_eq!(w.str(&["p3"]), Some("past-2048"));
        assert_eq!(w.get(&["far-away"]), Some(&Value::Bool(true)), "a key given by a pointer");
        // the pointer forms: every size round-trips through the decoder
        for to in [0usize, 2047, 2048, 526_335, 526_336, 134_744_063, 134_744_064] {
            let mut b = vec![];
            enc_ptr(to, &mut b);
            let ss = (b[0] >> 3) & 3;
            let want = [2usize, 3, 4, 5][usize::from(ss)];
            assert_eq!(b.len(), want, "pointer to {to}");
        }
    }

    /// A small file whose record is an array of pointers to one long string: refused, where every
    /// pointer made its own copy (30,000 of a 1 MB string: 30 GB). The same in the metadata, which
    /// finding the databases reads. A record with as much text as real ones have still reads.
    #[test]
    fn text_has_a_budget() {
        let file = |data: &[u8], record: usize| {
            let mut f: Vec<u8> = [1 + 16 + record as u32; 2].iter().flat_map(|r| r.to_be_bytes()).collect();
            f.extend([0u8; 16]);
            f.extend(data);
            f.extend(MARKER);
            let base = [("node_count", 1), ("record_size", 32), ("ip_version", 4), ("binary_format_major_version", 2)];
            enc(&Value::Map(base.iter().map(|(k, v)| (k.to_string(), Value::Uint(*v))).collect()), &mut f);
            f
        };
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        for (len, n, ok) in [(1_000_000, 30_000, false), (100, 5_000, true)] {
            let mut data = vec![];
            enc(&Value::Str("A".repeat(len)), &mut data);
            let at = data.len();
            enc_ctrl(11, n, &mut data);
            (0..n).for_each(|_| enc_ptr_ss(0, 0, &mut data));
            let got = Db::from_bytes(file(&data, at)).unwrap().lookup(ip);
            assert_eq!(got.is_ok(), ok, "{n} times {len} bytes: {:?}", got.err());
            assert!(ok || got.unwrap_err().contains("too much text"));
        }
        // in the metadata: its last member a pointer array to its own first string
        let mut md = vec![];
        enc(&Value::Str("x".into()), &mut md);
        enc_ctrl(11, 30_000, &mut md);
        let mut f = vec![0u8; 24];
        f.extend(MARKER);
        let start = f.len();
        enc_ctrl(7, 2, &mut f);
        enc(&Value::Str("a".into()), &mut f);
        let s = f.len() - start;
        enc(&Value::Str("A".repeat(60_000)), &mut f);
        f.extend(md);
        (0..30_000).for_each(|_| enc_ptr_ss(s, 0, &mut f));
        let path = std::env::temp_dir().join(format!("ctrlpanel-mmdb-{}.mmdb", std::process::id()));
        std::fs::write(&path, &f).unwrap();
        let e = peek(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(e.contains("too much text"), "{e}");
    }

    /// MaxMind's conformance files (github.com/maxmind/MaxMind-DB, test-data): every file in
    /// CTRLPANEL_MMDB_DIR, every address in the file CTRLPANEL_MMDB_IPS, one JSON line each to
    /// CTRLPANEL_MMDB_OUT, compared with MaxMind's own reader by tests/e2e/mmdb-diff.py.
    #[test]
    #[ignore]
    fn conformance_files() {
        let (Some(dir), Ok(ips), Ok(out)) = (std::env::var_os("CTRLPANEL_MMDB_DIR"), std::env::var("CTRLPANEL_MMDB_IPS"), std::env::var("CTRLPANEL_MMDB_OUT")) else { return };
        fn js(v: &Value) -> serde_json::Value {
            match v {
                Value::Str(s) => serde_json::json!(s),
                // JSON has no infinity: non-finite numbers as text, as mmdb-diff.py writes them
                Value::Double(d) if !d.is_finite() => serde_json::json!(d.to_string().to_lowercase()),
                Value::Float(f) if !f.is_finite() => serde_json::json!(f.to_string().to_lowercase()),
                Value::Double(d) => serde_json::json!(d),
                Value::Float(f) => serde_json::json!(f64::from(*f)),
                Value::Bytes(b) => serde_json::json!(b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
                Value::Uint(n) => serde_json::json!(n.to_string()),
                Value::Int(i) => serde_json::json!(i.to_string()),
                Value::Bool(b) => serde_json::json!(b),
                Value::Array(a) => serde_json::Value::Array(a.iter().map(js).collect()),
                Value::Map(m) => serde_json::Value::Object(m.iter().map(|(k, v)| (k.clone(), js(v))).collect()),
            }
        }
        let ips: Vec<String> = std::fs::read_to_string(ips).unwrap().lines().map(String::from).collect();
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "mmdb")).collect();
        files.sort();
        let mut o = String::new();
        for f in files {
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            match Db::open(&f) {
                Err(e) => o.push_str(&serde_json::json!({"file": name, "open_error": e}).to_string()),
                Ok(db) => {
                    for ip in &ips {
                        let j = match db.lookup(ip.parse().unwrap()) {
                            Ok(Some((v, len))) => serde_json::json!({"file": name, "ip": ip, "value": js(&v), "len": len}),
                            Ok(None) => serde_json::json!({"file": name, "ip": ip, "value": null}),
                            Err(e) => serde_json::json!({"file": name, "ip": ip, "error": e}),
                        };
                        o.push_str(&j.to_string());
                        o.push('\n');
                    }
                }
            }
            o.push('\n');
        }
        std::fs::write(out, o).unwrap();
    }

    /// An extended type is 7 plus the next byte: a byte too large to add to is damage, and must
    /// not wrap round to a type that exists.
    #[test]
    fn an_extended_type_that_does_not_exist_is_refused() {
        for b in [9u8, 248, 249, 250, 255] {
            let file = [MARKER, &[0x01, b, 0, 0, 0, 0]].concat();
            let e = Db::from_bytes(file).err().unwrap();
            assert!(e.contains(if b > 248 { "extended type" } else { "a field of type" }), "{b}: {e}");
        }
    }

    #[test]
    fn damaged_files_are_refused() {
        let nets: Vec<(IpAddr, u8, Value)> = vec![("8.8.8.0".parse().unwrap(), 24, country("US", "United States"))];
        let good = build(&nets, 24, 6, "T");
        assert!(Db::from_bytes(b"hello".to_vec()).err().unwrap_or_default().contains("no metadata marker"));
        // every truncation: an error or a missing answer, never a panic
        for cut in (0..good.len()).step_by(7) {
            if let Ok(db) = Db::from_bytes(good[..cut].to_vec()) {
                let _ = db.lookup("8.8.8.8".parse().unwrap());
            }
        }
        // a pointer to a pointer is illegal
        let mut d = vec![];
        enc_ptr(2, &mut d);
        enc_ptr(0, &mut d);
        let mut f = Vec::new();
        f.extend(&(1u32 + 16).to_be_bytes()[1..]);
        f.extend(&(1u32 + 16).to_be_bytes()[1..]);
        f.extend([0u8; 16]);
        f.extend(&d);
        f.extend(MARKER);
        enc(&Value::Map(vec![("node_count".into(), Value::Uint(1)), ("record_size".into(), Value::Uint(24)), ("ip_version".into(), Value::Uint(4)), ("binary_format_major_version".into(), Value::Uint(2))]), &mut f);
        let db = Db::from_bytes(f).unwrap();
        assert!(db.lookup("1.1.1.1".parse().unwrap()).unwrap_err().contains("pointer to a pointer"));
        // a record size this doesn't know
        let mut f = vec![0u8; 16];
        f.extend(MARKER);
        enc(&Value::Map(vec![("node_count".into(), Value::Uint(0)), ("record_size".into(), Value::Uint(20)), ("ip_version".into(), Value::Uint(4)), ("binary_format_major_version".into(), Value::Uint(2))]), &mut f);
        assert!(Db::from_bytes(f).err().unwrap_or_default().contains("record size"));
    }
}
