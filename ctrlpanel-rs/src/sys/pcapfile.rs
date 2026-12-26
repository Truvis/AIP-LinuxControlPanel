// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Capture files: pcap written, pcap and pcapng read.
//!
//! Written: classic pcap (pcap-savefile(5): a 24-octet header, then a 16-octet header per packet,
//! in the writing host's byte order, microsecond magic 0xa1b2c3d4) with link type
//! LINKTYPE_LINUX_SLL2 (276), whose 20-octet header keeps the protocol, the interface index, the
//! ARPHRD type, the direction and the link-layer address of a packet captured in cooked mode
//! (https://www.tcpdump.org/linktypes/LINKTYPE_LINUX_SLL2.html). Wireshark and tcpdump read it. That header
//! has no field for a VLAN, and the kernel hands out a packet without its (outer) tag. So the tag is put back
//! in front of the packet, under the type 802.1Q ([`put_back`]): Wireshark reads it there.
//!
//! Read: pcap in either byte order, microsecond or nanosecond (magic 0xa1b23c4d), and pcapng
//! (Section Header, Interface Description with if_tsresol, Enhanced and Simple Packet blocks;
//! others skipped). Every length read from a file is checked before it is used: a record larger
//! than RECORD_MAX, a block larger than BLOCK_MAX or one that runs past the file ends the reading
//! with a note, never an allocation of the size it claims.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::sys::decode::{from_link, Packet, LINKTYPE_LINUX_SLL2};
use crate::sys::pktsock::SNAP_MAX;

/// The largest pcapng block read (a packet of SNAP_MAX and its options fit well within).
const BLOCK_MAX: usize = 1 << 20;

/// How much waits in memory before it is written: whole records, so that whoever ends us in between
/// leaves a file that ends with a whole packet.
const WAITING: usize = 1 << 16;

/// Write the packets of a capture to a new pcap file.
pub struct Writer {
    file: File,
    /// Records not written yet, and where each ends in there.
    buf: Vec<u8>,
    ends: Vec<usize>,
    /// Bytes of whole records on the disk.
    on_disk: u64,
    /// Bytes written so far, headers included.
    pub bytes: u64,
    /// Stop writing at this many bytes (the capture goes on; the file is complete up to there).
    pub limit: u64,
    pub packets: u64,
    /// The limit was reached.
    pub full: bool,
}

/// A new file at `path` (never an existing one, never through a link), mode 0600: a capture can hold
/// passwords sent in the clear.
pub fn new_file(path: &Path) -> Result<File, String> {
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("{} exists already: give a new name", path.display()),
        _ => format!("{}: {e}", path.display()),
    })
}

/// The largest record that is read: a packet as [`Writer`] writes the longest one.
const RECORD_MAX: usize = SNAP_MAX + 24;

/// The four octets of the VLAN tag that the kernel took off this packet: the number (its priority isn't
/// known any more) and the type of what follows. None where there was no tag, or it is still in the data.
fn put_back(p: &Packet) -> Option<[u8; 4]> {
    let v = p.vlan?;
    let there = matches!(p.proto, 0x8100 | 0x88a8 | 0x9100) && p.data.first_chunk::<2>().is_some_and(|t| u16::from_be_bytes(*t) & 0x0fff == v);
    let ([a, b], [c, d]) = ((v & 0x0fff).to_be_bytes(), p.proto.to_be_bytes());
    (!there).then_some([a, b, c, d])
}

impl Writer {
    #[cfg(test)]
    pub fn create(path: &Path, snap: u32, limit: u64) -> Result<Writer, String> {
        Writer::from_file(new_file(path)?, snap, limit).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Into an empty file that is open already: the process that reads packets can't open one.
    pub fn from_file(file: File, snap: u32, limit: u64) -> std::io::Result<Writer> {
        let mut w = Writer { file, buf: Vec::with_capacity(WAITING), ends: Vec::new(), on_disk: 0, bytes: 24, limit, packets: 0, full: false };
        let h = &mut w.buf;
        h.extend_from_slice(&0xa1b2_c3d4u32.to_ne_bytes());
        h.extend_from_slice(&2u16.to_ne_bytes());
        h.extend_from_slice(&4u16.to_ne_bytes());
        h.extend_from_slice(&0u32.to_ne_bytes());
        h.extend_from_slice(&0u32.to_ne_bytes());
        h.extend_from_slice(&snap.saturating_add(24).to_ne_bytes());
        h.extend_from_slice(&LINKTYPE_LINUX_SLL2.to_ne_bytes());
        w.flush()?;
        Ok(w)
    }

    /// Add a packet; false once the file has reached its limit (the packet isn't written).
    pub fn write(&mut self, p: &Packet) -> std::io::Result<bool> {
        let tag = put_back(p);
        let (tag, proto) = (tag.as_ref().map_or(&[][..], |t| &t[..]), if tag.is_some() { 0x8100 } else { p.proto });
        let more = 20 + tag.len() as u32;
        let rec = 16 + u64::from(more) + p.data.len() as u64;
        if self.full || self.bytes + rec > self.limit {
            self.full = true;
            return Ok(false);
        }
        if !self.buf.is_empty() && self.buf.len() + rec as usize > WAITING {
            self.flush()?;
        }
        let h = &mut self.buf;
        h.extend_from_slice(&(p.sec as u32).to_ne_bytes());
        h.extend_from_slice(&(p.nsec / 1000).to_ne_bytes());
        h.extend_from_slice(&(more + p.data.len() as u32).to_ne_bytes());
        h.extend_from_slice(&p.len.saturating_add(more).to_ne_bytes());
        // LINKTYPE_LINUX_SLL2: protocol, reserved, interface index, ARPHRD type, packet type,
        // address length, address (8 octets, padded); big-endian
        h.extend_from_slice(&proto.to_be_bytes());
        h.extend_from_slice(&[0, 0]);
        h.extend_from_slice(&(p.ifindex as u32).to_be_bytes());
        h.extend_from_slice(&p.hatype.to_be_bytes());
        h.push(p.pkttype.min(4));
        let n = p.addr.len().min(8);
        h.push(n as u8);
        let mut a = [0u8; 8];
        a[..n].copy_from_slice(&p.addr[..n]);
        h.extend_from_slice(&a);
        h.extend_from_slice(tag);
        h.extend_from_slice(&p.data);
        self.ends.push(self.buf.len());
        self.bytes += rec;
        self.packets += 1;
        Ok(true)
    }

    /// Write what waits. On an error (a full disk) the file is cut back to its last whole packet and
    /// takes no more; `bytes` and `packets` say what is in it.
    pub fn flush(&mut self) -> std::io::Result<()> {
        let mut sent = 0;
        while sent < self.buf.len() {
            let e = match self.file.write(&self.buf[sent..]) {
                Ok(0) => std::io::ErrorKind::WriteZero.into(),
                Ok(n) => {
                    sent += n;
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => e,
            };
            let whole = self.ends.partition_point(|x| *x <= sent);
            self.packets -= (self.ends.len() - whole) as u64;
            self.on_disk += if whole > 0 { self.ends[whole - 1] as u64 } else { 0 };
            self.bytes = self.on_disk;
            self.full = true;
            self.buf.clear();
            self.ends.clear();
            let _ = self.file.set_len(self.on_disk);
            return Err(e);
        }
        self.on_disk += sent as u64;
        self.buf.clear();
        self.ends.clear();
        Ok(())
    }
}

/// Which format a file is in.
enum Format {
    Pcap { link: u32, nano: bool },
    /// The interfaces seen so far: link type and timestamp units per second.
    Pcapng { ifaces: Vec<(u32, u64)> },
}

/// Read the packets of a pcap or pcapng file, one at a time.
pub struct Reader {
    r: BufReader<File>,
    swap: bool,
    fmt: Format,
    /// Why reading stopped early (a truncated or damaged file), if it did.
    pub note: Option<String>,
    /// The link types met, for the summary.
    pub links: Vec<u32>,
}

fn u16_of(b: &[u8], swap: bool) -> u16 {
    let v = u16::from_ne_bytes([b[0], b[1]]);
    if swap { v.swap_bytes() } else { v }
}

fn u32_of(b: &[u8], swap: bool) -> u32 {
    let v = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
    if swap { v.swap_bytes() } else { v }
}

/// Fill `buf`, or say how much was missing: Ok(false) at a clean end of file.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<bool, String> {
    let mut got = 0;
    while got < buf.len() {
        match r.read(&mut buf[got..]) {
            Ok(0) if got == 0 => return Ok(false),
            Ok(0) => return Err(format!("the file ends in the middle of a record ({got} of {} bytes)", buf.len())),
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(true)
}

/// The file to read, open; its bytes aren't looked at.
pub fn open_file(path: &Path) -> Result<File, String> {
    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(format!("{}: not a file", path.display()));
    }
    Ok(f)
}

impl Reader {
    /// As root nobody reads a capture file: the process without rights does ([`Reader::from_file`]).
    #[cfg(test)]
    pub fn open(path: &Path) -> Result<Reader, String> {
        Reader::from_file(open_file(path)?, &path.display().to_string())
    }

    /// From a file that is open already; `name` is only for the messages.
    pub fn from_file(f: File, name: &str) -> Result<Reader, String> {
        let mut r = BufReader::with_capacity(1 << 16, f);
        let mut m = [0u8; 4];
        if !read_full(&mut r, &mut m).map_err(|e| format!("{}: {e}", name))? {
            return Err(format!("{}: empty", name));
        }
        let magic = u32::from_ne_bytes(m);
        let (swap, fmt) = match magic {
            0xa1b2_c3d4 => (false, Some(false)),
            0xd4c3_b2a1 => (true, Some(false)),
            0xa1b2_3c4d => (false, Some(true)),
            0x4d3c_b2a1 => (true, Some(true)),
            0x0a0d_0d0a => (false, None),
            _ => return Err(format!("{}: not a pcap or pcapng file (it starts {:02x} {:02x} {:02x} {:02x})", name, m[0], m[1], m[2], m[3])),
        };
        match fmt {
            Some(nano) => {
                let mut h = [0u8; 20];
                if !read_full(&mut r, &mut h)? {
                    return Err(format!("{}: the header is cut short", name));
                }
                let link = u32_of(&h[16..20], swap) & 0xffff;
                Ok(Reader { r, swap, fmt: Format::Pcap { link, nano }, note: None, links: vec![link] })
            }
            None => {
                // the Section Header Block: its length, then the byte-order magic decides the order
                let mut h = [0u8; 8];
                if !read_full(&mut r, &mut h)? {
                    return Err(format!("{}: the section header is cut short", name));
                }
                let swap = match u32::from_ne_bytes([h[4], h[5], h[6], h[7]]) {
                    0x1a2b_3c4d => false,
                    0x4d3c_2b1a => true,
                    _ => return Err(format!("{}: a pcapng section header with no byte-order magic", name)),
                };
                let len = u32_of(&h[0..4], swap) as usize;
                if !(28..=BLOCK_MAX).contains(&len) || !len.is_multiple_of(4) {
                    return Err(format!("{}: a section header {len} bytes long", name));
                }
                // the rest of the block: version, section length, options, trailing length
                let mut rest = vec![0u8; len - 12];
                if !read_full(&mut r, &mut rest)? {
                    return Err(format!("{}: the section header is cut short", name));
                }
                Ok(Reader { r, swap, fmt: Format::Pcapng { ifaces: Vec::new() }, note: None, links: vec![] })
            }
        }
    }

    /// The next packet, or None at the end (or where the file is damaged: `note` says so).
    pub fn next_packet(&mut self) -> Option<Packet> {
        if self.note.is_some() {
            return None;
        }
        match self.next_inner() {
            Ok(p) => p,
            Err(e) => {
                self.note = Some(e);
                None
            }
        }
    }

    fn next_inner(&mut self) -> Result<Option<Packet>, String> {
        let swap = self.swap;
        match &mut self.fmt {
            Format::Pcap { link, nano } => {
                let mut h = [0u8; 16];
                if !read_full(&mut self.r, &mut h)? {
                    return Ok(None);
                }
                let (sec, frac, incl, orig) = (u32_of(&h[0..4], swap), u32_of(&h[4..8], swap), u32_of(&h[8..12], swap) as usize, u32_of(&h[12..16], swap));
                if incl > RECORD_MAX {
                    return Err(format!("a packet record of {incl} bytes (more than {RECORD_MAX}): the file is damaged"));
                }
                let mut data = vec![0u8; incl];
                if !read_full(&mut self.r, &mut data)? {
                    return Err("the file ends in the middle of a packet".into());
                }
                let nsec = if *nano { frac.min(999_999_999) } else { frac.min(999_999) * 1000 };
                let mut p = from_link(*link, &data, orig.max(incl as u32));
                p.sec = i64::from(sec);
                p.nsec = nsec;
                Ok(Some(p))
            }
            Format::Pcapng { ifaces } => loop {
                let mut h = [0u8; 8];
                if !read_full(&mut self.r, &mut h)? {
                    return Ok(None);
                }
                let (kind, len) = (u32_of(&h[0..4], swap), u32_of(&h[4..8], swap) as usize);
                if kind == 0x0a0d_0d0a {
                    // a new section: its own byte order could differ; one section is all this reads
                    return Err("a second pcapng section (only the first is read)".into());
                }
                if !(12..=BLOCK_MAX).contains(&len) || !len.is_multiple_of(4) {
                    return Err(format!("a pcapng block {len} bytes long: the file is damaged"));
                }
                let mut body = vec![0u8; len - 8];
                if !read_full(&mut self.r, &mut body)? {
                    return Err("the file ends in the middle of a block".into());
                }
                let body = &body[..len - 12];
                match kind {
                    // Interface Description: link type, reserved, snaplen, options (if_tsresol)
                    1 if body.len() >= 8 => {
                        let link = u32::from(u16_of(&body[0..2], swap));
                        let mut per_sec: u64 = 1_000_000;
                        let mut o = 8;
                        while o + 4 <= body.len() {
                            let (code, olen) = (u16_of(&body[o..o + 2], swap), u16_of(&body[o + 2..o + 4], swap) as usize);
                            if code == 0 || o + 4 + olen > body.len() {
                                break;
                            }
                            if code == 9 && olen >= 1 {
                                let v = body[o + 4];
                                per_sec = if v & 0x80 != 0 { 1u64.checked_shl(u32::from(v & 0x7f)).unwrap_or(0) } else { 10u64.checked_pow(u32::from(v)).unwrap_or(0) };
                            }
                            o += 4 + olen.div_ceil(4) * 4;
                        }
                        if per_sec == 0 {
                            return Err("an interface with a timestamp resolution this can't read".into());
                        }
                        if !self.links.contains(&link) {
                            self.links.push(link);
                        }
                        ifaces.push((link, per_sec));
                    }
                    // Enhanced Packet: interface, timestamp high and low, captured and original
                    // length, data
                    6 if body.len() >= 20 => {
                        let iface = u32_of(&body[0..4], swap) as usize;
                        let Some(&(link, per_sec)) = ifaces.get(iface) else { return Err(format!("a packet on interface {iface}, which no Interface Description block named")) };
                        let ts = (u64::from(u32_of(&body[4..8], swap)) << 32) | u64::from(u32_of(&body[8..12], swap));
                        let cap = u32_of(&body[12..16], swap) as usize;
                        let orig = u32_of(&body[16..20], swap);
                        if cap > RECORD_MAX || 20 + cap > body.len() {
                            return Err(format!("a packet block claiming {cap} bytes: the file is damaged"));
                        }
                        let mut p = from_link(link, &body[20..20 + cap], orig.max(cap as u32));
                        p.sec = (ts / per_sec) as i64;
                        p.nsec = ((u128::from(ts % per_sec) * 1_000_000_000) / u128::from(per_sec)) as u32;
                        p.ifindex = iface as i32;
                        return Ok(Some(p));
                    }
                    // Simple Packet: original length, data (of the first interface)
                    3 if body.len() >= 4 => {
                        let Some(&(link, _)) = ifaces.first() else { return Err("a packet before any Interface Description block".into()) };
                        let orig = u32_of(&body[0..4], swap);
                        let cap = (orig as usize).min(body.len() - 4).min(SNAP_MAX);
                        return Ok(Some(from_link(link, &body[4..4 + cap], orig)));
                    }
                    // name resolution, statistics, custom, decryption secrets...: not packets
                    _ => {}
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ctrlpanel-pcap-{}-{}-{name}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn pkt(n: u8) -> Packet {
        Packet { sec: 1_700_000_000 + i64::from(n), nsec: 123_456_000, ifindex: 2, hatype: 1, pkttype: 4, proto: 0x0800, addr: vec![2, 0, 0, 0, 0, n], data: vec![0x45, 0, 0, 20, n, n, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2], len: 20, vlan: None }
    }

    #[test]
    fn pcap_written_reads_back() {
        let d = tmp("rw");
        let path = d.join("a.pcap");
        let mut w = Writer::create(&path, 65535, 1 << 20).unwrap();
        for n in 0..3 {
            assert!(w.write(&pkt(n)).unwrap());
        }
        w.flush().unwrap();
        // the header: microsecond magic, 2.4, link type 276
        let raw = std::fs::read(&path).unwrap();
        assert_eq!((u32::from_ne_bytes(raw[0..4].try_into().unwrap()), u32::from_ne_bytes(raw[20..24].try_into().unwrap())), (0xa1b2_c3d4, 276));
        assert_eq!(raw.len(), 24 + 3 * (16 + 20 + 20));
        // the SLL2 header of the first packet: protocol, ifindex, ARPHRD, outgoing, address
        assert_eq!(&raw[40..60], &[8, 0, 0, 0, 0, 0, 0, 2, 0, 1, 4, 6, 2, 0, 0, 0, 0, 0, 0, 0]);
        let mut r = Reader::open(&path).unwrap();
        let mut back = vec![];
        while let Some(p) = r.next_packet() {
            back.push(p);
        }
        assert!(r.note.is_none(), "{:?}", r.note);
        assert_eq!(back.len(), 3);
        let p = &back[2];
        assert_eq!((p.sec, p.nsec, p.ifindex, p.hatype, p.pkttype, p.proto, p.addr.clone(), p.data.clone(), p.len), (1_700_000_002, 123_456_000, 2, 1, 4, 0x0800, vec![2, 0, 0, 0, 0, 2], pkt(2).data, 20));
        // never over an existing file; the limit stops writing
        assert!(Writer::create(&path, 65535, 1 << 20).err().unwrap_or_default().contains("exists already"));
        let mut w = Writer::create(&d.join("b.pcap"), 65535, 24 + 56).unwrap();
        assert!(w.write(&pkt(0)).unwrap() && !w.write(&pkt(1)).unwrap() && w.full);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The tag the kernel took off is in the file again, in front of the packet (and of an inner tag), and a tag that is still in
    /// the data isn't written twice.
    #[test]
    fn the_vlan_tag_is_kept() {
        let d = tmp("vlan");
        let plain = pkt(1);
        let inner = Packet { proto: 0x8100, data: [&[0x20, 7, 8, 0][..], &plain.data].concat(), len: 24, ..plain.clone() };
        let mut w = Writer::create(&d.join("a.pcap"), 65535, 1 << 20).unwrap();
        for p in [Packet { vlan: Some(100), ..plain.clone() }, Packet { vlan: Some(100), ..inner.clone() }, Packet { vlan: Some(7), ..inner }, plain.clone()] {
            w.write(&p).unwrap();
        }
        w.flush().unwrap();
        let bytes = w.bytes;
        let mut r = Reader::open(&d.join("a.pcap")).unwrap();
        let mut next = || r.next_packet().map(|p| (p.vlan, p.proto, p.len, p.data)).unwrap();
        assert_eq!(next(), (Some(100), 0x8100, 24, [&[0, 100, 8, 0][..], &plain.data].concat()));
        assert_eq!(next(), (Some(100), 0x8100, 28, [&[0, 100, 0x81, 0, 0x20, 7, 8, 0][..], &plain.data].concat()));
        assert_eq!(next(), (Some(7), 0x8100, 24, [&[0x20, 7, 8, 0][..], &plain.data].concat()));
        assert_eq!(next(), (None, 0x0800, 20, plain.data.clone()));
        assert_eq!(bytes, std::fs::metadata(d.join("a.pcap")).unwrap().len(), "what counts against the limit is what is there");
        // the longest packet there is, with its tag, is read again
        let mut w = Writer::create(&d.join("b.pcap"), SNAP_MAX as u32, 1 << 20).unwrap();
        assert!(w.write(&Packet { data: vec![0x45; SNAP_MAX], len: SNAP_MAX as u32, vlan: Some(1), ..plain }).unwrap());
        w.flush().unwrap();
        assert_eq!(Reader::open(&d.join("b.pcap")).unwrap().next_packet().map(|p| p.data.len()), Some(SNAP_MAX + 4));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn big_endian_nanosecond_pcap_and_pcapng_read() {
        let d = tmp("formats");
        // pcap, big-endian, nanoseconds, Ethernet
        let mut f = vec![];
        f.extend_from_slice(&0xa1b2_3c4du32.to_be_bytes());
        f.extend_from_slice(&[0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 1]);
        let eth: Vec<u8> = [vec![0xff; 6], vec![2, 0, 0, 0, 0, 1], vec![8, 6], vec![0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2]].concat();
        f.extend_from_slice(&5u32.to_be_bytes());
        f.extend_from_slice(&999_999_999u32.to_be_bytes());
        f.extend_from_slice(&(eth.len() as u32).to_be_bytes());
        f.extend_from_slice(&(eth.len() as u32).to_be_bytes());
        f.extend_from_slice(&eth);
        std::fs::write(d.join("be.pcap"), &f).unwrap();
        let mut r = Reader::open(&d.join("be.pcap")).unwrap();
        let p = r.next_packet().unwrap();
        assert_eq!((p.sec, p.nsec, p.proto, p.addr.clone(), p.data.len()), (5, 999_999_999, 0x0806, vec![2, 0, 0, 0, 0, 1], 28));
        assert!(r.next_packet().is_none() && r.note.is_none());
        // pcapng, little-endian: SHB, IDB (Ethernet, if_tsresol 9 = nanoseconds), EPB, SPB
        let le32 = |v: u32| v.to_le_bytes().to_vec();
        let mut g = vec![];
        g.extend([le32(0x0a0d_0d0a), le32(28), le32(0x1a2b_3c4d), vec![1, 0, 0, 0], vec![0xff; 8], le32(28)].concat());
        g.extend([le32(1), le32(28), vec![1, 0, 0, 0], le32(0), vec![9, 0, 1, 0, 9, 0, 0, 0], le32(28)].concat());
        let pad = (4 - eth.len() % 4) % 4;
        let epb_len = 32 + eth.len() + pad;
        let ts: u64 = 1_700_000_000_123_456_789;
        g.extend([le32(6), le32(epb_len as u32), le32(0), le32((ts >> 32) as u32), le32(ts as u32), le32(eth.len() as u32), le32(60), eth.clone(), vec![0; pad], le32(epb_len as u32)].concat());
        let spb_len = 16 + eth.len() + pad;
        g.extend([le32(3), le32(spb_len as u32), le32(eth.len() as u32), eth.clone(), vec![0; pad], le32(spb_len as u32)].concat());
        std::fs::write(d.join("a.pcapng"), &g).unwrap();
        let mut r = Reader::open(&d.join("a.pcapng")).unwrap();
        let p = r.next_packet().unwrap();
        assert_eq!((p.sec, p.nsec, p.proto, p.len), (1_700_000_000, 123_456_789, 0x0806, 60 - 14));
        let q = r.next_packet().unwrap();
        assert_eq!((q.proto, q.data.len()), (0x0806, 28));
        assert!(r.next_packet().is_none() && r.note.is_none(), "{:?}", r.note);
        // damaged: a record claiming 1 GB, a block claiming 4 GB, a cut file, not a capture at all
        let mut bad = f[..24].to_vec();
        bad.extend_from_slice(&[0, 0, 0, 5, 0, 0, 0, 0, 0x40, 0, 0, 0, 0x40, 0, 0, 0]);
        std::fs::write(d.join("bad.pcap"), &bad).unwrap();
        let mut r = Reader::open(&d.join("bad.pcap")).unwrap();
        assert!(r.next_packet().is_none() && r.note.as_deref().unwrap_or("").contains("damaged"));
        let mut bad = g[..56].to_vec();
        bad.extend([le32(6), le32(0xffff_fff0)].concat());
        std::fs::write(d.join("bad.pcapng"), &bad).unwrap();
        let mut r = Reader::open(&d.join("bad.pcapng")).unwrap();
        assert!(r.next_packet().is_none() && r.note.as_deref().unwrap_or("").contains("damaged"));
        std::fs::write(d.join("cut.pcap"), &f[..f.len() - 3]).unwrap();
        let mut r = Reader::open(&d.join("cut.pcap")).unwrap();
        assert!(r.next_packet().is_none() && r.note.is_some());
        std::fs::write(d.join("x.txt"), b"hello world").unwrap();
        assert!(Reader::open(&d.join("x.txt")).err().unwrap_or_default().contains("not a pcap"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
