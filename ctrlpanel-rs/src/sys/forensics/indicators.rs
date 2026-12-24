// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Looking for known-bad things: checksums, addresses, domains, file names and paths from a report, a
//! ticket or an advisory. The text can be pasted as it is: indicators are picked out of it, with the
//! brackets reports put into addresses (`hxxp://evil[.]example`, `203.0.113[.]9`) taken out.
//!
//! | Indicator | Looked for in |
//! |---|---|
//! | MD5, SHA-1, SHA-256 | every program that runs, and the files of the program, temporary, web and home directories |
//! | IP address, network | connections now, destinations seen by the egress monitor, resolver and hosts files, logs, configurations, shell histories, start-up entries |
//! | domain, URL | the same files and logs |
//! | file name, path | the same directories; the path itself |
//!
//! Nothing leaves the machine: no name is looked up, no address contacted, no checksum sent anywhere.
//! Finding nothing means that these indicators weren't found in these places, not that the machine is
//! clean: an attacker changes an address or one byte of a file in a minute (the Pyramid of Pain).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;

use serde::Serialize;

use super::hash;
use crate::security::Ctx;
use crate::sys::preload::Level;
use crate::util::sanitize;

/// What an indicator is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Md5,
    Sha1,
    Sha256,
    Ip,
    Network,
    Domain,
    Url,
    Path,
    Name,
}

impl Kind {
    /// The word for it.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Md5 => "MD5",
            Kind::Sha1 => "SHA-1",
            Kind::Sha256 => "SHA-256",
            Kind::Ip => "IP address",
            Kind::Network => "network",
            Kind::Domain => "domain",
            Kind::Url => "URL",
            Kind::Path => "path",
            Kind::Name => "file name",
        }
    }
}

/// One thing to look for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Indicator {
    pub kind: Kind,
    pub value: String,
}

/// Where one was found.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Match {
    pub indicator: Indicator,
    /// The file and line, the process, or the connection.
    pub place: String,
    /// The text around it.
    pub what: String,
    pub level: Level,
}

/// What was looked for and found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Sweep {
    pub indicators: Vec<Indicator>,
    pub matches: Vec<Match>,
    /// What was looked at: (what, how many, what was left out and why).
    pub looked: Vec<(String, usize, String)>,
}

/// Top-level names files have, so that `report.pdf` or `run.sh` is a file and not a site.
const FILE_ENDINGS: &[&str] = &["sh", "py", "pl", "rb", "php", "jsp", "exe", "dll", "so", "elf", "bin", "ko", "txt", "log", "conf", "cfg", "ini", "json", "yaml", "yml", "xml", "csv", "pdf", "doc", "docx", "xls", "xlsx", "zip", "gz", "tgz", "xz", "tar", "rar", "7z", "jpg", "png", "gif", "html", "htm", "js", "css", "service", "timer", "socket", "rpm", "deb", "jar", "war", "class", "c", "h", "rs", "go", "md", "bak", "tmp", "pid", "lock", "key", "pem", "crt"];
/// Names every text about security has that aren't indicators.
const ORDINARY: &[&str] = &["example.com", "example.org", "example.net", "attack.mitre.org", "www.virustotal.com", "virustotal.com", "github.com", "nvd.nist.gov", "cve.org", "www.cve.org", "cisa.gov", "www.cisa.gov"];

/// The indicators in a text, each once. Lines that start with # are comments.
pub fn parse(text: &str) -> Vec<Indicator> {
    let mut out = BTreeSet::new();
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        // invisible characters, which a web page or a PDF leaves in what is copied from it, go; control
        // characters end a word, so that none is ever printed
        let line: String = line.chars().filter(|c| !matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')).collect();
        for w in line.split(|c: char| c.is_whitespace() || c.is_control() || ",;\"'<>|`()".contains(c)) {
            // what reports put into addresses so that nobody clicks them
            let w = w.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[:]", ":").replace("[://]", "://").replace("[/]", "/").replace("\\.", ".");
            let w = w.trim_matches(|c: char| "[]{}*=".contains(c)).trim_end_matches(['.', ':', '!', '?']);
            let w = ["hxxps", "hXXps", "HXXPS"].iter().fold(w.to_string(), |w, h| w.replacen(h, "https", 1));
            let w = ["hxxp", "hXXp", "HXXP"].iter().fold(w, |w, h| w.replacen(h, "http", 1));
            if let Some(i) = classify(&w) {
                out.insert(i);
            }
        }
    }
    out.into_iter().collect()
}

/// What one word is; None for ordinary words.
fn classify(w: &str) -> Option<Indicator> {
    let ind = |kind, v: &str| Some(Indicator { kind, value: v.to_string() });
    // "sha256:abcd…"
    let bare = w.rsplit_once(':').filter(|(p, _)| matches!(p.to_ascii_lowercase().as_str(), "md5" | "sha1" | "sha256" | "sha-256" | "sha-1")).map_or(w, |(_, h)| h);
    if bare.bytes().all(|b| b.is_ascii_hexdigit()) && bare.bytes().any(|b| b.is_ascii_digit()) {
        let h = bare.to_ascii_lowercase();
        // the checksum of nothing matches every empty file
        if ["d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"].contains(&h.as_str()) {
            return None;
        }
        match bare.len() {
            32 => return ind(Kind::Md5, &h),
            40 => return ind(Kind::Sha1, &h),
            64 => return ind(Kind::Sha256, &h),
            _ => {}
        }
    }
    if let Some((_, rest)) = w.split_once("://") {
        let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
        return if host.contains('.') && rest.len() > 3 { ind(Kind::Url, w) } else { None };
    }
    if let Some((a, n)) = w.split_once('/')
        && let (Ok(ip), Ok(n)) = (a.parse::<IpAddr>(), n.parse::<u8>())
    {
        // a network of everything finds everything
        return if (8..=if ip.is_ipv4() { 32 } else { 128 }).contains(&n) { ind(Kind::Network, w) } else { None };
    }
    let ip = w.parse::<IpAddr>().ok().or_else(|| w.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).and_then(|(a, _)| a.parse::<std::net::Ipv4Addr>().ok()).map(IpAddr::V4));
    if let Some(ip) = ip {
        return if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() { None } else { ind(Kind::Ip, &ip.to_string()) };
    }
    if w.starts_with('/') {
        // a directory every system has says nothing
        return if w.matches('/').count() >= 2 && w.len() > 6 && !w.ends_with('/') { ind(Kind::Path, w) } else { None };
    }
    let end = w.rsplit_once('.').map_or("", |(_, e)| e).to_ascii_lowercase();
    if !end.is_empty() && !w.starts_with('.') && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        if FILE_ENDINGS.contains(&end.as_str()) {
            return ind(Kind::Name, w);
        }
        let labels: Vec<&str> = w.split('.').collect();
        let good = labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'));
        if good && end.len() >= 2 && end.bytes().all(|b| b.is_ascii_alphabetic()) && labels[0].len() > 1 {
            let d = w.to_ascii_lowercase();
            return if ORDINARY.contains(&d.as_str()) { None } else { ind(Kind::Domain, &d) };
        }
    }
    None
}

/// Whether `ip` is in `net` ("203.0.113.0/24").
fn in_network(ip: IpAddr, net: &str) -> bool {
    let Some((a, n)) = net.split_once('/') else { return false };
    let (Ok(a), Ok(n)) = (a.parse::<IpAddr>(), n.parse::<u32>()) else { return false };
    match (ip, a) {
        (IpAddr::V4(x), IpAddr::V4(a)) if n <= 32 => n == 0 || u32::from(x) >> (32 - n) == u32::from(a) >> (32 - n),
        (IpAddr::V6(x), IpAddr::V6(a)) if n <= 128 => n == 0 || u128::from(x) >> (128 - n) == u128::from(a) >> (128 - n),
        _ => false,
    }
}

/// The addresses in a line, for comparing with networks and whole addresses (203.0.113.9 isn't in
/// 203.0.113.99).
fn addresses(l: &str) -> impl Iterator<Item = IpAddr> + '_ {
    l.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')).filter(|w| w.len() > 2 && (w.contains('.') || w.matches(':').count() > 1)).filter_map(|w| {
        let w = w.trim_matches(['.', ':']);
        w.parse().ok().or_else(|| w.split_once(':').and_then(|(a, _)| a.parse::<std::net::Ipv4Addr>().ok()).map(IpAddr::V4))
    })
}

/// Which text indicators a line holds.
fn in_line<'a>(l: &str, texts: &'a [Indicator], nets: bool) -> Vec<&'a Indicator> {
    let low = l.to_ascii_lowercase();
    let ips: Vec<IpAddr> = if nets { addresses(l).collect() } else { Vec::new() };
    let whole = |v: &str| {
        low.match_indices(v).any(|(i, _)| {
            let edge = |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
            // evil.example is in x.evil.example, not in notevil.example or evil.example.org
            edge(low[..i].chars().next_back()) && edge(low[i + v.len()..].chars().next()) && !low[i + v.len()..].strip_prefix('.').is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphanumeric()))
        })
    };
    texts
        .iter()
        .filter(|i| match i.kind {
            Kind::Ip => i.value.parse().is_ok_and(|a: IpAddr| ips.contains(&a)),
            Kind::Network => ips.iter().any(|a| in_network(*a, &i.value)),
            Kind::Domain | Kind::Name => whole(&i.value.to_ascii_lowercase()),
            Kind::Url => low.contains(&i.value.to_ascii_lowercase()),
            Kind::Path => whole(&i.value.to_ascii_lowercase()),
            _ => false,
        })
        .collect()
}

/// The directories whose files are compared: (path, depth). Where programs are put, by the system and by
/// others.
const PLACES: &[(&str, usize)] = &[
    ("/tmp", 8), ("/var/tmp", 8), ("/dev/shm", 8), ("/run/user", 5), ("/usr/local", 8), ("/opt", 6), ("/root", 6), ("/home", 7), ("/var/www", 8), ("/srv", 6), ("/usr/bin", 1), ("/usr/sbin", 1), ("/usr/libexec", 3), ("/bin", 1), ("/sbin", 1), ("/etc", 5), ("/boot", 3), ("/var/spool/cron", 3),
];
/// The largest file hashed, and how many.
const FILE_MAX: u64 = 64 << 20;
const FILES_MAX: usize = 60_000;
/// At most so many bytes are hashed altogether.
const BYTES_MAX: u64 = 24 << 30;
/// At most so many files of one directory tree are searched for text.
const TREE_MAX: usize = 20_000;
/// How much of one text file is searched: its end, where a log is newest.
const TEXT_MAX: u64 = 32 << 20;

/// Look for `list` everywhere.
pub fn sweep(ctx: &Ctx, list: Vec<Indicator>) -> Sweep {
    let mut s = Sweep::default();
    let root = &ctx.root;
    let hashes: HashMap<&str, &Indicator> = list.iter().filter(|i| matches!(i.kind, Kind::Md5 | Kind::Sha1 | Kind::Sha256)).map(|i| (i.value.as_str(), i)).collect();
    let texts: Vec<Indicator> = list.iter().filter(|i| !matches!(i.kind, Kind::Md5 | Kind::Sha1 | Kind::Sha256)).cloned().collect();
    let nets = texts.iter().any(|i| matches!(i.kind, Kind::Ip | Kind::Network));
    let found = |i: &Indicator, place: String, what: &str, level| Match { indicator: i.clone(), place: sanitize(&place), what: sanitize(&crate::util::ellipsize(what.trim(), 240)), level };
    let which: hash::Which = [Kind::Md5, Kind::Sha1, Kind::Sha256].map(|k| hashes.values().any(|i| i.kind == k));
    // this search itself, and the shell, sudo or script that started it, have the indicators on their
    // command lines
    let mut mine = vec![std::process::id() as i32];
    while let Some(p) = mine.last().and_then(|p| crate::sys::proc::stat(*p as u64)).map(|s| s.1 as i32).filter(|p| *p > 1 && !mine.contains(p) && mine.len() < 32) {
        mine.push(p);
    }

    // the programs that run: through /proc/PID/exe, so a deleted file is read as well
    if ctx.root.is_real() {
        let mut done: BTreeMap<(u64, u64), Option<hash::Sums>> = BTreeMap::new();
        let mut n = 0;
        for pid in crate::sys::proc::pids().into_iter().filter(|p| !mine.contains(p)) {
            let cmd = crate::report::process::line_without_secrets(&crate::sys::proc::command_line(pid));
            n += 1;
            for i in in_line(&cmd, &texts, nets) {
                s.matches.push(found(i, format!("process {pid}"), &cmd, Level::Alert));
            }
            if hashes.is_empty() {
                continue;
            }
            let p = format!("/proc/{pid}/exe");
            let Ok(m) = std::fs::metadata(&p) else { continue };
            let sums = done.entry((m.dev(), m.ino())).or_insert_with(|| std::fs::File::open(&p).ok().and_then(|mut f| hash::sums_of(&mut f, 1 << 30, which, |_| Ok(())).ok()));
            if let Some(h) = sums {
                for v in [&h.md5, &h.sha1, &h.sha256] {
                    if let Some(i) = hashes.get(v.as_str()) {
                        s.matches.push(found(i, format!("process {pid}"), &format!("runs {}", std::fs::read_link(&p).map(|l| l.to_string_lossy().into_owned()).unwrap_or_default()), Level::Alert));
                    }
                }
            }
        }
        s.looked.push(("running programs".into(), n, String::new()));
        if nets {
            let socks = crate::sys::net::sockets(false);
            for c in &socks {
                for i in in_line(&c.remote, &texts, true) {
                    s.matches.push(found(i, format!("connection {} {}", c.proto, c.state), &format!("{} to {} by {}", c.local, c.remote, c.process), Level::Alert));
                }
            }
            s.looked.push(("connections".into(), socks.len(), String::new()));
        }
        if !texts.is_empty() {
            // what the egress monitor and its kin have noted
            let dir = "/var/lib/ctrlpanel-net";
            for f in ctx.root.list(dir) {
                let p = format!("{dir}/{f}");
                if let Some(t) = ctx.root.read_start(&p) {
                    for i in in_line(&t, &texts, nets) {
                        s.matches.push(found(i, p.clone(), "a destination the egress monitor has seen: Network › Egress says when and by what", Level::Alert));
                    }
                }
            }
        }
    }

    // the files: names and paths, and checksums
    for i in texts.iter().filter(|i| i.kind == Kind::Path && ctx.root.exists(&i.value)) {
        s.matches.push(found(i, i.value.clone(), "this path is here", Level::Alert));
    }
    let (mut n, mut large, mut bytes) = (0usize, 0usize, 0u64);
    let mut to_hash: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // breadth first, so that a limit leaves out what lies deepest, and not one of the places
    let mut todo: std::collections::VecDeque<(String, usize)> = PLACES.iter().map(|(p, d)| (p.to_string(), *d)).collect();
    let names: HashMap<String, &Indicator> = texts.iter().filter(|i| i.kind == Kind::Name).map(|i| (i.value.to_ascii_lowercase(), i)).collect();
    let mut cut = "";
    'walk: while let Some((dir, depth)) = todo.pop_front() {
        let Ok(m) = std::fs::symlink_metadata(ctx.root.p(&dir)) else { continue };
        if !m.is_dir() || !seen.insert((m.dev(), m.ino())) || hashes.is_empty() && names.is_empty() {
            continue;
        }
        for e in std::fs::read_dir(ctx.root.p(&dir)).into_iter().flatten().flatten() {
            let Ok(m) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            let path = format!("{}/{name}", dir.trim_end_matches('/'));
            if m.is_dir() {
                if depth > 1 {
                    todo.push_back((path, depth - 1));
                }
                continue;
            }
            if !m.is_file() {
                continue;
            }
            n += 1;
            if let Some(i) = names.get(&name.to_ascii_lowercase()) {
                s.matches.push(found(i, path.clone(), "a file with this name", Level::Review));
            }
            if hashes.is_empty() || m.len() == 0 {
                continue;
            }
            if m.len() > FILE_MAX {
                large += 1;
                continue;
            }
            if to_hash.len() >= FILES_MAX || bytes + m.len() > BYTES_MAX {
                cut = "stopped at 60,000 files or 24 GiB";
                break 'walk;
            }
            bytes += m.len();
            to_hash.push(path);
        }
    }
    s.matches.extend(side_by_side(&to_hash, &|path, out| {
        if let Ok(h) = hash::open_quietly(&root.p(path)).and_then(|mut f| hash::sums_of(&mut f, FILE_MAX, which, |_| Ok(()))) {
            for v in [&h.md5, &h.sha1, &h.sha256] {
                if let Some(i) = hashes.get(v.as_str()) {
                    out.push(found(i, path.to_string(), "a file with this checksum", Level::Alert));
                }
            }
        }
    }));
    if !hashes.is_empty() || !names.is_empty() {
        let note = [if large > 0 { format!("{large} larger than {} weren't hashed", crate::util::fmt_bytes(FILE_MAX)) } else { String::new() }, cut.to_string()].into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>().join("; ");
        s.looked.push(("files".into(), n, note));
    }

    // text: configurations, start-up entries, histories, logs
    if !texts.is_empty() {
        let mut files: Vec<String> = Vec::new();
        for h in crate::sys::preload::homes(&ctx.root) {
            for name in ctx.root.list(&h).into_iter().filter(|n| n.starts_with('.')) {
                files.push(format!("{h}/{name}"));
            }
            files.extend([".ssh/config", ".ssh/known_hosts", ".local/share/fish/fish_history"].iter().map(|f| format!("{h}/{f}")));
        }
        // what matters most comes first; the last three can hold a whole software collection each
        let mut left_out = Vec::new();
        for (d, depth, most) in [("/etc", 6, usize::MAX), ("/var/spool/cron", 3, usize::MAX), ("/usr/lib/systemd/system", 2, usize::MAX), ("/tmp", 5, TREE_MAX), ("/var/tmp", 5, TREE_MAX), ("/dev/shm", 5, TREE_MAX), ("/var/log", 4, TREE_MAX), ("/var/www", 6, TREE_MAX), ("/usr/local", 5, TREE_MAX), ("/opt", 3, TREE_MAX)] {
            let mut todo = std::collections::VecDeque::from([(d.to_string(), depth)]);
            let before = files.len();
            // breadth first: what lies near the top is somebody's own, what lies deep came with something
            while let Some((dir, depth)) = todo.pop_front() {
                if files.len() - before >= most {
                    left_out.push(d);
                    break;
                }
                for name in ctx.root.list(&dir) {
                    let p = format!("{dir}/{name}");
                    let Ok(m) = std::fs::symlink_metadata(ctx.root.p(&p)) else { continue };
                    if m.is_dir() && depth > 1 {
                        todo.push_back((p, depth - 1));
                    } else if m.is_file() && m.len() > 0 {
                        files.push(p);
                    }
                }
            }
        }
        files.sort();
        files.dedup();
        let needles = Needles::of(&texts);
        let count = std::sync::atomic::AtomicUsize::new(0);
        let hits = side_by_side(&files, &|p, out| {
            let Some(b) = text_end(root, p) else { return };
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if !needles.may_be_in(&b) {
                return;
            }
            let t = String::from_utf8_lossy(&b);
            let mut in_file: BTreeMap<&Indicator, (usize, usize, String)> = BTreeMap::new();
            for (k, l) in t.lines().enumerate() {
                for i in in_line(l, &texts, nets) {
                    let e = in_file.entry(i).or_insert((k + 1, 0, l.to_string()));
                    e.1 += 1;
                }
            }
            for (i, (line, times, l)) in in_file {
                // a log names what others tried; a configuration, a history or a job is this machine's own doing
                let level = if p.starts_with("/var/log/") { Level::Review } else { Level::Alert };
                out.push(found(i, format!("{p}:{line}"), &format!("{}{l}", if times > 1 { format!("{times} lines, the first: ") } else { String::new() }), level));
            }
        });
        s.matches.extend(hits);
        let note = if left_out.is_empty() { String::new() } else { format!("; only the first {TREE_MAX} files of {}", left_out.join(" and ")) };
        s.looked.push(("configurations, start-up entries, histories, logs".into(), count.into_inner(), format!("compressed logs aren't read{note}")));
        if ctx.have("journalctl") && ctx.root.is_real() {
            let o = ctx.cmd_metadata(&["journalctl", "-q", "--no-pager", "-o", "short-iso", "-n", "500000"]);
            let mut by: BTreeMap<&Indicator, (usize, String)> = BTreeMap::new();
            for l in o.out.lines().filter(|l| needles.may_be_in(l.as_bytes())) {
                for i in in_line(l, &texts, nets) {
                    let e = by.entry(i).or_insert((0, l.to_string()));
                    e.0 += 1;
                }
            }
            for (i, (times, l)) in by {
                s.matches.push(found(i, "journal".into(), &format!("{}{l}", if times > 1 { format!("{times} entries, the first: ") } else { String::new() }), Level::Review));
            }
            s.looked.push(("journal entries".into(), o.out.lines().count(), if o.ok() { String::new() } else { o.reason() }));
        }
    }
    s.matches.sort_by(|a, b| a.level.cmp(&b.level).then(a.indicator.cmp(&b.indicator)));
    s.matches.dedup();
    s.matches.truncate(2000);
    s.indicators = list;
    s
}

/// The last [`TEXT_MAX`] bytes of a text file; None for one that can't be read and for a program, which
/// its start tells without reading the rest.
fn text_end(root: &crate::fsys::Root, p: &str) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = hash::open_quietly(&root.p(p)).ok()?;
    let len = f.metadata().ok()?.len();
    let mut b = Vec::with_capacity(len.min(TEXT_MAX) as usize + 1);
    f.by_ref().take(4096).read_to_end(&mut b).ok()?;
    if b.contains(&0) {
        return None;
    }
    if len > TEXT_MAX {
        b.clear();
        f.seek(SeekFrom::Start(len - TEXT_MAX)).ok()?;
    }
    f.take(TEXT_MAX).read_to_end(&mut b).ok()?;
    Some(b)
}

/// `work` on every item, on as many threads as the machine has processors, four at most: reading many
/// small files is waiting for the disk most of the time.
fn side_by_side(items: &[String], work: &(dyn Fn(&str, &mut Vec<Match>) + Sync)) -> Vec<Match> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let run = || {
        let mut out = Vec::new();
        while let Some(i) = items.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
            work(i, &mut out);
        }
        out
    };
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(4).min(items.len());
    if threads < 2 {
        return run();
    }
    std::thread::scope(|s| {
        let v: Vec<_> = (0..threads).map(|_| s.spawn(run)).collect();
        v.into_iter().flat_map(|t| t.join().unwrap_or_default()).collect()
    })
}

/// The indicators as bytes, for telling quickly that a file holds none of them.
struct Needles {
    /// By their first byte, in lower case.
    by: Vec<Vec<Vec<u8>>>,
    /// One of them can be written in several ways (a network, an IPv6 address): only reading the lines
    /// says.
    any: bool,
}

impl Needles {
    fn of(texts: &[Indicator]) -> Needles {
        let mut by = vec![Vec::new(); 256];
        let mut any = false;
        for i in texts {
            let v = i.value.to_ascii_lowercase().into_bytes();
            match v.first() {
                Some(b) if i.kind != Kind::Network && !(i.kind == Kind::Ip && v.contains(&b':')) => by[usize::from(*b)].push(v),
                _ => any = true,
            }
        }
        Needles { by, any }
    }

    /// Whether `hay` holds one, upper and lower case taken alike.
    fn may_be_in(&self, hay: &[u8]) -> bool {
        self.any || hay.iter().enumerate().any(|(at, b)| self.by[usize::from(b.to_ascii_lowercase())].iter().any(|n| hay.get(at..at + n.len()).is_some_and(|h| h.eq_ignore_ascii_case(n))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    fn ind(t: &str) -> Vec<(Kind, String)> {
        parse(t).into_iter().map(|i| (i.kind, i.value)).collect()
    }

    #[test]
    fn a_quick_look_misses_nothing() {
        let list = parse("203.0.113.9 Evil-Host.net /etc/x.d/job hxxp://a.b.test/x stage2.sh");
        let n = Needles::of(&list);
        assert!(!n.any);
        for l in ["ssh to 203.0.113.9 now", "x EVIL-host.NET.", "cat /etc/x.d/job", "GET HTTP://A.B.test/x", "sh STAGE2.sh"] {
            assert!(n.may_be_in(l.as_bytes()) && !in_line(l, &list, true).is_empty(), "{l}");
        }
        assert!(!n.may_be_in(b"203.0.113.8 evil host /etc/x.d") && !n.may_be_in(b""));
        // these can be written in many ways
        assert!(Needles::of(&parse("203.0.113.0/24")).may_be_in(b"") && Needles::of(&parse("2001:db8::9")).may_be_in(b""));
    }

    #[test]
    fn what_a_copied_report_brings_along_stays_out() {
        let v = parse("ev\u{200b}il-host.net and /etc/x.d/job\u{1b}[31mred\u{7}");
        let v: Vec<&str> = v.iter().map(|i| i.value.as_str()).collect();
        assert!(v.contains(&"evil-host.net") && v.contains(&"/etc/x.d/job"), "{v:?}");
        assert!(v.iter().all(|x| !x.chars().any(char::is_control)));
    }

    #[test]
    fn indicators_from_a_report_s_text() {
        let t = "The loader (sha256: 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08) connects to hxxps://cdn[.]evil-site[.]net/a.bin,\nthen to 203.0.113[.]9:4444 and 198.51.100.0/24. It writes /usr/lib/.x/run.sh and drops kworker.elf.\n# comment 192.0.2.1\nSee https://attack.mitre.org/x T1059.004, version 1.2.3, e.g. foo.";
        let i = ind(t);
        for (k, v) in [
            (Kind::Sha256, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
            (Kind::Url, "https://cdn.evil-site.net/a.bin"),
            (Kind::Ip, "203.0.113.9"),
            (Kind::Network, "198.51.100.0/24"),
            (Kind::Path, "/usr/lib/.x/run.sh"),
            (Kind::Name, "kworker.elf"),
        ] {
            assert!(i.contains(&(k, v.to_string())), "{k:?} {v} in {i:?}");
        }
        assert!(!i.iter().any(|(_, v)| v.contains("192.0.2.1") || v == "T1059.004" || v == "1.2.3" || v == "e.g"), "{i:?}");
        assert_eq!(ind("evil.example 127.0.0.1 0.0.0.0/0 /etc/ md5:d41d8cd98f00b204e9800998ecf8427e 2001:db8::1 example.com"), [(Kind::Ip, "2001:db8::1".to_string()), (Kind::Domain, "evil.example".into())]);
        for t in ["", "://", "/", ".", "..", "[.]", "a.", ".b", "-.-", "http://", "1/2", "::/0", ":::"] {
            parse(t);
        }
    }

    #[test]
    fn a_name_isn_t_found_inside_another() {
        let i = parse("evil.example 203.0.113.9 198.51.100.0/24 /opt/x/run /tmp/x/drop.sh");
        let hit = |l: &str| in_line(l, &i, true).iter().map(|i| i.value.clone()).collect::<Vec<_>>();
        assert_eq!(hit("GET http://evil.example/x"), ["evil.example"]);
        assert_eq!(hit("query x.EVIL.example."), ["evil.example"]);
        assert!(hit("notevil.example evil.example.org evil-example").is_empty());
        assert_eq!(hit("from 203.0.113.9 port 1"), ["203.0.113.9"]);
        assert_eq!(hit("dst=203.0.113.9:443"), ["203.0.113.9"]);
        assert!(hit("203.0.113.99 1203.0.113.9").is_empty());
        assert_eq!(hit("SRC=198.51.100.77"), ["198.51.100.0/24"]);
        assert!(hit("/opt/x/runner").is_empty() && hit("ExecStart=/opt/x/run --a") == ["/opt/x/run"]);
        assert!(in_network("2001:db8::5".parse().unwrap(), "2001:db8::/32") && !in_network("2001:db9::5".parse().unwrap(), "2001:db8::/32") && !in_network("10.0.0.1".parse().unwrap(), "2001:db8::/32"));
    }

    #[test]
    fn a_sweep_over_a_tree() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-sweep-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let put = |p: &str, b: &[u8]| {
            std::fs::create_dir_all(root.p(p).parent().unwrap()).unwrap();
            std::fs::write(root.p(p), b).unwrap();
        };
        put("/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
        put("/tmp/a/b/test", b"test");
        put("/etc/hosts", b"127.0.0.1 localhost\n203.0.113.9 update.example\n");
        put("/root/.bash_history", b"curl http://evil.example/x\n");
        put("/var/log/auth.log", b"Failed password from 203.0.113.9 port 1\nFailed password from 203.0.113.9 port 2\n");
        put("/var/log/bin", b"\0\x01 203.0.113.9");
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let s = sweep(&ctx, parse("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 098f6bcd4621d373cade4e832627b4f6 203.0.113.9 evil.example"));
        let _ = std::fs::remove_dir_all(&root.0);
        let m: Vec<(&str, Level)> = s.matches.iter().map(|m| (m.place.as_str(), m.level)).collect();
        assert_eq!(m.iter().filter(|(p, _)| *p == "/tmp/a/b/test").count(), 2, "by both checksums: {m:?}");
        assert!(m.contains(&("/etc/hosts:2", Level::Alert)) && m.contains(&("/root/.bash_history:1", Level::Alert)) && m.contains(&("/var/log/auth.log:1", Level::Review)), "{m:?}");
        assert!(s.matches.iter().any(|m| m.what.starts_with("2 lines, the first:")));
        assert!(!m.iter().any(|(p, _)| p.contains("/var/log/bin")));
        assert_eq!(s.indicators.len(), 4);
    }
}
