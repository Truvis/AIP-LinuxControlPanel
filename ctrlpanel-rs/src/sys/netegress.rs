// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Egress profiles: which programs connect out, to which addresses and ports, learned at every
//! network monitor sample (sys::netmon), so that a program reaching out for the first time, on a
//! port it never used, or to a peer it never had, stands out (the egress rules).
//!
//! Each sample runs `ss -tuanpH` once: every TCP and UDP socket with its state and the process
//! holding it (sock_diag; `-p` reads /proc/PID/fd, so the sampler needs to see other users'
//! processes). A connection is outbound when it is established (TCP) or connected (UDP) and its
//! local port isn't one this host listens on; loopback peers are left out. The program is
//! /proc/PID/exe ("(deleted)" kept: a running program whose file is gone), with the script for
//! an interpreter (python3 /opt/app/sync.py), and its systemd unit from /proc/PID/cgroup.
//!
//! What a minute's poll can't see: a connection that opens and closes between two samples (a
//! short HTTPS request, a DNS query over an unconnected UDP socket), and connections in other
//! network namespaces (containers with their own network). The Traffic tab and auditd's connect
//! records are the places for those.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::util::sanitize;

/// Destinations kept per program (the oldest seen go first).
const DESTS_MAX: usize = 1000;
/// Programs kept.
const PROGRAMS_MAX: usize = 500;
/// Destinations kept in all: the sampler reads and writes the profile each minute, and any user
/// can open connections (about 2 MB of JSON at this size).
const TOTAL_DESTS_MAX: usize = 20_000;
/// Interpreters whose script names the program better than the interpreter does.
/// (platform-python: RHEL 8's system Python, which dnf and the system tools run on.)
const INTERPRETERS: [&str; 15] = ["python", "platform-python", "pypy", "perl", "ruby", "node", "nodejs", "php", "bash", "sh", "dash", "zsh", "ksh", "java", "pwsh"];

/// Options of bash that are one word, also with a single "-", and no -c or -s (bash --help lists them).
const BASH_WORDS: [&str; 13] = ["norc", "posix", "rcfile", "restricted", "verbose", "version", "dump-strings", "dump-po-strings", "login", "noprofile", "noediting", "protected", "init-file"];

/// A socket as `ss -tuanpH` lists it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sock {
    /// tcp or udp.
    pub proto: String,
    /// ESTAB, LISTEN, UNCONN...
    pub state: String,
    pub local: (String, u16),
    pub peer: (String, u16),
    pub pid: Option<u32>,
    /// The process's name as ss gives it.
    pub name: String,
}

/// "1.2.3.4:443", "[2001:db8::1]:443", "127.0.0.53%lo:53", "0.0.0.0:*": the address (no
/// brackets, no scope, an IPv4-mapped IPv6 address as IPv4) and the port (0 for *).
pub fn split_addr(s: &str) -> Option<(String, u16)> {
    let (h, p) = s.rsplit_once(':')?;
    let port = if p == "*" { 0 } else { p.parse().ok()? };
    let h = h.trim_start_matches('[').trim_end_matches(']');
    let h = h.split('%').next().unwrap_or(h);
    let h = h.strip_prefix("::ffff:").filter(|v4| v4.parse::<std::net::Ipv4Addr>().is_ok()).unwrap_or(h);
    Some((h.to_string(), port))
}

/// Who holds a socket, from an `ss -p` line's users:(("NAME",pid=N,fd=M),...): the first holder's
/// name and PID.
///
/// ss prints a process's name as it is, and a process picks its own (prctl PR_SET_NAME, 15 bytes):
/// one called `x",pid=1,` would pass for PID 1 to a reader that takes the first pid= it meets. So
/// the list is only read from its start when every entry in it is well formed up to the last
/// `",pid=N,fd=M)`, which no name can come after. Otherwise that last one is taken: whatever the
/// name before it holds, ss wrote it.
pub fn holder(line: &str) -> Option<(String, u32)> {
    let list = &line[line.find("users:((\"")? + 8..];
    const PID: &str = "\",pid=";
    // `",pid=N,fd=M)` at the start of `s`: the PID, and how long it is
    let entry = |s: &str| -> Option<(u32, usize)> {
        let r = s.strip_prefix(PID)?;
        let (pid, r) = r.split_once(",fd=")?;
        let (fd, r) = r.split_once(')')?;
        fd.parse::<u32>().ok()?;
        Some((pid.parse().ok()?, s.len() - r.len()))
    };
    // with -e the socket's cgroup comes after the list, and its path is a user's to choose too: it
    // ends there. Looked for after a whole entry, where no name has room left for the word
    let whole = list.match_indices(PID).find_map(|(i, _)| entry(&list[i..]).map(|(_, n)| i + n))?;
    let list = &list[..list[whole..].find(" cgroup:").map_or(list.len(), |i| whole + i)];
    let (last, pid) = list.match_indices(PID).filter_map(|(i, _)| entry(&list[i..]).map(|(p, _)| (i, p))).last()?;
    let mut first: Option<(String, u32)> = None;
    let mut at = 0;
    while list[at..].starts_with('"') {
        let Some(q) = list[at + 1..].find('"').map(|i| at + 1 + i) else { break };
        let Some((p, n)) = entry(&list[q..]) else { break };
        let holder = first.get_or_insert_with(|| (list[at + 1..q].to_string(), p));
        if q == last {
            return Some(holder.clone());
        }
        let Some(next) = list[q + n..].strip_prefix(",(") else { break };
        at = list.len() - next.len();
    }
    let name = list[..last].rfind("(\"").map_or(1, |i| i + 2);
    Some((list.get(name..last).unwrap_or("").to_string(), pid))
}

/// Parse `ss -tuanpH`: Netid, State, Recv-Q, Send-Q, Local, Peer, then the process.
pub fn parse_ss(text: &str) -> Vec<Sock> {
    text.lines()
        .filter_map(|line| {
            let t: Vec<&str> = line.split_whitespace().collect();
            if t.len() < 6 || !matches!(t[0], "tcp" | "udp") {
                return None;
            }
            let mut s = Sock { proto: t[0].into(), state: t[1].into(), local: split_addr(t[4])?, peer: split_addr(t[5])?, ..Default::default() };
            if let Some((name, pid)) = holder(line) {
                (s.name, s.pid) = (name, Some(pid));
            }
            Some(s)
        })
        .collect()
}

/// Whether an address is this host's own loopback, or none at all.
fn local_only(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(a) => a.is_loopback() || a.is_unspecified(),
        Err(_) => true,
    }
}

/// A connection out of this host.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Out {
    pub proto: String,
    pub ip: String,
    pub port: u16,
    pub pid: u32,
}

impl Out {
    /// "tcp 93.184.216.34:443" (IPv6 in brackets).
    pub fn dest(&self) -> String {
        if self.ip.contains(':') { format!("{} [{}]:{}", self.proto, self.ip, self.port) } else { format!("{} {}:{}", self.proto, self.ip, self.port) }
    }
    /// "tcp/443".
    pub fn port_key(&self) -> String {
        format!("{}/{}", self.proto, self.port)
    }
}

/// The outbound connections among `socks`: TCP established, UDP connected, whose local port
/// this host doesn't listen on, to a peer that isn't loopback; and how many established ones had
/// no process to name (another user's, where ss couldn't see it).
pub fn outbound(socks: &[Sock]) -> (Vec<Out>, usize) {
    // ports served here: TCP listening, UDP bound without a peer
    let served: BTreeSet<(String, u16)> = socks.iter().filter(|s| s.state == "LISTEN" || (s.proto == "udp" && s.state == "UNCONN" && s.peer.1 == 0)).map(|s| (s.proto.clone(), s.local.1)).collect();
    let mut out = Vec::new();
    let mut unnamed = 0;
    for s in socks.iter().filter(|s| s.state == "ESTAB") {
        if served.contains(&(s.proto.clone(), s.local.1)) || local_only(&s.peer.0) || s.peer.1 == 0 {
            continue;
        }
        match s.pid {
            Some(pid) => out.push(Out { proto: s.proto.clone(), ip: s.peer.0.clone(), port: s.peer.1, pid }),
            None => unnamed += 1,
        }
    }
    out.sort();
    out.dedup();
    (out, unnamed)
}

/// A process as the profile names it: its program, and its systemd unit.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Who {
    pub program: String,
    pub unit: String,
    /// The name versions up to 0.6.6 gave it, "" for the same one: a profile can have it under that.
    pub was: String,
}

/// What stood behind an interpreter's name up to 0.6.6.
fn ran(args: &[String]) -> String {
    let mut it = args.iter().filter(|a| !a.is_empty());
    while let Some(a) = it.next() {
        match a.as_str() {
            "-m" | "-jar" => return it.next().map_or(String::new(), |m| format!(" {a} {m}")),
            "-c" | "-e" => return format!(" {a}"),
            _ if !a.starts_with('-') => return format!(" {a}"),
            _ => {}
        }
    }
    String::new()
}

/// What stands in an interpreter's arguments after an option.
#[derive(Clone, Copy, PartialEq)]
enum Takes {
    /// The program itself, as text. It can hold a password: that it is one is said, and no more.
    Code,
    /// The program, by a name: a module, an archive, a file.
    Name,
    /// Something else.
    Value,
    /// Nothing.
    No,
}

/// What an option of an interpreter takes, and that itself where it is in the same word ("-mhttp.server",
/// "--eval=TEXT"). Letters can stand together behind one "-" ("-Ic", "-lane"), but not for java, node
/// and pwsh. By python(1), perlrun(1), ruby(1), php(1), java(1), nodejs.org/api/cli.html and about_Pwsh.
fn takes<'a>(base: &str, word: &'a str) -> (Takes, Option<&'a str>) {
    use Takes::{Code, Name, No, Value};
    let is = |i: &str| base.starts_with(i);
    if is("pwsh") {
        // the start of a name will do from so many letters on, in any case; those not here take nothing
        // (CommandLineParameterParser.cs: "-i" is -Interactive, "-s" -ServerMode)
        let w = word.trim_start_matches('-').to_ascii_lowercase();
        let names = [
            ("command", 1, Code), ("commandwithargs", 15, Code), ("cwa", 3, Code), ("encodedcommand", 1, Code), ("ec", 2, Code), ("file", 1, Name),
            ("configurationfile", 17, Value), ("configurationname", 6, Value), ("custompipename", 3, Value), ("encodedarguments", 8, Value), ("ea", 2, Value), ("executionpolicy", 2, Value), ("ep", 2, Value),
            ("inputformat", 3, Value), ("if", 2, Value), ("outputformat", 1, Value), ("of", 2, Value), ("settingsfile", 8, Value), ("windowstyle", 1, Value), ("workingdirectory", 2, Value), ("wd", 2, Value),
        ];
        return (names.iter().find(|(n, least, _)| w.len() >= *least && n.starts_with(&w)).map_or(No, |n| n.2), None);
    }
    if is("java") || is("node") || word.starts_with("--") {
        let (name, value) = word.split_once('=').map_or((word, None), |(n, v)| (n, Some(v)));
        let kind = match name {
            "-m" | "--module" if is("java") => Name,
            "-cp" | "-classpath" | "--class-path" | "-p" | "--module-path" | "--upgrade-module-path" | "--add-modules" | "--add-exports" | "--add-opens" | "--add-reads" | "--limit-modules" | "--patch-module" | "--enable-native-access" | "--source" if is("java") => Value,
            "-e" | "--eval" | "-p" | "--print" | "-pe" if is("node") => Code,
            "-r" | "--require" | "--import" | "--loader" | "--experimental-loader" | "-C" | "--conditions" | "--env-file" | "--env-file-if-exists" | "--input-type" | "--inspect-port" | "--debug-port" | "--watch-path" | "--unhandled-rejections" | "--dns-result-order" | "--disable-warning" | "--max-http-header-size" | "--openssl-config" | "--title" | "--redirect-warnings" | "--tls-cipher-list" | "--tls-keylog" | "--disable-proto" | "--icu-data-dir" | "--diagnostic-dir" | "--report-dir" | "--report-directory" | "--report-filename" | "--report-signal" | "--secure-heap" | "--secure-heap-min" | "--trace-event-categories" | "--trace-event-file-pattern" | "--experimental-default-type" | "--v8-pool-size" | "--network-family-autoselection-attempt-timeout" | "--test-concurrency" | "--test-name-pattern" | "--test-reporter" | "--test-reporter-destination" | "--test-shard" | "--test-timeout" if is("node") => Value,
            "--run" | "--process-code" | "--process-begin" | "--process-end" if is("php") => Code,
            "--file" | "--process-file" if is("php") => Name,
            "--define" | "--php-ini" | "--zend-extension" | "--server" | "--docroot" if is("php") => Value,
            "--encoding" | "--external-encoding" | "--internal-encoding" | "--enable" | "--disable" | "--parser" | "--dump" | "--backtrace-limit" | "--crash-report" if is("ruby") => Value,
            "--check-hash-based-pycs" | "--jit" if python(base) => Value,
            _ => No,
        };
        return (kind, value);
    }
    // letters for each kind, and those that take what is left of the word, or do without
    let (code, name, value, rest) = match () {
        () if is("perl") => ("eE", "", "IMm", "ixFCDdV"),
        () if is("ruby") => ("e", "", "IrCEX", "FWix"),
        () if is("php") => ("rBRE", "fF", "cdzSt", ""),
        () => ("c", "m", "WX", ""), // python
    };
    let mut letters = word.char_indices().skip(1);
    while let Some((n, c)) = letters.next() {
        // others can follow the one letter or the level of these ("ruby -Kue", "-W0e"), and perl's -d without a module
        match (c, word[n + c.len_utf8()..].chars().next()) {
            ('K', _) if is("ruby") => {
                letters.next();
                continue;
            }
            ('W', next) if is("ruby") && next != Some(':') => continue,
            ('d', next) if is("perl") && !matches!(next, Some(':' | '=')) => continue,
            _ => {}
        }
        let kind = if code.contains(c) { Code } else if name.contains(c) { Name } else if value.contains(c) { Value } else if rest.contains(c) { No } else { continue };
        return (kind, Some(&word[n + c.len_utf8()..]).filter(|v| kind != No && !v.is_empty()));
    }
    (No, None)
}

fn python(base: &str) -> bool {
    base.starts_with("py") || base.starts_with("platform-py")
}

/// python3, python3.11, python3.6m (an ABI suffix), perl5.36.0, php8.2
fn interpreter(base: &str) -> bool {
    INTERPRETERS.iter().any(|i| base.strip_prefix(i).is_some_and(|v| v.trim_end_matches('m').chars().all(|c| c.is_ascii_digit() || c == '.')))
}

fn shell(base: &str) -> bool {
    matches!(base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'), "bash" | "sh" | "dash" | "zsh" | "ksh")
}

/// How a program given as text is shown.
fn as_text(base: &str) -> &'static str {
    if python(base) || base.starts_with("pwsh") || shell(base) { " -c" } else if base.starts_with("php") { " -r" } else { " -e" }
}

/// Whether a word behind options that should be a script's name can only be a program's text: one of them
/// isn't known here. Better one odd file name less than a password in the list.
fn is_text(word: &str) -> bool {
    word.contains('\n') || word.contains(char::is_whitespace) && word.contains([';', '=', '(', '$', '<', '>', '|', '&', '"', '\'', '`', '{', '#'])
}

/// What an interpreter runs, by its arguments, to stand behind its own name: " /srv/a.py", " -m
/// http.server", " -c" for a program given as text; "" when that comes from standard input or isn't there.
fn runs(base: &str, args: &[String]) -> String {
    let mut it = args.iter();
    let (mut jar, mut options) = ("", false);
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "" | "-") || a == "--" && base.starts_with("php") {
            break;
        }
        if !a.starts_with('-') {
            return if options && is_text(a) { as_text(base).into() } else { format!("{jar} {a}") };
        }
        options = true;
        // the archive comes after all options, also after this one ("java -jar -Dkey=SECRET app.jar")
        if a == "-jar" && base.starts_with("java") {
            jar = " -jar";
            continue;
        }
        let (what, here) = takes(base, a);
        let named = |v: &str| match a.as_str() {
            _ if base.starts_with("php") || base.starts_with("pwsh") => format!(" {v}"),
            _ => format!(" -m {v}"),
        };
        match what {
            Takes::Code => return as_text(base).into(),
            Takes::Name => return here.or_else(|| it.next().map(String::as_str)).map(named).unwrap_or_default(),
            Takes::Value if here.is_none() => {
                it.next();
            }
            Takes::Value | Takes::No => {}
        }
    }
    String::new()
}

/// The same for a shell, by bash(1) and dash(1). Its options can stand together ("bash -es ARG"): -c
/// and a text, -s for standard input. A lone "-" ends them, and "+x" takes one back: the script can still
/// follow. But "+c" is -c.
fn shell_runs(base: &str, args: &[String]) -> String {
    let mut it = args.iter();
    let mut options = false;
    while let Some(a) = it.next() {
        if a.is_empty() {
            break;
        }
        let Some(set) = a.strip_prefix(['-', '+']) else { return if options && is_text(a) { " -c".into() } else { format!(" {a}") } };
        options = true;
        if set.starts_with('-') || BASH_WORDS.contains(&set) {
            // two of them name a file
            if matches!(set.trim_start_matches('-'), "rcfile" | "init-file") {
                it.next();
            }
            continue;
        }
        if set.contains('c') {
            return " -c".into();
        }
        if a.starts_with('-') && set.contains('s') {
            break;
        }
        // -o and bash's -O come with the name of an option, each its own; zsh and ksh read it from the same word
        // if there is more of it
        let names = if base.starts_with("bash") { set.matches(['o', 'O']).count() } else if base.starts_with(['z', 'k']) { usize::from(set.ends_with('o')) } else { set.matches('o').count() };
        for _ in 0..names {
            it.next();
        }
    }
    String::new()
}

/// Name the process `pid` from `proc` (/proc): the executable (with the script for an
/// interpreter) and the unit; None when it is gone or can't be read. An interpreter that reads its
/// program from standard input has no script: what follows in its command line is for that program.
pub fn identify(proc: &Path, pid: u32) -> Option<Who> {
    let d = proc.join(pid.to_string());
    let exe = std::fs::read_link(d.join("exe")).ok()?.to_string_lossy().into_owned();
    let (mut program, mut was) = (exe.clone(), exe.clone());
    let base = exe.rsplit('/').next().unwrap_or("").trim_end_matches(" (deleted)");
    if interpreter(base) {
        let (raw, _) = crate::sys::proc::strings(d.join("cmdline"), crate::sys::proc::ARGS_MAX).unwrap_or_default();
        // (it can end between the two: then its script isn't known, and "python3" alone would be another program)
        if raw.is_empty() && std::fs::read_link(d.join("exe")).is_err() {
            return None;
        }
        let args: Vec<String> = raw[..raw.iter().rposition(|b| *b != 0).map_or(0, |n| n + 1)].split(|b| *b == 0).skip(1).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        was += &ran(&args);
        // each part whole, or without its middle: that a file was deleted stands at the end
        program = short(&program) + &short(&if shell(base) { shell_runs(base, &args) } else { runs(base, &args) });
    }
    // not the innermost: whoever can make cgroups could take another service's name, and what is allowed for it
    let cgroup = crate::sys::proc::text(d.join("cgroup")).unwrap_or_default();
    let mut unit = crate::sys::who::unit_of(&cgroup);
    if unit.is_empty() {
        // a container that uses this machine's network: nothing else in a profile says so. Not the one that
        // everything here is in
        let container = |pid: &str| crate::sys::who::container_text(&crate::sys::proc::text(proc.join(pid).join("cgroup")).unwrap_or_default());
        unit = container(&pid.to_string()).filter(|c| container("1").as_ref() != Some(c)).map(|c| sanitize(&c)).unwrap_or_default();
    }
    let was: String = sanitize(&was).chars().take(200).collect();
    let program = if interpreter(base) { program } else { short(&program) };
    Some(Who { was: if was == program { String::new() } else { was }, program, unit })
}

/// A long path without its middle: its end has the file's name, and that it was deleted.
fn short(s: &str) -> String {
    let c: Vec<char> = sanitize(s).chars().collect();
    if c.len() <= 200 { c.into_iter().collect() } else { c[..99].iter().chain(&['\u{2026}']).chain(&c[c.len() - 100..]).collect() }
}

/// When something was seen, and how many samples it was seen in.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    pub first: i64,
    pub last: i64,
    pub n: u32,
}

impl Seen {
    fn mark(&mut self, now: i64) {
        if self.first == 0 {
            self.first = now;
        }
        self.last = now;
        self.n = self.n.saturating_add(1);
    }
}

/// One program's profile.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Prog {
    pub seen: Seen,
    /// Its systemd unit, as last seen.
    pub unit: String,
    /// "tcp 93.184.216.34:443" to when.
    pub dests: BTreeMap<String, Seen>,
    /// "tcp/443" to when.
    pub ports: BTreeMap<String, Seen>,
    /// Connections out in the last sample.
    pub now: u32,
}

/// Every program's profile, and since when they have been learned.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Egress {
    /// The first sample that recorded egress.
    pub started: i64,
    /// The last sample.
    pub t: i64,
    /// Established connections out that had no process to name, in the last sample.
    pub unnamed: u32,
    /// Since when programs have the names that [`identify`] gives them now; 0 in a profile of 0.6.6.
    #[serde(default)]
    pub named: i64,
    pub programs: BTreeMap<String, Prog>,
}

/// What a sample saw for the first time.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub enum What {
    /// A program that never connected out.
    Program,
    /// A known program on a port it never used.
    Port,
    /// A known program to a peer it never had.
    Dest,
}

/// Something new, with what is needed to judge it against a rule's learning time.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct New {
    pub what: What,
    pub program: String,
    pub unit: String,
    /// The connection: "tcp 1.2.3.4:4444".
    pub dest: String,
    /// When the program was first seen connecting out (now for a new program).
    pub program_first: i64,
}

/// Names that 0.6.6 gave can be a program's text, which can hold a password: they become what [`identify`]
/// calls it now. Not the names it gives now itself (`conns`), and not what can only be a script's path or an
/// option's value ("memory_limit=1G"): a program that was called that may come back later.
fn forget_code(e: &mut Egress, conns: &[(Who, Out)]) {
    for (name, p) in std::mem::take(&mut e.programs) {
        let exe = name.split(' ').next().unwrap_or("");
        let base = exe.rsplit('/').next().unwrap_or("");
        let gone = if name[exe.len()..].starts_with(" (deleted)") { " (deleted)" } else { "" };
        let rest = name[exe.len() + gone.len()..].trim_start();
        let text = rest.contains(|c| ";'\"()$<>|&`".contains(c)) || rest.contains(char::is_whitespace) && !rest.starts_with('/');
        let code = interpreter(base) && (rest.starts_with("-jar -") || text && !rest.starts_with("-m ") && !rest.starts_with("-jar ")) && conns.iter().all(|(w, _)| w.program != name);
        let name = if code { format!("{exe}{gone}{}", as_text(base)) } else { name };
        match e.programs.get_mut(&name) {
            None => {
                e.programs.insert(name, p);
            }
            Some(q) => {
                (q.seen.first, q.seen.last) = (q.seen.first.min(p.seen.first), q.seen.last.max(p.seen.last));
                for (k, s) in p.dests {
                    q.dests.entry(k).or_insert(s);
                }
                for (k, s) in p.ports {
                    q.ports.entry(k).or_insert(s);
                }
            }
        }
    }
}

/// Fold one sample's connections into the profile; return what was new before this sample.
/// The profile's first sample is its baseline: nothing in it is new.
pub fn observe(e: &mut Egress, conns: &[(Who, Out)], unnamed: usize, now: i64) -> Vec<New> {
    let baseline = e.started == 0;
    if baseline {
        e.started = now;
    }
    // learned since a time that hasn't come (the clock was ahead then, and is set back): since now,
    // or the rules would wait for that time and then for their days of learning
    e.started = e.started.min(now);
    e.t = now;
    e.unnamed = unnamed as u32;
    let older = e.named == 0 && !baseline;
    if e.named == 0 {
        e.named = now;
    }
    // What was learned under an older name goes on under the new one: nothing about the program is new. Copied,
    // as that name can stand for several; and only from before the change, as a program that is named that
    // way now is another one
    for (who, _) in conns {
        if !who.was.is_empty() && !e.programs.contains_key(&who.program) && let Some(p) = e.programs.get(&who.was).filter(|p| p.seen.last < e.named).cloned() {
            e.programs.insert(who.program.clone(), p);
        }
    }
    if older {
        forget_code(e, conns);
    }
    for p in e.programs.values_mut() {
        p.now = 0;
        p.seen.first = p.seen.first.min(now);
    }
    let mut news = Vec::new();
    // programs first seen in this sample: one Program item each, nothing more
    let mut fresh: BTreeSet<String> = BTreeSet::new();
    for (who, o) in conns {
        let (dest, port) = (o.dest(), o.port_key());
        let known = e.programs.contains_key(&who.program) && !fresh.contains(&who.program);
        let p = e.programs.entry(who.program.clone()).or_default();
        if !known {
            if fresh.insert(who.program.clone()) {
                news.push(New { what: What::Program, program: who.program.clone(), unit: who.unit.clone(), dest: dest.clone(), program_first: now });
            }
        } else {
            if !p.ports.contains_key(&port) {
                news.push(New { what: What::Port, program: who.program.clone(), unit: who.unit.clone(), dest: dest.clone(), program_first: p.seen.first });
            }
            if !p.dests.contains_key(&dest) {
                news.push(New { what: What::Dest, program: who.program.clone(), unit: who.unit.clone(), dest: dest.clone(), program_first: p.seen.first });
            }
        }
        if p.seen.last != now {
            p.seen.mark(now);
        }
        p.unit = who.unit.clone();
        p.now += 1;
        let d = p.dests.entry(dest).or_default();
        if d.last != now {
            d.mark(now);
        }
        let q = p.ports.entry(port).or_default();
        if q.last != now {
            q.mark(now);
        }
        if p.dests.len() > DESTS_MAX {
            let oldest: Vec<String> = {
                let mut v: Vec<(&String, i64)> = p.dests.iter().map(|(k, s)| (k, s.last)).collect();
                v.sort_by_key(|x| x.1);
                v.iter().take(p.dests.len() - DESTS_MAX).map(|x| x.0.clone()).collect()
            };
            for k in oldest {
                p.dests.remove(&k);
            }
        }
    }
    if baseline {
        news.clear();
    }
    if e.programs.len() > PROGRAMS_MAX {
        let mut v: Vec<(String, i64)> = e.programs.iter().map(|(k, p)| (k.clone(), p.seen.last)).collect();
        v.sort_by_key(|x| x.1);
        for (k, _) in v.into_iter().take(e.programs.len() - PROGRAMS_MAX) {
            e.programs.remove(&k);
        }
    }
    let total: usize = e.programs.values().map(|p| p.dests.len()).sum();
    if total > TOTAL_DESTS_MAX {
        // the destinations seen longest ago go, whoever's they are
        let mut all: Vec<(i64, String, String)> = e.programs.iter().flat_map(|(k, p)| p.dests.iter().map(move |(d, s)| (s.last, k.clone(), d.clone()))).collect();
        all.sort();
        for (_, k, d) in all.into_iter().take(total - TOTAL_DESTS_MAX) {
            if let Some(p) = e.programs.get_mut(&k) {
                p.dests.remove(&d);
            }
        }
        e.programs.retain(|_, p| !p.dests.is_empty());
    }
    news
}

/// Forget what hasn't been seen for `days`: a destination back after that is new again.
pub fn prune(e: &mut Egress, now: i64, days: u32) {
    let cut = now - i64::from(days) * 86_400;
    for p in e.programs.values_mut() {
        p.dests.retain(|_, s| s.last > cut);
        p.ports.retain(|_, s| s.last > cut);
    }
    e.programs.retain(|_, p| !p.dests.is_empty());
}

/// Whether `pattern` (a rule's PROGRAM: `*`, a full program, its file name, or its unit)
/// names `program` running in `unit`. A user's unit goes by its own name too: a rule can only alert, and one
/// that is silent would be worse than one that also speaks of a user's unit of that name.
pub fn matches(pattern: &str, program: &str, unit: &str) -> bool {
    if pattern == unit {
        return true;
    }
    let unit = unit.split(" (user ").next().unwrap_or(unit);
    if pattern == "*" || pattern == program || pattern == unit {
        return true;
    }
    // a container by its ID, whole or not, also in the name of its scope, which was its unit up to 0.6.6
    if let Some(id) = unit.split(' ').nth(1).filter(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        && pattern.contains(id)
    {
        return true;
    }
    let exe = program.split(' ').next().unwrap_or("");
    let base = exe.rsplit('/').next().unwrap_or("").trim_end_matches(" (deleted)");
    pattern == exe || pattern == base || unit.strip_suffix(".service") == Some(pattern)
}

/// The profile kept between samples.
pub fn load(data: &Path) -> Egress {
    std::fs::read_to_string(data.join("egress.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// One sample's connections out, named: (who, connection) pairs, and how many couldn't be named.
pub fn capture(ss_text: &str, proc: &Path) -> (Vec<(Who, Out)>, usize) {
    let (outs, mut unnamed) = outbound(&parse_ss(ss_text));
    let mut v = Vec::new();
    for o in outs {
        match identify(proc, o.pid) {
            Some(w) => v.push((w, o)),
            None => unnamed += 1,
        }
    }
    (v, unnamed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: &str = "tcp   LISTEN 0      4096   0.0.0.0:22        0.0.0.0:*     users:((\"sshd\",pid=10,fd=3))
tcp   LISTEN 0      511    [::]:80           [::]:*        users:((\"nginx\",pid=20,fd=6))
tcp   ESTAB  0      0      192.0.2.2:22      198.51.100.7:51234 users:((\"sshd\",pid=11,fd=4))
tcp   ESTAB  0      0      [::ffff:192.0.2.2]:80 [::ffff:203.0.113.9]:40000 users:((\"nginx\",pid=21,fd=9))
tcp   ESTAB  0      0      192.0.2.2:50974   160.79.104.10:443 users:((\"curl\",pid=30,fd=5))
tcp   ESTAB  0      0      192.0.2.2:50975   160.79.104.10:443 users:((\"curl\",pid=30,fd=6))
tcp   ESTAB  0      0      192.0.2.2:41000   203.0.113.50:4444 users:((\"nginx\",pid=21,fd=12))
tcp   ESTAB  0      0      [2001:db8::2]:41001 [2001:db8::9]:443
tcp   ESTAB  0      0      127.0.0.1:5432    127.0.0.1:41002 users:((\"postgres\",pid=40,fd=7))
tcp   ESTAB  0      0      127.0.0.1:41002   127.0.0.1:5432 users:((\"app\",pid=41,fd=3))
udp   UNCONN 0      0      127.0.0.53%lo:53  0.0.0.0:*     users:((\"systemd-resolve\",pid=50,fd=13))
udp   ESTAB  0      0      192.0.2.2:38000   192.0.2.1:123 users:((\"chronyd\",pid=60,fd=5))
tcp   SYN-SENT 0    1      192.0.2.2:41003   203.0.113.60:22 users:((\"ssh\",pid=70,fd=3))
";

    #[test]
    fn outbound_is_established_not_served_not_loopback() {
        let socks = parse_ss(SS);
        assert_eq!(socks.len(), 13);
        assert_eq!(socks[3].local, ("192.0.2.2".to_string(), 80));
        assert_eq!(socks[10].local, ("127.0.0.53".to_string(), 53));
        let (out, unnamed) = outbound(&socks);
        let d: Vec<String> = out.iter().map(|o| format!("{} {}", o.pid, o.dest())).collect();
        // sshd's and nginx's served connections, loopback, the SYN-SENT left out; curl's two to the
        // same place are one
        assert_eq!(d, vec!["30 tcp 160.79.104.10:443", "21 tcp 203.0.113.50:4444", "60 udp 192.0.2.1:123"]);
        assert_eq!(unnamed, 1);
        assert_eq!(split_addr("[2001:db8::9]:443"), Some(("2001:db8::9".into(), 443)));
        assert_eq!(split_addr("[fe80::1%eth0]:546"), Some(("fe80::1".into(), 546)));
        assert_eq!(split_addr("nonsense"), None);
        // an IPv4-mapped IPv6 peer is the IPv4 address: one destination, whichever socket
        assert_eq!(split_addr("[::ffff:203.0.113.9]:14433"), Some(("203.0.113.9".into(), 14433)));
        assert_eq!(split_addr("[::ffff:zz]:1"), Some(("::ffff:zz".into(), 1)));
    }

    /// The PID is the one ss wrote, whatever a process calls itself; a socket several processes
    /// hold is its first holder's.
    #[test]
    fn holders_of_a_socket() {
        let h = |users: &str| holder(&format!("tcp ESTAB 0 0 10.0.0.2:50974 203.0.113.9:443 {users}"));
        let some = |n: &str, p: u32| Some((n.to_string(), p));
        assert_eq!(h(r#"users:(("curl",pid=30,fd=5))"#), some("curl", 30));
        assert_eq!(h(r#"users:(("sshd",pid=11,fd=4),("systemd",pid=1,fd=50))"#), some("sshd", 11));
        assert_eq!(h(r#"users:(("nginx",pid=22,fd=6),("nginx",pid=21,fd=6),("nginx",pid=20,fd=6)) timer:(keepalive,22sec,0) ino:9 sk:3 cgroup:/system.slice/nginx.service <->"#), some("nginx", 22));
        assert_eq!(h(r#"users:(("tmux: server",pid=7,fd=6))"#), some("tmux: server", 7));
        // names of 15 bytes at most (PR_SET_NAME) that look like the text around them
        for name in [r#"x",pid=1,"#, r#"",pid=1,fd=3"#, r#"",pid=1,fd=3)) "#, r#"",pid=1,fd=3),("#, r#"",pid=1),(""#, r#"",pid=1 cgroup:"#, " cgroup:x", r#"a"b"#, r#"("#, r#"""#, "", "users:((", "é),(\""] {
            assert!(name.len() <= 15, "{name}");
            for (users, pid) in [
                (format!(r#"users:(("{name}",pid=999,fd=5))"#), 999),
                (format!(r#"users:(("{name}",pid=999,fd=5)) uid:33 ino:5 sk:6 cgroup:/user.slice/{name} <->"#), 999),
                (format!(r#"users:(("{name}",pid=999,fd=5)) ino:5 sk:6 cgroup:/x",pid=1,fd=3)) cgroup:/y",pid=1,fd=3)) <->"#), 999),
            ] {
                assert_eq!(h(&users).map(|x| x.1), Some(pid), "{users}");
            }
            // sharing the socket with another process: one of the two, never PID 1
            for users in [format!(r#"users:(("{name}",pid=999,fd=5),("curl",pid=30,fd=5))"#), format!(r#"users:(("curl",pid=30,fd=5),("{name}",pid=999,fd=5))"#)] {
                assert!(matches!(h(&users), Some((_, 30 | 999))), "{users}: {:?}", h(&users));
            }
        }
        assert_eq!(h(r#"users:(("a"b",pid=999,fd=5))"#), some("a\"b", 999));
        for none in ["", "users:((", "users:((\"x", "users:((\"x\",pid=y,fd=1))", "users:((\"x\",pid=1"] {
            assert_eq!(h(none), None, "{none}");
        }
    }

    #[test]
    fn programs_are_named_by_exe_script_and_unit() {
        let root = std::env::temp_dir().join(format!("ctrlpanel-egress-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let mk = |pid: u32, exe: &str, cmd: &[&str], cg: &str| {
            let d = root.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
            std::fs::write(d.join("cmdline"), cmd.iter().map(|c| format!("{c}\0")).collect::<String>()).unwrap();
            std::fs::write(d.join("cgroup"), cg).unwrap();
        };
        mk(1, "/usr/sbin/nginx", &["nginx: worker process"], "0::/system.slice/nginx.service\n");
        mk(2, "/usr/bin/python3.11", &["/usr/bin/python3", "-u", "/opt/app/sync.py", "--fast"], "0::/system.slice/sync.service\n");
        mk(3, "/usr/bin/python3", &["python3", "-m", "http.server"], "0::/user.slice/user-1000.slice/session-3.scope\n");
        mk(4, "/tmp/.x/kworker (deleted)", &["[kworker/0:1]"], "0::/\n");
        mk(5, "/usr/bin/bash", &["bash", "-c", "curl ..."], "0::/system.slice/cron.service\n");
        mk(6, "/usr/libexec/platform-python3.6", &["/usr/libexec/platform-python", "/usr/bin/dnf", "makecache"], "0::/system.slice/dnf-makecache.service\n");
        mk(7, "/usr/bin/python3.6m", &["python3", "/srv/a.py"], "0::/\n");
        mk(8, "/usr/bin/pythonista", &["pythonista", "/srv/a.py"], "0::/\n");
        let w = |p| identify(&root, p).unwrap();
        // a program from standard input is no file, and what follows isn't either; -s says that to a shell
        // alone, to which "-" is only the end of the options (bash(1), dash(1))
        for (n, (exe, cmd, want)) in [
            ("/usr/bin/python3", &["python3", "-", "fe80::1", "/etc/passwd"][..], ""),
            ("/usr/bin/python3", &["python3", "-u", "-", "10.0.0.1"], ""),
            ("/usr/bin/python3", &["python3", "-s", "/srv/a.py", "-"], " /srv/a.py"),
            ("/usr/bin/python3", &["python3", "-c", "import os", "-"], " -c"),
            ("/usr/bin/python3", &["python3", "-m", "http.server", "-"], " -m http.server"),
            ("/usr/bin/python3", &["python3"], ""),
            ("/usr/bin/perl", &["perl", "-", "x"], ""),
            ("/usr/bin/perl", &["perl", "-e", "print 1", "x"], " -e"),
            ("/usr/bin/node", &["node", "-", "x.js"], ""),
            ("/usr/lib/jvm/bin/java", &["java", "-jar", "/srv/app.jar", "-"], " -jar /srv/app.jar"),
            ("/usr/bin/bash", &["bash", "-s", "10.0.0.1", "/x"], ""),
            ("/usr/bin/dash", &["sh", "-es", "10.0.0.1"], ""),
            ("/usr/bin/bash", &["bash", "-s"], ""),
            ("/usr/bin/bash", &["bash", "-", "/srv/run.sh", "x"], " /srv/run.sh"),
            ("/usr/bin/bash", &["-bash"], ""),
            ("/usr/bin/bash", &["bash", "-e", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "--norc", "-eo", "pipefail", "/srv/run.sh", "-s"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-norc", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-posix", "-noprofile", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-norc", "-c", "date"], " -c"),
            ("/usr/bin/ksh93", &["ksh", "-e", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-lc", "curl -u me:secret ..."], " -c"),
            ("/usr/bin/bash", &["bash", "+x", "+o", "history", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "--rcfile", "/etc/rc", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "+c", "echo SECRET"], " -c"),
            ("/usr/bin/dash", &["sh", "+ec", "echo SECRET"], " -c"),
            ("/usr/bin/bash", &["bash", "-oe", "pipefail", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-oO", "pipefail", "extglob", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-login", "-noprofile", "-noediting", "/srv/run.sh"], " /srv/run.sh"),
            ("/usr/bin/bash", &["bash", "-init-file", "/x", "-c", "SECRET"], " -c"),
            ("/usr/bin/zsh", &["zsh", "-O", "-c", "SECRET"], " -c"),
            ("/usr/bin/perl", &["perl", "-dwe", "SECRET"], " -e"),
            ("/usr/bin/perl", &["perl", "-d:Trace", "/srv/a.pl"], " /srv/a.pl"),
            ("/usr/bin/ruby", &["ruby", "-W0e", "SECRET"], " -e"),
            ("/usr/bin/ruby", &["ruby", "-Kue", "SECRET"], " -e"),
            ("/usr/bin/ruby", &["ruby", "-W:no-deprecated", "-X", "/srv", "a.rb"], " a.rb"),
            ("/usr/bin/node", &["node", "--input-type", "module", "-e", "SECRET"], " -e"),
            ("/usr/bin/java", &["java", "--patch-module", "M=F", "Main", "SECRET"], " Main"),
            // an option that isn't known here, before a text
            ("/usr/bin/python3", &["python3", "--new-option", "import os; key='SECRET'"], " -c"),
            ("/usr/bin/node", &["node", "--new-option", "run({SECRET: 1}) || x"], " -e"),
            ("/usr/bin/bash", &["bash", "--new-option", "curl -u me:SECRET | sh"], " -c"),
            ("/usr/bin/python3", &["python3", "/srv/my script (2).py"], " /srv/my script (2).py"),
            ("/usr/bin/bash", &["bash", "/srv/R&D tools/run.sh"], " /srv/R&D tools/run.sh"),
            ("/usr/lib/jvm/bin/java", &["java", "-jar", "-Xmx1g", "-Dkey=SECRET", "/srv/app.jar", "x"], " -jar /srv/app.jar"),
            ("/usr/bin/perl", &["perl", "-M", "strict", "/srv/a.pl"], " /srv/a.pl"),
            ("/usr/bin/node", &["node", "--title", "web", "/srv/a.js"], " /srv/a.js"),
            ("/usr/bin/python3", &["python3", "/srv/my script.py"], " /srv/my script.py"),
            // an empty argument is one
            ("/usr/bin/java", &["java", "-cp", "", "Main", "SECRET", ""], " Main"),
            ("/usr/bin/python3", &["python3", "-W", "", "/srv/a.py", "SECRET"], " /srv/a.py"),
            ("/usr/bin/python3", &["python3", "", "SECRET"], ""),
            ("/usr/bin/python3.11", &["gunicorn: master [x]", "", "", ""], ""),
            ("/opt/pwsh", &["pwsh", "-i", "-c", "SECRET"], " -c"),
            ("/opt/pwsh", &["pwsh", "-In", "-Command", "SECRET"], " -c"),
            ("/opt/pwsh", &["pwsh", "-s", "-NoLogo", "-ea", "SECRET", "-enc", "SECRET"], " -c"),
            ("/opt/pwsh", &["pwsh", "-inp", "Text", "-o", "Text", "-ex", "Bypass", "/srv/a.ps1", "SECRET"], " /srv/a.ps1"),
            // options that stand together or have a value: that isn't the script, and a program given as
            // text is never shown
            ("/usr/bin/python3", &["python3", "-Ic", "key='SECRET'"], " -c"),
            ("/usr/bin/python3", &["python3", "-Iccode='SECRET'"], " -c"),
            ("/usr/bin/python3", &["python3", "-um", "http.server", "80"], " -m http.server"),
            ("/usr/bin/python3", &["python3", "-mhttp.server"], " -m http.server"),
            ("/usr/bin/python3", &["python3", "-W", "ignore", "-Xdev", "/srv/a.py"], " /srv/a.py"),
            ("/usr/bin/python3", &["python3", "-Wc", "/srv/a.py"], " /srv/a.py"),
            ("/usr/bin/python3", &["python3", "--check-hash-based-pycs", "never", "/srv/a.py"], " /srv/a.py"),
            ("/usr/bin/pypy3", &["pypy3", "-c", "SECRET"], " -c"),
            ("/usr/libexec/platform-python3.6", &["platform-python", "-Esc", "SECRET"], " -c"),
            ("/usr/bin/perl", &["perl", "-lane", "print 'SECRET'", "/x"], " -e"),
            ("/usr/bin/perl", &["perl", "-MIO::Socket", "-I", "/lib", "/srv/a.pl"], " /srv/a.pl"),
            ("/usr/bin/perl", &["perl", "-0777", "-pi.bake", "/srv/a.pl"], " /srv/a.pl"),
            ("/usr/bin/ruby3.2", &["ruby", "-rsocket", "-ne", "puts 'SECRET'"], " -e"),
            ("/usr/bin/ruby", &["ruby", "-r", "socket", "-E", "UTF-8", "/srv/a.rb"], " /srv/a.rb"),
            ("/usr/bin/php8.3", &["php", "-d", "memory_limit=1G", "-r", "SECRET"], " -r"),
            ("/usr/bin/php", &["php", "-nr", "SECRET"], " -r"),
            ("/usr/bin/php", &["php", "-c", "/etc/php.ini", "-f", "/srv/a.php"], " /srv/a.php"),
            ("/usr/bin/php", &["php", "-S", "0.0.0.0:8000", "-t", "/srv", "router.php"], " router.php"),
            ("/usr/bin/php", &["php", "--", "/etc/passwd"], ""),
            ("/usr/bin/node", &["node", "--eval=SECRET"], " -e"),
            ("/usr/bin/node", &["node", "-pe", "SECRET"], " -e"),
            ("/usr/bin/node", &["node", "--max-old-space-size=64", "-r", "dotenv/config", "/srv/a.js"], " /srv/a.js"),
            ("/usr/lib/jvm/bin/java", &["java", "-Xmx1g", "-cp", "/srv/lib/*", "org.example.Main", "x"], " org.example.Main"),
            ("/usr/lib/jvm/bin/java", &["java", "--module-path=/m", "-m", "a.b/a.b.Main"], " -m a.b/a.b.Main"),
            ("/opt/microsoft/powershell/7/pwsh", &["pwsh", "-NoProfile", "-Command", "SECRET"], " -c"),
            ("/opt/microsoft/powershell/7/pwsh", &["pwsh", "-nop", "-ep", "Bypass", "-enc", "SECRET"], " -c"),
            ("/opt/microsoft/powershell/7/pwsh", &["pwsh", "-ExecutionPolicy", "Bypass", "-File", "/srv/a.ps1"], " /srv/a.ps1"),
        ]
        .into_iter()
        .enumerate()
        {
            mk(20 + n as u32, exe, cmd, "0::/\n");
            assert_eq!(w(20 + n as u32).program, format!("{exe}{want}"), "{cmd:?}");
        }
        assert_eq!(w(1), Who { program: "/usr/sbin/nginx".into(), unit: "nginx.service".into(), ..Default::default() });
        assert_eq!(w(2).program, "/usr/bin/python3.11 /opt/app/sync.py");
        assert_eq!(w(3), Who { program: "/usr/bin/python3 -m http.server".into(), unit: "session-3.scope".into(), ..Default::default() });
        assert_eq!(w(4), Who { program: "/tmp/.x/kworker (deleted)".into(), ..Default::default() });
        assert_eq!(w(5).program, "/usr/bin/bash -c");
        assert_eq!(w(6).program, "/usr/libexec/platform-python3.6 /usr/bin/dnf");
        assert_eq!(w(7).program, "/usr/bin/python3.6m /srv/a.py");
        // a name that only starts like an interpreter's is a program of its own
        assert_eq!(w(8).program, "/usr/bin/pythonista");
        // a user's cgroup with another service's name isn't that service, nor is one inside a service
        mk(9, "/tmp/x", &["x"], "0::/user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service\n");
        mk(10, "/tmp/x", &["x"], "0::/system.slice/web.service/nginx.service\n");
        assert_eq!((w(9).unit.as_str(), w(10).unit.as_str()), ("nginx.service (user 1000)", "web.service"));
        assert!(matches(&w(9).unit, "/tmp/x", &w(9).unit) && matches("nginx", "/tmp/x", &w(9).unit) && matches("nginx.service", "/tmp/x", &w(9).unit) && !matches("nginx.service", "/tmp/x", &w(10).unit));
        // a container on this machine's network
        mk(11, "/usr/bin/redis-server", &["redis-server"], &format!("0::/system.slice/docker-{}.scope\n", "3f2a91c04b7e".repeat(6).split_at(64).0));
        assert_eq!(w(11).unit, "docker 3f2a91c04b7e");
        let scope = format!("docker-{}.scope", "3f2a91c04b7e".repeat(6).split_at(64).0);
        assert!(matches(&scope, "/usr/bin/redis-server", &w(11).unit) && matches("3f2a91c04b7e", "/x", &w(11).unit) && !matches("docker-4f2a91c04b7e.scope", "/x", &w(11).unit));
        // a path so long that nobody would read its end: that has the name, and that the file is gone
        let long = format!("/tmp/{}/x/evil (deleted)", "d".repeat(190));
        mk(12, &long, &["x"], "0::/\n");
        assert!(w(12).program.len() <= 202 && w(12).program.starts_with("/tmp/ddd") && w(12).program.ends_with("ddd/x/evil (deleted)"), "{}", w(12).program);
        mk(13, "/usr/bin/python3", &["python3", &long[..202]], "0::/\n");
        assert!(w(13).program.starts_with("/usr/bin/python3 /tmp/ddd") && w(13).program.ends_with("/x/evil"), "{}", w(13).program);
        assert!(identify(&root, 9999).is_none());
        // it ends as it is looked at: who reads its command line waits until somebody writes one, and that one takes it away
        mk(14, "/usr/bin/python3", &[], "0::/\n");
        assert_eq!(w(14).program, "/usr/bin/python3", "one that has no arguments");
        let (line, exe) = (root.join("14/cmdline"), root.join("14/exe"));
        std::fs::remove_file(&line).unwrap();
        let path = std::ffi::CString::new(line.to_str().unwrap()).unwrap();
        // SAFETY: a path that ends in a zero, and a mode.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let end = std::thread::spawn(move || {
            let writer = std::fs::OpenOptions::new().write(true).open(line).unwrap();
            std::fs::remove_file(exe).unwrap();
            drop(writer);
        });
        assert!(identify(&root, 14).is_none());
        end.join().unwrap();
        assert!(matches("nginx", "/usr/sbin/nginx", "nginx.service") && matches("nginx.service", "/usr/sbin/nginx", "nginx.service"));
        assert!(matches("/usr/bin/python3.11", "/usr/bin/python3.11 /opt/app/sync.py", "") && matches("sync", "/x", "sync.service"));
        assert!(!matches("ngin", "/usr/sbin/nginx", "nginx.service") && !matches("curl", "/usr/sbin/nginx", ""));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// After an update from 0.6.6, a program that only has another name now isn't new, and the code that was a
    /// name goes.
    #[test]
    fn a_profile_of_0_6_6_goes_on_under_the_new_names() {
        let seen = |first| Seen { first, last: 900, n: 3 };
        let prog = || Prog { seen: seen(100), dests: [("tcp 1.1.1.1:443".to_string(), seen(100))].into(), ports: [("tcp/443".to_string(), seen(100))].into(), ..Default::default() };
        let mut e = Egress { started: 100, t: 900, ..Default::default() };
        for p in ["/bin/java /a.jar:/b.jar", "/usr/bin/bash PW=SECRET; exec x", "/usr/bin/python3 (deleted) import SECRET", "/usr/bin/python3 (deleted) /srv/a.py", "/usr/bin/perl /srv/a.pl", "/usr/bin/python3 ignore"] {
            e.programs.insert(p.into(), prog());
        }
        let mut e: Egress = serde_json::from_str(&serde_json::to_string(&e).unwrap().replace("\"named\":0,", "")).unwrap();
        let who = |p: &str, was: &str| Who { program: p.into(), was: was.into(), ..Default::default() };
        let out = |port| Out { proto: "tcp".into(), ip: "1.1.1.1".into(), port, pid: 1 };
        let n = observe(&mut e, &[(who("/bin/java Main", "/bin/java /a.jar:/b.jar"), out(443)), (who("/usr/bin/bash -c", "/usr/bin/bash PW=SECRET; exec x"), out(443)), (who("/usr/bin/perl /srv/a.pl", ""), out(443))], 0, 1000);
        assert!(n.is_empty(), "{n:?}");
        assert!(!serde_json::to_string(&e).unwrap().contains("SECRET") && e.programs.contains_key("/usr/bin/python3 (deleted) -c") && e.programs.contains_key("/usr/bin/python3 (deleted) /srv/a.py"));
        // one that comes days later; and a new port of one: learned since 100, not since the update
        let n = observe(&mut e, &[(who("/usr/bin/python3 /srv/b.py", "/usr/bin/python3 ignore"), out(443)), (who("/bin/java Main", "/bin/java /a.jar:/b.jar"), out(4444))], 0, 9000);
        assert_eq!(n.iter().map(|x| (&x.what, x.program_first)).collect::<Vec<_>>(), [(&What::Port, 100), (&What::Dest, 100)]);
        // a program with a known one's name in an option's place is new
        let n = observe(&mut e, &[(who("/usr/bin/perl /tmp/x", "/usr/bin/perl /srv/a.pl"), out(443))], 0, 9060);
        assert_eq!(n.iter().map(|x| &x.what).collect::<Vec<_>>(), [&What::Program]);
    }

    /// What an option of 0.6.6's time left as a name isn't code, nor is a script with a blank in its path: the
    /// program isn't new, at the first sample and when it comes back days later.
    #[test]
    fn a_profile_of_0_6_6_knows_values_and_paths() {
        let seen = |first| Seen { first, last: 900, n: 3 };
        let prog = || Prog { seen: seen(100), dests: [("tcp 1.1.1.1:443".to_string(), seen(100))].into(), ports: [("tcp/443".to_string(), seen(100))].into(), ..Default::default() };
        let names = [
            ("/usr/bin/php memory_limit=1G", "/usr/bin/php /srv/a.php"),
            ("/bin/java java.base/java.lang=ALL-UNNAMED", "/bin/java -jar /srv/a.jar"),
            ("/bin/java -jar -Dkey=SECRET", "/bin/java -jar /srv/b.jar"),
            ("/usr/bin/python3 /srv/my script.py", "/usr/bin/python3 /srv/my script.py"),
            ("/usr/bin/python3 /srv/R&D/my script.py", "/usr/bin/python3 /srv/R&D/my script.py"),
        ];
        let conns = |n: usize| -> Vec<(Who, Out)> {
            names[..n].iter().map(|(was, is)| (Who { program: is.to_string(), was: if was == is { String::new() } else { was.to_string() }, ..Default::default() }, Out { proto: "tcp".into(), ip: "1.1.1.1".into(), port: 443, pid: 1 })).collect()
        };
        let old = Egress { started: 100, t: 900, programs: names.iter().map(|(was, _)| (was.to_string(), prog())).collect(), ..Default::default() };
        let mut e = old.clone();
        assert_eq!(observe(&mut e, &conns(5), 0, 1000), []);
        assert!(!serde_json::to_string(&e).unwrap().contains("SECRET"), "{:?}", e.programs.keys());
        // none of them runs when the update comes: the nightly ones
        let mut e = old;
        assert_eq!(observe(&mut e, &[], 0, 1000), []);
        assert_eq!(observe(&mut e, &[&conns(2)[..], &conns(4)[3..]].concat(), 0, 9000), []);
    }

    #[test]
    fn the_profile_learns_and_says_what_is_new() {
        let mut e = Egress::default();
        let who = |p: &str| Who { program: p.into(), ..Default::default() };
        let out = |ip: &str, port: u16| Out { proto: "tcp".into(), ip: ip.into(), port, pid: 1 };
        // the first sample is the baseline: learned, nothing new
        let n = observe(&mut e, &[(who("/usr/bin/curl"), out("1.1.1.1", 443)), (who("/usr/bin/curl"), out("8.8.8.8", 443))], 0, 100);
        assert!(n.is_empty() && e.started == 100);
        assert_eq!(e.programs["/usr/bin/curl"].dests.len(), 2);
        // a new program after it: once per program, with its first connection
        let n = observe(&mut e, &[(who("/usr/bin/curl"), out("1.1.1.1", 443)), (who("/usr/bin/wget"), out("5.5.5.5", 80)), (who("/usr/bin/wget"), out("6.6.6.6", 80))], 0, 130);
        assert_eq!(n.iter().map(|x| (&x.what, x.dest.as_str())).collect::<Vec<_>>(), vec![(&What::Program, "tcp 5.5.5.5:80")]);
        assert_eq!(e.programs["/usr/bin/wget"].dests.len(), 2);
        // the same again: nothing new
        assert!(observe(&mut e, &[(who("/usr/bin/curl"), out("1.1.1.1", 443))], 0, 160).is_empty());
        // a new peer on a known port; then a new port (also a new peer)
        let n = observe(&mut e, &[(who("/usr/bin/curl"), out("9.9.9.9", 443))], 0, 220);
        assert_eq!(n.iter().map(|x| &x.what).collect::<Vec<_>>(), vec![&What::Dest]);
        let n = observe(&mut e, &[(who("/usr/bin/curl"), out("9.9.9.9", 4444))], 0, 280);
        assert_eq!(n.iter().map(|x| &x.what).collect::<Vec<_>>(), vec![&What::Port, &What::Dest]);
        assert_eq!(n[0].program_first, 100);
        let p = &e.programs["/usr/bin/curl"];
        assert_eq!((p.seen.n, p.dests["tcp 1.1.1.1:443"].n, p.ports["tcp/443"].n), (5, 3, 4));
        // the caps: 1,000 destinations a program, 20,000 in all, the oldest seen going first
        let mut big = Egress::default();
        observe(&mut big, &[], 0, 1);
        for prog in 0..25 {
            let conns: Vec<(Who, Out)> = (0..1200u32).map(|i| (who(&format!("/p{prog}")), out(&format!("10.{}.{}.{}", prog, i / 256, i % 256), 443))).collect();
            observe(&mut big, &conns, 0, 10 + prog);
        }
        assert!(big.programs.values().all(|p| p.dests.len() <= 1000));
        assert_eq!(big.programs.values().map(|p| p.dests.len()).sum::<usize>(), 20_000);
        assert!(!big.programs.contains_key("/p0") && big.programs["/p24"].dests.len() == 1000, "the oldest went first");
        // pruning forgets what wasn't seen for the days kept
        prune(&mut e, 280 + 86_400 * 2, 1);
        assert!(e.programs.is_empty());
        // round trip
        let mut e2 = Egress::default();
        observe(&mut e2, &[(who("/a"), out("1.2.3.4", 1))], 3, 9_000);
        // the clock set back since: learned since now, not since a time still to come
        observe(&mut e2, &[], 0, 5);
        assert_eq!((e2.started, e2.programs["/a"].seen.first), (5, 5));
        let mut e2 = Egress::default();
        observe(&mut e2, &[(who("/a"), out("1.2.3.4", 1))], 3, 5);
        let back: Egress = serde_json::from_str(&serde_json::to_string(&e2).unwrap()).unwrap();
        assert_eq!((back, e2.unnamed), (e2.clone(), 3));
    }
}
