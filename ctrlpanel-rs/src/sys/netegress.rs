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
}

/// Name the process `pid` from `proc` (/proc): the executable (with the script for an
/// interpreter) and the unit; None when it is gone or can't be read.
pub fn identify(proc: &Path, pid: u32) -> Option<Who> {
    let d = proc.join(pid.to_string());
    let exe = std::fs::read_link(d.join("exe")).ok()?.to_string_lossy().into_owned();
    let mut program = exe.clone();
    let base = exe.rsplit('/').next().unwrap_or("").trim_end_matches(" (deleted)");
    // python3, python3.11, python3.6m (an ABI suffix), perl5.36.0, php8.2
    let interp = INTERPRETERS.iter().any(|i| base.strip_prefix(i).is_some_and(|v| v.trim_end_matches('m').chars().all(|c| c.is_ascii_digit() || c == '.')));
    if interp && let Ok((raw, _)) = crate::sys::proc::strings(d.join("cmdline"), crate::sys::proc::ARGS_MAX) {
        let args: Vec<String> = raw.split(|b| *b == 0).skip(1).map(|a| String::from_utf8_lossy(a).into_owned()).filter(|a| !a.is_empty()).collect();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a == "-m" || a == "-jar" {
                if let Some(m) = it.next() {
                    program = format!("{exe} {a} {m}");
                }
                break;
            }
            if a == "-c" || a == "-e" {
                program = format!("{exe} {a}");
                break;
            }
            if !a.starts_with('-') {
                program = format!("{exe} {a}");
                break;
            }
        }
    }
    let cg = crate::sys::proc::text(d.join("cgroup")).unwrap_or_default();
    let unit = cg
        .lines()
        .filter_map(|l| l.rsplit_once(':').map(|x| x.1))
        .flat_map(|p| p.split('/').rev().find(|c| c.ends_with(".service") || c.ends_with(".scope")).map(String::from))
        .next()
        .unwrap_or_default();
    Some(Who { program: sanitize(&program).chars().take(200).collect(), unit: sanitize(&unit) })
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
/// names `program` running in `unit`.
pub fn matches(pattern: &str, program: &str, unit: &str) -> bool {
    if pattern == "*" || pattern == program || pattern == unit {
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
        assert_eq!(w(1), Who { program: "/usr/sbin/nginx".into(), unit: "nginx.service".into() });
        assert_eq!(w(2).program, "/usr/bin/python3.11 /opt/app/sync.py");
        assert_eq!(w(3), Who { program: "/usr/bin/python3 -m http.server".into(), unit: "session-3.scope".into() });
        assert_eq!(w(4), Who { program: "/tmp/.x/kworker (deleted)".into(), unit: String::new() });
        assert_eq!(w(5).program, "/usr/bin/bash -c");
        assert_eq!(w(6).program, "/usr/libexec/platform-python3.6 /usr/bin/dnf");
        assert_eq!(w(7).program, "/usr/bin/python3.6m /srv/a.py");
        // a name that only starts like an interpreter's is a program of its own
        assert_eq!(w(8).program, "/usr/bin/pythonista");
        assert!(identify(&root, 99).is_none());
        assert!(matches("nginx", "/usr/sbin/nginx", "nginx.service") && matches("nginx.service", "/usr/sbin/nginx", "nginx.service"));
        assert!(matches("/usr/bin/python3.11", "/usr/bin/python3.11 /opt/app/sync.py", "") && matches("sync", "/x", "sync.service"));
        assert!(!matches("ngin", "/usr/sbin/nginx", "nginx.service") && !matches("curl", "/usr/sbin/nginx", ""));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_profile_learns_and_says_what_is_new() {
        let mut e = Egress::default();
        let who = |p: &str| Who { program: p.into(), unit: String::new() };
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
