// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Users and authentication: accounts (with shadow status when root), groups and the
//! privileged ones, sudo rules, SSH authorized keys, recent logins and failed logins.

use std::collections::HashMap;

use crate::util::{read, run, sanitize, sanitize_lines};

/// One account, as the Users view lists it.
#[derive(Clone, Debug, Default)]
pub struct Account {
    /// The login name.
    pub name: String,
    /// The user id.
    pub uid: u32,
    /// The comment field: full name and contact details.
    pub gecos: String,
    /// The home directory.
    pub home: String,
    /// The login shell.
    pub shell: String,
    /// A person's account: root, or a uid from UID_MIN up to (not including) 65534, nobody.
    pub human: bool,
    /// The shadow password state (set, locked, disabled, EMPTY), or why it is unknown.
    pub password: String,
    /// The primary group and the supplementary groups, by name.
    pub groups: Vec<String>,
}

/// The first uid of regular accounts: UID_MIN from /etc/login.defs, 1000 when it isn't set.
pub fn uid_min() -> u32 {
    read("/etc/login.defs")
        .lines()
        .find_map(|l| l.trim().strip_prefix("UID_MIN")?.trim().parse().ok())
        .unwrap_or(1000)
}

/// (name, uid, gid, gecos, home, shell) for each well-formed /etc/passwd line (passwd(5)). A
/// line with fewer than 7 fields or a non-numeric id is skipped. Not sanitized: callers decide.
pub fn parse_passwd(text: &str) -> Vec<(String, u32, u32, String, String, String)> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7).then(|| Some((f[0].to_string(), f[2].parse().ok()?, f[3].parse().ok()?, f[4].to_string(), f[5].to_string(), f[6].to_string())))?
        })
        .collect()
}

/// Password status from a shadow field: locked, none (empty), disabled, or set.
///
/// `*`, `!*` and `!!` mean no password was ever set (system accounts, or useradd without one);
/// any other field starting with ! is a lock (usermod -L, passwd -l) in front of a kept hash.
/// EMPTY is in capitals because it is the one that matters: no password needed.
pub fn password_state(field: &str) -> &'static str {
    match field {
        "" => "EMPTY",
        "*" | "!*" | "!!" => "disabled",
        f if f.starts_with('!') => "locked",
        _ => "set",
    }
}

/// Every account with its groups and, when /etc/shadow is readable (root), its password state.
pub fn accounts() -> Vec<Account> {
    let min = uid_min();
    let shadow: HashMap<String, String> = read("/etc/shadow")
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            Some((f.next()?.to_string(), f.next()?.to_string()))
        })
        .collect();
    let can_read_shadow = !shadow.is_empty();
    let groups = groups();
    parse_passwd(&read("/etc/passwd"))
        .into_iter()
        .map(|(name, uid, gid, gecos, home, shell)| {
            let member_of = groups.iter().filter(|g| g.gid == gid || g.members.contains(&name)).map(|g| g.name.clone()).collect();
            Account {
                human: uid == 0 || (uid >= min && uid < 65534),
                password: if can_read_shadow {
                    shadow.get(&name).map(|f| password_state(f).to_string()).unwrap_or_else(|| "no shadow entry".into())
                } else {
                    "(root needed)".into()
                },
                name: sanitize(&name),
                gecos: sanitize(&gecos),
                home: sanitize(&home),
                shell: sanitize(&shell),
                uid,
                groups: member_of,
            }
        })
        .collect()
}

/// A shell that lets the account log in: anything but empty, nologin, false and the old
/// halt, shutdown and sync accounts' commands.
pub fn login_shell(shell: &str) -> bool {
    let base = shell.trim().rsplit('/').next().unwrap_or("");
    !base.is_empty() && !matches!(base, "nologin" | "false" | "sync" | "shutdown" | "halt")
}

/// How many keys `home`'s ~/.ssh/authorized_keys and authorized_keys2 hold (sshd's default
/// AuthorizedKeysFile, sshd_config(5)); lines that aren't keys don't count.
pub fn authorized_key_count(home: &str) -> usize {
    ["authorized_keys", "authorized_keys2"].iter().map(|f| crate::sys::sshkeys::keys(&read(&format!("{}/.ssh/{f}", home.trim_end_matches('/')))).len()).sum()
}

/// Seconds since 1970 of a login record's date: "Fri Dec 11 18:24:30 +0000 2026" (lastlog,
/// lastlog2) or "Fri Dec 11 18:24:30 2026" (last -F, in local time). The weekday is optional.
pub fn parse_login_date(s: &str) -> Option<i64> {
    let mut w: Vec<&str> = s.split_whitespace().collect();
    if w.first().is_some_and(|x| ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(x)) {
        w.remove(0);
    }
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| Some(x) == w.first())? as i64 + 1;
    let d: i64 = w.get(1)?.parse().ok()?;
    let t: Vec<i64> = w.get(2)?.split(':').filter_map(|x| x.parse().ok()).collect();
    let (off, y) = match (w.get(3), w.get(4)) {
        (Some(z), Some(y)) if z.starts_with(['+', '-']) && z.len() == 5 => {
            let n: i64 = z[1..].parse().ok()?;
            let secs = (n / 100) * 3600 + (n % 100) * 60;
            (Some(if z.starts_with('-') { -secs } else { secs }), y.parse::<i64>().ok()?)
        }
        (Some(y), _) => (None, y.parse::<i64>().ok()?),
        _ => return None,
    };
    if t.len() != 3 {
        return None;
    }
    match off {
        Some(off) => {
            let day = crate::sys::aging::date_to_day(&format!("{y:04}-{m:02}-{d:02}"))?;
            Some(day * 86_400 + t[0] * 3600 + t[1] * 60 + t[2] - off)
        }
        None => {
            // local time: mktime works out the offset, daylight saving included
            // SAFETY: tm is zeroed and filled in; mktime only reads and normalizes it.
            let mut tm: libc::tm = unsafe { std::mem::zeroed() };
            tm.tm_year = (y - 1900) as i32;
            tm.tm_mon = (m - 1) as i32;
            tm.tm_mday = d as i32;
            (tm.tm_hour, tm.tm_min, tm.tm_sec) = (t[0] as i32, t[1] as i32, t[2] as i32);
            tm.tm_isdst = -1;
            let e = unsafe { libc::mktime(&mut tm) };
            (e != -1).then_some(e as i64)
        }
    }
}

/// lastlog's and lastlog2's table (Username, Port, From, Latest): account -> when it last
/// logged in; "**Never logged in**" rows are left out.
pub fn parse_lastlog(text: &str) -> HashMap<String, i64> {
    text.lines()
        .skip(1)
        .filter(|l| !l.contains("**Never"))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            // the date is the last six words with an offset, five without
            let n = if w.len() >= 7 && w[w.len() - 2].starts_with(['+', '-']) { 6 } else { 5 };
            let when = parse_login_date(&w.get(w.len().checked_sub(n)?..)?.join(" "))?;
            Some((w.first()?.to_string(), when))
        })
        .collect()
}

/// `last -F -w` (or `wtmpdb last -F`): account -> its newest login in the history. The date
/// starts at the first weekday after the name; reboot and shutdown records are left out.
pub fn parse_last(text: &str) -> HashMap<String, i64> {
    let mut out: HashMap<String, i64> = HashMap::new();
    for l in text.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        let Some(name) = w.first() else { continue };
        if matches!(*name, "reboot" | "shutdown" | "wtmp" | "wtmpdb") {
            continue;
        }
        let Some(i) = w.iter().skip(1).position(|x| ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(x)) else { continue };
        if let Some(when) = w.get(i + 1..i + 6).and_then(|d| parse_login_date(&d.join(" "))) {
            let e = out.entry(name.to_string()).or_insert(when);
            *e = (*e).max(when);
        }
    }
    out
}

/// The size of one record in /var/log/lastlog (glibc's <lastlog.h> on 64-bit Linux, where
/// __WORDSIZE_TIME64_COMPAT32 keeps ll_time an int32): time, ll_line[32], ll_host[256].
const LASTLOG_REC: usize = 292;
/// The size of one record in /var/log/wtmp (glibc's struct utmp on 64-bit Linux): ut_type (a
/// short) at 0, ut_user[32] at 44, ut_tv.tv_sec (an int32) at 340.
const UTMP_REC: usize = 384;

/// /var/log/lastlog read without the lastlog tool: one record per UID, at UID * 292, so only the
/// records of the accounts named are read (the file is sparse, and huge for high UIDs). `uids`
/// pairs each account with its UID; a zero time means it never logged in.
pub fn read_lastlog_file(path: &str, uids: &[(String, u32)]) -> Option<HashMap<String, i64>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut out = HashMap::new();
    let mut rec = [0u8; LASTLOG_REC];
    for (name, uid) in uids {
        let at = *uid as u64 * LASTLOG_REC as u64;
        if at + LASTLOG_REC as u64 > len || f.seek(SeekFrom::Start(at)).is_err() || f.read_exact(&mut rec).is_err() {
            continue;
        }
        let t = i32::from_ne_bytes([rec[0], rec[1], rec[2], rec[3]]);
        if t > 0 {
            out.insert(name.clone(), t as i64);
        }
    }
    Some(out)
}

/// The last `max` bytes of a file of fixed-size records (where wtmp was never rotated, its newest
/// logins are at its end), starting on a record's boundary.
fn read_tail(path: &str, max: u64, rec: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let skip = len.saturating_sub(max);
    let skip = skip + (rec as u64 - skip % rec as u64) % rec as u64;
    f.seek(SeekFrom::Start(skip)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// /var/log/wtmp's login records (ut_type USER_PROCESS, 7): account -> its newest login.
pub fn parse_wtmp(bytes: &[u8]) -> HashMap<String, i64> {
    let mut out: HashMap<String, i64> = HashMap::new();
    for r in bytes.as_chunks::<UTMP_REC>().0 {
        if i16::from_ne_bytes([r[0], r[1]]) != 7 {
            continue;
        }
        let user = &r[44..76];
        let name = String::from_utf8_lossy(&user[..user.iter().position(|&b| b == 0).unwrap_or(user.len())]).into_owned();
        let t = i32::from_ne_bytes([r[340], r[341], r[342], r[343]]) as i64;
        if name.is_empty() || t <= 0 {
            continue;
        }
        let e = out.entry(sanitize(&name)).or_insert(t);
        *e = (*e).max(t);
    }
    out
}

/// When each account last logged in, as far as the records say: lastlog2 or lastlog, and the
/// login history (wtmp, or wtmpdb where it replaced it), the newest of them. An account missing
/// from the map never logged in; None when no record could be read at all.
pub fn last_login_times() -> Option<HashMap<String, i64>> {
    let mut out = HashMap::new();
    let mut read_any = false;
    for argv in [&["lastlog2"][..], &["lastlog"][..]] {
        let o = run(argv);
        if o.ok() && !o.out.trim().is_empty() {
            out = parse_lastlog(&o.out);
            read_any = true;
            break;
        }
    }
    // Debian 13's and Ubuntu 26.04's images keep /var/log/lastlog and /var/log/wtmp but install
    // none of lastlog, lastlog2, last or wtmpdb: read the files themselves
    if !read_any {
        let uids: Vec<(String, u32)> = read("/etc/passwd")
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                Some((f.first()?.to_string(), f.get(2)?.parse().ok()?))
            })
            .collect();
        if let Some(m) = read_lastlog_file("/var/log/lastlog", &uids) {
            out = m;
            read_any = true;
        }
    }
    let mut history = false;
    for argv in [&["last", "-F", "-w"][..], &["wtmpdb", "last", "-F"][..]] {
        let o = run(argv);
        if o.ok() && !o.out.trim().is_empty() {
            for (k, v) in parse_last(&o.out) {
                let e = out.entry(k).or_insert(v);
                *e = (*e).max(v);
            }
            history = true;
            break;
        }
    }
    if !history && let Some(bytes) = read_tail("/var/log/wtmp", 64 << 20, UTMP_REC) {
        for (k, v) in parse_wtmp(&bytes) {
            let e = out.entry(k).or_insert(v);
            *e = (*e).max(v);
        }
        history = true;
    }
    (read_any || history).then_some(out)
}

/// One sudo rule (a user specification, sudoers(5)): who it names as written (a user, a
/// %group or an alias), the rest of it, whether it skips the password, and its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SudoRule {
    /// The user list as written: alice, %sudo, ADMINS.
    pub who: String,
    /// Hosts, run-as and commands: ALL=(ALL:ALL) ALL.
    pub what: String,
    /// NOPASSWD: somewhere in it.
    pub nopasswd: bool,
    /// The file it is in.
    pub file: String,
}

/// The user specifications in sudoers() output ("== FILE" then indented lines): Defaults,
/// aliases and includes are left out.
pub fn parse_sudo_rules(lines: &[String]) -> Vec<SudoRule> {
    let mut file = String::new();
    let mut out = Vec::new();
    for l in lines {
        if let Some(f) = l.strip_prefix("== ") {
            file = f.split(':').next().unwrap_or(f).to_string();
            continue;
        }
        let t = l.trim();
        let first = t.split_whitespace().next().unwrap_or("");
        if t.is_empty() || first.starts_with("Defaults") || first.ends_with("_Alias") || t.starts_with('@') || t.starts_with("#include") {
            continue;
        }
        let Some((who, what)) = t.split_once(char::is_whitespace) else { continue };
        out.push(SudoRule { who: who.to_string(), what: what.trim().to_string(), nopasswd: what.contains("NOPASSWD:"), file: file.clone() });
    }
    out
}

/// One group.
#[derive(Clone, Debug, Default)]
pub struct Group {
    /// The group name.
    pub name: String,
    /// The group id.
    pub gid: u32,
    /// The supplementary members listed in /etc/group (not those for whom it is the primary group).
    pub members: Vec<String>,
    /// Why the group is privileged, or empty.
    pub note: &'static str,
}

/// Groups that grant root or near-root power, and why.
pub fn privileged(name: &str) -> &'static str {
    match name {
        "root" | "sudo" | "wheel" | "admin" => "can become root via sudo/su",
        "docker" | "lxd" | "incus-admin" => "root-equivalent (can mount the host filesystem in a container)",
        "libvirt" | "kvm" => "can run VMs and attach host devices",
        "disk" => "raw access to block devices (root-equivalent)",
        "shadow" => "can read password hashes",
        "adm" | "systemd-journal" => "can read system logs",
        _ => "",
    }
}

/// Every group in /etc/group, with the note for privileged ones.
pub fn groups() -> Vec<Group> {
    read("/etc/group")
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4).then(|| Group {
                name: sanitize(f[0]),
                gid: f[2].parse().unwrap_or(0),
                members: f[3].split(',').filter(|m| !m.is_empty()).map(sanitize).collect(),
                note: privileged(f[0]),
            })
        })
        .collect()
}

/// Non-comment lines from /etc/sudoers and /etc/sudoers.d (root needed).
/// Every file in sudoers.d is listed, including those sudo itself skips (a dot in the name, or
/// ending in ~).
pub fn sudoers() -> Vec<String> {
    let mut files = vec!["/etc/sudoers".to_string()];
    if let Ok(rd) = std::fs::read_dir("/etc/sudoers.d") {
        let mut names: Vec<String> = rd.flatten().map(|e| e.path().to_string_lossy().into_owned()).collect();
        names.sort();
        files.extend(names);
    }
    let mut out = Vec::new();
    for f in files {
        match crate::util::read_text(&f) {
            Ok(t) => {
                let lines: Vec<String> = t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(sanitize).collect();
                if !lines.is_empty() {
                    out.push(format!("== {f}"));
                    out.extend(lines.into_iter().map(|l| format!("  {l}")));
                }
            }
            Err(e) => out.push(format!("== {f}: {} (root needed)", e.kind())),
        }
    }
    out
}

/// The 40 most recent logins from last (wtmp), or from wtmpdb where it replaced wtmp.
pub fn last_logins() -> Vec<String> {
    for argv in [&["last", "-n", "40", "-w", "-F"][..], &["wtmpdb", "last", "-n", "40"][..]] {
        let o = run(argv);
        if o.ok() && !o.out.trim().is_empty() {
            return sanitize_lines(&o.out);
        }
    }
    vec!["no login history available (last/wtmpdb missing or no wtmp)".into()]
}

/// A login session open now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Session {
    /// The account.
    pub user: String,
    /// Its terminal (pts/0, tty1).
    pub line: String,
    /// Where from: a host or address, or empty for a local login.
    pub from: String,
    /// When it logged in.
    pub since: String,
    /// How long the terminal has been idle: "." for active in the last minute, "old" past a day.
    pub idle: String,
    /// The login process.
    pub pid: String,
    /// What runs in the foreground on its terminal now.
    pub doing: String,
}

/// `who -u` lines: NAME LINE DATE TIME IDLE PID [(COMMENT)], with LC_ALL=C dates
/// (2026-12-07 19:00).
pub fn parse_who(text: &str) -> Vec<Session> {
    text.lines()
        .filter_map(|l| {
            let (main, from) = match l.rfind('(') {
                Some(i) if l.ends_with(')') => (&l[..i], l[i + 1..l.len() - 1].to_string()),
                _ => (l, String::new()),
            };
            let w: Vec<&str> = main.split_whitespace().collect();
            if w.len() < 6 {
                return None;
            }
            Some(Session { user: sanitize(w[0]), line: sanitize(w[1]), since: format!("{} {}", w[2], w[3]), idle: w[4].to_string(), pid: w[5].to_string(), from: sanitize(&from), doing: String::new() })
        })
        .collect()
}

/// What runs in the foreground on a session's terminal: the terminal's foreground process
/// group (tpgid, field 8 of /proc/PID/stat, proc(5)) and that process's command line.
fn foreground(pid: &str) -> String {
    let stat = crate::sys::proc::text(format!("/proc/{pid}/stat")).unwrap_or_default();
    // the fields after the command name, which is in parentheses and may hold spaces
    let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) else { return String::new() };
    let Some(tpgid) = rest.split_whitespace().nth(5).filter(|t| *t != "-1" && *t != "0") else { return String::new() };
    let cmd = std::fs::read(format!("/proc/{tpgid}/cmdline")).unwrap_or_default();
    let cmd: Vec<String> = cmd.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).to_string()).collect();
    sanitize(&cmd.join(" "))
}

/// The sessions open now, from `who -u`, each with what runs in its foreground.
pub fn sessions() -> Vec<Session> {
    let mut v = parse_who(&run(&["who", "-u"]).out);
    for s in &mut v {
        s.doing = foreground(&s.pid);
    }
    v
}

/// Failed SSH logins from one source address.
#[derive(Clone, Debug, Default)]
pub struct Failed {
    /// The client address.
    pub source: String,
    /// The user names tried (at most 6).
    pub users: Vec<String>,
    /// How many failure lines it logged.
    pub count: usize,
    /// The time of the last one.
    pub last: String,
}

/// Failed SSH authentications in the last 24 hours, grouped by source address.
pub fn failed_logins() -> Result<Vec<Failed>, String> {
    // Since OpenSSH 9.8 each connection is handled by sshd-session, which logs under that name.
    let o = run(&["journalctl", "--no-pager", "--since=-24h", "-t", "sshd", "-t", "sshd-session", "-o", "short-iso"]);
    if !o.ok() && o.out.trim().is_empty() {
        return Err(o.reason());
    }
    Ok(parse_failed(&o.out))
}

/// Group sshd's failure lines by source: "Failed password for [invalid user] NAME from ADDR",
/// "Invalid user NAME from ADDR", and PAM's "authentication failure ... rhost=ADDR". The count
/// is of log lines, not attempts: one try with an unknown user can log both of the first two,
/// and PAM may add its own line.
pub fn parse_failed(text: &str) -> Vec<Failed> {
    let mut map: HashMap<String, Failed> = HashMap::new();
    for line in text.lines() {
        let (user, src) = if let Some(i) = line.find("Failed password for ") {
            let rest = &line[i + 20..];
            let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
            (rest.split_whitespace().next().unwrap_or("?"), after_word(rest, "from"))
        } else if let Some(i) = line.find("Invalid user ") {
            let rest = &line[i + 13..];
            (rest.split_whitespace().next().unwrap_or("?"), after_word(rest, "from"))
        } else if line.contains("authentication failure") {
            ("?", line.split("rhost=").nth(1).and_then(|r| r.split_whitespace().next()).unwrap_or("?"))
        } else {
            continue;
        };
        let e = map.entry(sanitize(src)).or_insert_with(|| Failed { source: sanitize(src), ..Default::default() });
        e.count += 1;
        let user = sanitize(user);
        if !e.users.contains(&user) && e.users.len() < 6 {
            e.users.push(user);
        }
        e.last = sanitize(line.split_whitespace().next().unwrap_or(""));
    }
    let mut v: Vec<Failed> = map.into_values().collect();
    v.sort_by_key(|f| std::cmp::Reverse(f.count));
    v
}

/// The word after `word` in `s`, or "?".
fn after_word<'a>(s: &'a str, word: &str) -> &'a str {
    let mut it = s.split_whitespace();
    while let Some(w) = it.next() {
        if w == word {
            return it.next().unwrap_or("?");
        }
    }
    "?"
}

/// Log and shadow parsing.
#[cfg(test)]
mod tests {
    use super::*;

    /// Failures group by source with the users tried; successful logins don't count.
    #[test]
    fn failed_login_grouping() {
        let log = "2026-11-22T10:00:01+00:00 host sshd[1]: Failed password for root from 203.0.113.9 port 50000 ssh2\n\
                   2026-11-22T10:00:05+00:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 50001 ssh2\n\
                   2026-11-22T10:01:00+00:00 host sshd-session[2]: Invalid user oracle from 198.51.100.4 port 4242\n\
                   2026-11-22T10:02:00+00:00 host sshd[3]: Accepted publickey for alice from 192.0.2.10\n";
        let f = parse_failed(log);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].source.as_str(), f[0].count), ("203.0.113.9", 2));
        assert_eq!(f[0].users, vec!["root", "admin"]);
        assert_eq!(f[1].users, vec!["oracle"]);
    }

    /// Each password field state.
    #[test]
    fn shadow_states() {
        assert_eq!(password_state(""), "EMPTY");
        assert_eq!(password_state("!$6$x"), "locked");
        assert_eq!(password_state("*"), "disabled");
        assert_eq!(password_state("$y$j9T$abc"), "set");
    }

    /// who -u lines, with and without a remote host, and a short line skipped.
    #[test]
    fn who_sessions() {
        let v = parse_who("root     pts/0        2026-12-07 19:00 00:05       12345 (10.0.0.5)\nalice    tty1         2026-12-07 08:12   .          911\nbroken line\n");
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].user.as_str(), v[0].line.as_str(), v[0].from.as_str(), v[0].idle.as_str(), v[0].pid.as_str()), ("root", "pts/0", "10.0.0.5", "00:05", "12345"));
        assert_eq!((v[1].from.as_str(), v[1].since.as_str(), v[1].idle.as_str()), ("", "2026-12-07 08:12", "."));
    }

    /// Login shells: nologin, false and the old halt/shutdown/sync accounts give no login.
    #[test]
    fn login_shells() {
        for sh in ["/bin/bash", "/usr/bin/zsh", "/usr/bin/git-shell", "/bin/sh"] {
            assert!(login_shell(sh), "{sh}");
        }
        for sh in ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/bin/sync", "/sbin/shutdown", "/sbin/halt", ""] {
            assert!(!login_shell(sh), "{sh}");
        }
    }

    /// The binary records read without their tools: lastlog at UID * 292 (sparse, short files
    /// and never-logged-in zeros), wtmp's USER_PROCESS records with the newest per account.
    #[test]
    fn binary_login_records() {
        let dir = std::env::temp_dir().join(format!("cp-lastlog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lastlog");
        let mut ll = vec![0u8; LASTLOG_REC * 1002];
        ll[1000 * LASTLOG_REC..1000 * LASTLOG_REC + 4].copy_from_slice(&1_765_000_000i32.to_ne_bytes());
        std::fs::write(&path, &ll).unwrap();
        let uids = [("alice".to_string(), 1000), ("bob".to_string(), 1001), ("far".to_string(), 70_000)];
        let m = read_lastlog_file(path.to_str().unwrap(), &uids).unwrap();
        assert_eq!(m.get("alice"), Some(&1_765_000_000));
        assert!(!m.contains_key("bob"), "zero: never logged in");
        assert!(!m.contains_key("far"), "past the end of the file");
        assert!(read_lastlog_file(dir.join("none").to_str().unwrap(), &uids).is_none(), "no file: nothing read");
        let _ = std::fs::remove_dir_all(&dir);
        let rec = |kind: i16, user: &str, t: i32| {
            let mut r = vec![0u8; UTMP_REC];
            r[0..2].copy_from_slice(&kind.to_ne_bytes());
            r[44..44 + user.len()].copy_from_slice(user.as_bytes());
            r[340..344].copy_from_slice(&t.to_ne_bytes());
            r
        };
        let w = [rec(2, "reboot", 1_700_000_000), rec(7, "alice", 1_700_000_100), rec(8, "", 1_700_000_200), rec(7, "alice", 1_760_000_000), rec(7, "carol", 1_750_000_000)].concat();
        let m = parse_wtmp(&w);
        assert_eq!((m.get("alice"), m.get("carol"), m.get("reboot")), (Some(&1_760_000_000), Some(&1_750_000_000), None));
        assert!(parse_wtmp(&w[..UTMP_REC - 1]).is_empty(), "a torn record is skipped");
        // the tail of a long file: whole records, the newest ones
        let dir2 = std::env::temp_dir().join(format!("cp-wtmp-{}", std::process::id()));
        std::fs::create_dir_all(&dir2).unwrap();
        let wp = dir2.join("wtmp");
        std::fs::write(&wp, &w).unwrap();
        let tail = read_tail(wp.to_str().unwrap(), (UTMP_REC * 2 + 10) as u64, UTMP_REC).unwrap();
        assert_eq!(tail.len(), UTMP_REC * 2, "two whole records");
        assert_eq!(parse_wtmp(&tail).get("carol"), Some(&1_750_000_000));
        assert_eq!(read_tail(wp.to_str().unwrap(), 1 << 20, UTMP_REC).unwrap().len(), w.len(), "a short file whole");
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// lastlog's table as Ubuntu 24.04 and AlmaLinux 9 print it, and last -F's history.
    #[test]
    fn login_records() {
        // a fixed offset, so the test doesn't depend on the local time zone
        assert_eq!(parse_login_date("Fri Dec 11 18:24:30 +0000 2026"), Some(1_797_013_470));
        assert_eq!(parse_login_date("Dec 11 18:24:30 -0130 2026"), Some(1_797_013_470 + 5400));
        assert_eq!(parse_login_date("Fri Dec 11 18:24 2026"), None);
        let ll = "Username         Port     From   Latest\n\
root          **Never logged in**\n\
alice            pts/0    127.0.0.1               Fri Dec 11 18:24:30 +0000 2026\n\
bob              tty1           Mon Mar  2 09:00:00 +0100 2026\n";
        let m = parse_lastlog(ll);
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(m["alice"], 1_797_013_470);
        assert_eq!(m["bob"], parse_login_date("Mar 2 08:00:00 +0000 2026").unwrap());
        let last = "alice    pts/0        127.0.0.1        Fri Dec 11 18:24:30 2026 - Fri Dec 11 18:24:30 2026  (00:00)\n\
  alice    pts/1        10.0.0.9         Thu Dec 10 08:00:00 2026 - crash   (1+00:00)\n\
  reboot   system boot  6.18.44-fc-v1523 Fri Dec 11 18:23:47 2026   still running\n\
  \n\
  wtmp begins Fri Dec 11 18:23:47 2026\n";
        let h = parse_last(last);
        assert_eq!(h.len(), 1, "reboot and the trailer aren't logins: {h:?}");
        assert_eq!(h["alice"], parse_login_date("Fri Dec 11 18:24:30 2026").unwrap(), "the newest of the two");
    }

    /// sudo user specifications: Defaults, aliases and includes left out; NOPASSWD seen; the
    /// file each came from kept.
    #[test]
    fn sudo_rule_lines() {
        let lines: Vec<String> = [
            "== /etc/sudoers",
            "  Defaults env_reset",
            "  Defaults:root !secure_path",
            "  User_Alias ADMINS = alice, bob",
            "  root ALL=(ALL:ALL) ALL",
            "  %sudo ALL=(ALL:ALL) ALL",
            "  @includedir /etc/sudoers.d",
            "== /etc/sudoers.d/deploy",
            "  deploy ALL=(ALL) NOPASSWD: ALL",
            "== /etc/sudoers.d/broken: PermissionDenied (root needed)",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let r = parse_sudo_rules(&lines);
        assert_eq!(r.len(), 3, "{r:?}");
        assert_eq!((r[1].who.as_str(), r[1].what.as_str(), r[1].nopasswd), ("%sudo", "ALL=(ALL:ALL) ALL", false));
        assert_eq!((r[2].who.as_str(), r[2].nopasswd, r[2].file.as_str()), ("deploy", true, "/etc/sudoers.d/deploy"));
    }
}
