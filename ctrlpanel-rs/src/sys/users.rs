//! Users and authentication: accounts (with shadow status when root), groups and the
//! privileged ones, sudo rules, SSH authorized keys, recent logins and failed logins.

use std::collections::HashMap;

use crate::util::{read, run, sanitize, sanitize_lines, which};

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
        match std::fs::read_to_string(&f) {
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

/// One authorized_keys file.
#[derive(Clone, Debug, Default)]
pub struct KeyFile {
    /// The account it belongs to.
    pub user: String,
    /// Where it is.
    pub path: String,
    /// A fingerprint per key (ssh-keygen -l), or the shortened lines when ssh-keygen isn't
    /// installed; then the option prefixes, if any.
    pub keys: Vec<String>,
    /// Why it couldn't be read.
    pub error: Option<String>,
}

/// The authorized_keys and authorized_keys2 files (sshd's default AuthorizedKeysFile) of root
/// and the human accounts. Other AuthorizedKeysFile locations aren't looked at.
pub fn authorized_keys(accts: &[Account]) -> Vec<KeyFile> {
    let mut out = Vec::new();
    for a in accts.iter().filter(|a| a.human || a.uid == 0) {
        for name in ["authorized_keys", "authorized_keys2"] {
            let path = format!("{}/.ssh/{name}", a.home);
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let fp = if which("ssh-keygen") { run(&["ssh-keygen", "-lf", &path]).out } else { String::new() };
                    let mut keys: Vec<String> = fp.lines().map(sanitize).collect();
                    // A line that doesn't start with a key type starts with options (from="...",
                    // command="..."), which change what the key may do: they are shown on their own.
                    let options: Vec<String> = text
                        .lines()
                        .filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with("ssh-") && !l.starts_with("ecdsa-") && !l.starts_with("sk-"))
                        .map(|l| format!("  options: {}", sanitize(&crate::util::ellipsize(l, 80))))
                        .collect();
                    if keys.is_empty() {
                        keys = text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(|l| sanitize(&crate::util::ellipsize(l, 60))).collect();
                    }
                    keys.extend(options);
                    out.push(KeyFile { user: a.name.clone(), path: sanitize(&path), keys, error: None });
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    out.push(KeyFile { user: a.name.clone(), path: sanitize(&path), keys: vec![], error: Some("permission denied (root needed)".into()) });
                }
                Err(_) => {}
            }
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
    let stat = crate::util::read(&format!("/proc/{pid}/stat"));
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
}
