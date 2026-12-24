// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The public keys that may log in to each account (~/.ssh/authorized_keys): listing them with
//! their fingerprints, adding one, removing one, and fixing the permissions sshd insists on.
//!
//! | What | How | Reference |
//! |---|---|---|
//! | a key line | `[options] type base64 [comment]` | sshd(8), AUTHORIZED_KEYS FILE FORMAT |
//! | its fingerprint | SHA256 of the decoded key, base64 without padding, as `ssh-keygen -l` prints it | ssh-keygen(1) -E sha256 (the default) |
//! | permissions | sshd refuses keys in a file or ~/.ssh writable by others (StrictModes yes) | sshd_config(5), StrictModes |
//! | the key this session used | sshd logs `Accepted publickey for USER from ADDR port PORT ssh2: TYPE SHA256:...`; $SSH_CONNECTION names ADDR and PORT | sshd(8), ssh(1) ENVIRONMENT |

use crate::engine::{Plan, Step};

/// The key types sshd accepts in authorized_keys (sshd(8), AUTHORIZED_KEYS FILE FORMAT; `ssh -Q
/// key` of OpenSSH 10.6 adds the hybrid ML-DSA-44 + Ed25519 type). A type not listed is still
/// found when the key data names it ([`self_describing`]).
const TYPES: [&str; 17] = [
    "ssh-ed25519",
    "ssh-mldsa44-ed25519",
    "ssh-mldsa44-ed25519-cert",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
];

/// One key of an authorized_keys file.
#[derive(Clone, Debug, PartialEq)]
pub struct Key {
    /// The options before the key (from="...", command="..."), empty for none.
    pub options: String,
    /// ssh-ed25519, ssh-rsa...
    pub kind: String,
    /// "SHA256:..." as ssh-keygen -l prints it.
    pub fingerprint: String,
    /// The comment after the key (often user@host).
    pub comment: String,
    /// The line as it is in the file.
    pub line: String,
}

/// Standard base64 (RFC 4648 section 4), padding optional.
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        if chunk.len() == 1 {
            return None;
        }
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Standard base64 without padding (how OpenSSH prints SHA256 fingerprints).
pub fn b64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..chunk.len() + 1 {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

/// A line of authorized_keys as a key, or why it isn't one. The key type is found as the
/// first word that is one (options may come before it), its data must decode, and the type
/// written inside the data must match.
pub fn parse_line(line: &str) -> Result<Key, String> {
    let line = line.trim();
    if line.contains("PRIVATE KEY") {
        return Err("that is a private key: paste the public key (the .pub file) instead, and keep the private one secret".into());
    }
    // options may hold quoted spaces: find the type among the words, parted by spaces and tabs as
    // sshd parts them (sshkey_read)
    let words: Vec<&str> = line.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
    let at = words
        .iter()
        .position(|w| TYPES.contains(w))
        .or_else(|| (0..words.len().saturating_sub(1)).find(|&i| self_describing(words[i], words[i + 1])))
        .ok_or("not a public key line: it starts with a type such as ssh-ed25519 or ssh-rsa, then the key")?;
    // what stands around the key, as it is written
    let place = |i: usize| words[i].as_ptr() as usize - line.as_ptr() as usize;
    let kind = words[at];
    let data = words.get(at + 1).copied().unwrap_or("");
    let blob = b64_decode(data).filter(|b| b.len() > 4).ok_or("the key data after the type isn't valid base64")?;
    let n = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    if blob.get(4..4 + n) != Some(kind.as_bytes()) {
        return Err(format!("the key data isn't a {kind} key (it was cut short or mixed up)"));
    }
    let digest = sha2_digest(&blob);
    Ok(Key { options: line[..place(at)].trim_end().to_string(), kind: kind.into(), fingerprint: format!("SHA256:{}", b64_encode(&digest)), comment: if words.len() > at + 2 { line[place(at + 2)..].to_string() } else { String::new() }, line: line.to_string() })
}

/// Whether `word` is a key type that `data` (base64) names as its own: how a type newer than
/// [`TYPES`] is still recognised, since a key blob starts with its type.
fn self_describing(word: &str, data: &str) -> bool {
    let plausible = word.len() >= 7 && word.len() <= 64 && word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-@.".contains(c)) && word.contains('-');
    plausible
        && b64_decode(data).is_some_and(|b| {
            b.len() > 4 + word.len() && u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize == word.len() && &b[4..4 + word.len()] == word.as_bytes()
        })
}

/// SHA-256 of `data`, as bytes.
fn sha2_digest(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

/// The keys of a file's text: every line that parses (comments and blanks skipped; for the rest see
/// [`unrecognised`]).
pub fn keys(text: &str) -> Vec<Key> {
    text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).filter_map(|l| parse_line(l).ok()).collect()
}

/// The lines that are neither a comment nor a key this reads, with their numbers: listed beside the keys,
/// so that a way in isn't left out because it is written in a way unknown here.
pub fn unrecognised(text: &str) -> Vec<(usize, String)> {
    text.lines().enumerate().map(|(i, l)| (i + 1, l.trim())).filter(|(_, l)| !l.is_empty() && !l.starts_with('#') && parse_line(l).is_err()).map(|(i, l)| (i, l.to_string())).collect()
}

/// This SSH session's connection, "CLIENT PORT SERVER PORT", as sshd set it in $SSH_CONNECTION (ssh(1),
/// ENVIRONMENT). sudo takes it out of the environment (env_reset, sudoers(5)), and the panel is usually
/// run through sudo: then the nearest ancestor that has it, which is sudo itself. What it says is what the
/// account set there, so it serves to refuse and to warn (this key, this interface carries your
/// session); for which port to leave open, see [`checked_connection`].
pub fn ssh_connection() -> Option<String> {
    std::env::var("SSH_CONNECTION").ok().filter(|v| !v.is_empty()).or_else(|| {
        let parent = |pid: u32| crate::sys::proc::parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?).and_then(|s| u32::try_from(s.2).ok());
        ancestor_connection(std::process::id(), &parent, &|pid| std::fs::read(format!("/proc/{pid}/environ")).ok())
    })
}

/// SSH_CONNECTION in the environment of the nearest ancestor of `pid` that has one. `parent` and
/// `environ` read /proc.
fn ancestor_connection(pid: u32, parent: &dyn Fn(u32) -> Option<u32>, environ: &dyn Fn(u32) -> Option<Vec<u8>>) -> Option<String> {
    let mut pid = pid;
    // deeper than any session nests, and an end to a loop of reused PIDs
    for _ in 0..64 {
        pid = parent(pid).filter(|p| *p > 1)?;
        let env = environ(pid).unwrap_or_default();
        if let Some(v) = env.split(|b| *b == 0).find_map(|v| v.strip_prefix(b"SSH_CONNECTION=")).filter(|v| !v.is_empty()) {
            return String::from_utf8(v.to_vec()).ok();
        }
    }
    None
}

/// [`ssh_connection`] for a choice that opens something (the port a firewall rule set always allows): one
/// from an ancestor's environment counts only while the kernel shows that connection, with sshd at this
/// end of it. `conns`: the connections with the process holding each ([`crate::sys::net::sockets`]).
pub fn checked_connection(conns: &[crate::sys::net::Listener]) -> Option<String> {
    std::env::var("SSH_CONNECTION").ok().or_else(|| ssh_connection().filter(|c| is_ssh_connection(c, conns)))
}

/// Whether `conn` is one of `conns`, held by sshd (sshd-session since OpenSSH 9.8).
fn is_ssh_connection(conn: &str, conns: &[crate::sys::net::Listener]) -> bool {
    let [client, client_port, _, port] = conn.split_whitespace().collect::<Vec<_>>()[..] else { return false };
    conns.iter().any(|c| {
        let (addr, p) = c.remote.rsplit_once(':').unwrap_or_default();
        let addr = addr.trim_matches(['[', ']']);
        c.proto.starts_with("tcp") && c.port.to_string() == port && p == client_port && addr.strip_prefix("::ffff:").unwrap_or(addr) == client && c.process.split_once('/').is_some_and(|(_, n)| n.starts_with("sshd"))
    })
}

/// The fingerprint the SSH session this panel runs in logged in with, if it used a key: the
/// sshd log line for the address and port of [`ssh_connection`].
pub fn session_key() -> Option<String> {
    let conn = ssh_connection()?;
    let mut w = conn.split_whitespace();
    let (addr, port) = (w.next()?.to_string(), w.next()?.to_string());
    let o = crate::util::run(&["journalctl", "-q", "--no-pager", "-o", "cat", "-t", "sshd", "-t", "sshd-session", "-n", "20000"]);
    session_key_in(&o.out, &addr, &port)
}

/// [`session_key`] on log text.
pub fn session_key_in(log: &str, addr: &str, port: &str) -> Option<String> {
    let needle = format!(" from {addr} port {port} ");
    log.lines().rev().filter(|l| l.starts_with("Accepted publickey") && l.contains(&needle)).find_map(|l| l.split_whitespace().find(|w| w.starts_with("SHA256:")).map(str::to_string))
}

/// An account's uid, primary gid and home, from the password database.
pub fn owner(user: &str) -> Option<(u32, u32, String)> {
    let c = std::ffi::CString::new(user).ok()?;
    // SAFETY: getpwnam returns a pointer into static storage or null; it is read at once.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    // SAFETY: pw is non-null and points to a valid passwd record.
    let (uid, gid, dir) = unsafe { ((*pw).pw_uid, (*pw).pw_gid, std::ffi::CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned()) };
    Some((uid, gid, dir))
}

/// Where `user`'s keys go: ~/.ssh/authorized_keys.
pub fn path_for(home: &str) -> String {
    format!("{}/.ssh/authorized_keys", home.trim_end_matches('/'))
}

/// The text of the authorized_keys file at `path`, None when there is none. One that can't be read (a
/// user's own file, a comment that isn't UTF-8) is an error: taken for a missing file, adding a key
/// would write a new one with that key alone.
pub fn read(path: &str) -> Result<Option<String>, String> {
    match crate::util::read_text(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(crate::util::unreadable(path, &e)),
    }
}

/// The plan that adds `line` to `user`'s authorized_keys (`existing` is the file's text, None
/// when it doesn't exist): ~/.ssh made 0700 if missing, the file written 0600, both owned by
/// the account.
pub fn add_plan(user: &str, uid: u32, gid: u32, home: &str, existing: Option<&str>, line: &str) -> Result<Plan, String> {
    let k = parse_line(line)?;
    let text = existing.unwrap_or("");
    if keys(text).iter().any(|x| x.fingerprint == k.fingerprint) {
        return Err(format!("{user} already has this key ({})", k.fingerprint));
    }
    let dir = format!("{}/.ssh", home.trim_end_matches('/'));
    let path = path_for(home);
    let mut p = Plan::new(format!("Let a {} key log in as {user}", k.kind), "users");
    if !std::path::Path::new(&dir).exists() {
        p.steps.push(Step::Mkdir { path: dir.clone(), mode: 0o700 });
        p.steps.push(Step::Chown { path: dir.clone(), uid, gid });
    }
    let mut new = text.to_string();
    if !new.is_empty() && !new.ends_with('\n') {
        new.push('\n');
    }
    new.push_str(&k.line);
    new.push('\n');
    p.steps.push(Step::Write { path: path.clone(), content: new, mode: 0o600 });
    if existing.is_none() {
        p.steps.push(Step::Chown { path: path.clone(), uid, gid });
    }
    p.notes.push(format!("fingerprint {}{}", k.fingerprint, if k.comment.is_empty() { String::new() } else { format!(" ({})", k.comment) }));
    if !k.options.is_empty() {
        p.notes.push(format!("with options: {}", k.options));
    }
    p.notes.push("sshd reads the file at each login: nothing restarts".into());
    Ok(p)
}

/// The plan that removes the key with `fingerprint` from `path`. Refused for the key this
/// session logged in with (`session`).
pub fn remove_plan(user: &str, path: &str, text: &str, fingerprint: &str, session: Option<&str>) -> Result<Plan, String> {
    if session == Some(fingerprint) {
        return Err("this is the key your SSH session logged in with: removing it could lock you out (log in with another key first)".into());
    }
    let mut removed = 0;
    let kept: String = text
        .lines()
        .filter(|l| {
            let gone = parse_line(l).is_ok_and(|k| k.fingerprint == fingerprint);
            removed += usize::from(gone);
            !gone
        })
        .map(|l| format!("{l}\n"))
        .collect();
    if removed == 0 {
        return Err("that key is no longer in the file".into());
    }
    let left = keys(&kept).len();
    let mut p = Plan::new(format!("Stop key {} logging in as {user}", crate::util::ellipsize(fingerprint, 24)), "users").step(Step::Write { path: path.to_string(), content: kept, mode: 0o600 });
    if left == 0 {
        p.notes.push(format!("{user} has no other key here: logins by key stop until one is added"));
    }
    Ok(p)
}

/// The plan that gives ~/.ssh and authorized_keys the owner and modes sshd's StrictModes wants.
pub fn fix_plan(user: &str, uid: u32, gid: u32, home: &str) -> Plan {
    let dir = format!("{}/.ssh", home.trim_end_matches('/'));
    let path = path_for(home);
    Plan::new(format!("Fix the SSH key permissions of {user}"), "users")
        .step(Step::Chown { path: dir.clone(), uid, gid })
        .step(Step::Chmod { path: dir, mode: 0o700 })
        .step(Step::Chown { path: path.clone(), uid, gid })
        .step(Step::Chmod { path, mode: 0o600 })
        .note("sshd ignores keys in a file or ~/.ssh that others can write (StrictModes)")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys that can't be read are an error, not an account without keys: to a user, every other
    /// account looked as if nobody could log in to it with a key, and adding a key to a file with a
    /// Latin-1 comment wrote a new file without the old keys.
    #[test]
    fn unreadable_keys_are_not_no_keys() {
        let dir = std::env::temp_dir().join(format!("cp-authkeys-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        assert_eq!(read(dir.join("missing").to_str().unwrap()), Ok(None));
        std::fs::write(dir.join("keys"), "x\n").unwrap();
        assert_eq!(read(dir.join("keys").to_str().unwrap()), Ok(Some("x\n".into())));
        std::fs::write(dir.join("latin1"), b"ssh-ed25519 AAAA Jos\xe9\n").unwrap();
        assert!(read(dir.join("latin1").to_str().unwrap()).is_err());
        // a directory in its place can't be read by root either
        let e = read(dir.join("d").to_str().unwrap()).unwrap_err();
        assert!(e.contains("can't be read"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // a real ed25519 public key, generated for this test (its private half was thrown away);
    // the fingerprint was computed apart, with Python's hashlib, the way ssh-keygen -l does
    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEmhJIweP+oCIdLjx5WLQ0Ye+9HbSP/gRjIDk3UWUQH9 admin@laptop";
    const ED_FP: &str = "SHA256:0CplZWvh7mY5pho5XIPHnxfjxJ2vmwxQAdz5yP/YfjM";

    /// Parsing, fingerprints and refusals.
    #[test]
    fn parses_keys() {
        let k = parse_line(ED).unwrap();
        assert_eq!((k.kind.as_str(), k.comment.as_str(), k.options.as_str()), ("ssh-ed25519", "admin@laptop", ""));
        assert_eq!(k.fingerprint, ED_FP);
        let o = parse_line(&format!("from=\"10.0.0.0/8\",no-pty {ED}")).unwrap();
        assert_eq!((o.options.as_str(), o.fingerprint.as_str()), ("from=\"10.0.0.0/8\",no-pty", k.fingerprint.as_str()));
        assert!(parse_line("-----BEGIN OPENSSH PRIVATE KEY-----").unwrap_err().contains("private"));
        // an ed25519 key labelled ssh-rsa
        assert!(parse_line("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIEmhJIweP+oCIdLjx5WLQ0Ye+9HbSP/gRjIDk3UWUQH9").is_err());
        assert!(parse_line("hello world").is_err());
        assert_eq!(b64_encode(b"hello"), "aGVsbG8");
        assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
        // OpenSSH 10.6's hybrid type, and a type newer than the list: found because the data
        // names it; a word whose data names another type isn't
        let blob = |t: &str| {
            let mut b = (t.len() as u32).to_be_bytes().to_vec();
            b.extend(t.as_bytes());
            b.extend([0, 0, 0, 4, 1, 2, 3, 4]);
            b64_encode(&b)
        };
        let ml = parse_line(&format!("ssh-mldsa44-ed25519 {} pq@lab", blob("ssh-mldsa44-ed25519"))).unwrap();
        assert_eq!((ml.kind.as_str(), ml.comment.as_str()), ("ssh-mldsa44-ed25519", "pq@lab"));
        let future = parse_line(&format!("restrict ssh-newtype-2030@openssh.com {} f@lab", blob("ssh-newtype-2030@openssh.com"))).unwrap();
        assert_eq!((future.kind.as_str(), future.options.as_str()), ("ssh-newtype-2030@openssh.com", "restrict"));
        assert!(parse_line(&format!("ssh-other-type {}", blob("ssh-newtype-2030@openssh.com"))).is_err());
    }

    /// The session's key from the sshd log.
    #[test]
    fn finds_the_session_key() {
        let log = "Accepted publickey for root from 10.0.0.5 port 50000 ssh2: ED25519 SHA256:old\nAccepted publickey for root from 10.0.0.5 port 50022 ssh2: ED25519 SHA256:abc\n";
        assert_eq!(session_key_in(log, "10.0.0.5", "50022"), Some("SHA256:abc".into()));
        assert_eq!(session_key_in(log, "10.0.0.6", "50022"), None);
    }

    /// The connection when sudo dropped SSH_CONNECTION from the environment: the first ancestor that has it,
    /// sudo's own environment being its caller's. Nobody has it: a local session.
    #[test]
    fn the_connection_survives_sudo() {
        let conn = "192.0.2.7 50122 192.0.2.1 22";
        // ctrlpanel (50) < sudo (40) < bash (30) < sshd (20) < init
        let parent = |pid: u32| match pid { 50 => Some(40), 40 => Some(30), 30 => Some(20), 20 => Some(1), _ => None };
        let env = |has: &'static [(u32, &'static str)]| move |pid: u32| has.iter().find(|(p, _)| *p == pid).map(|(_, e)| e.as_bytes().to_vec());
        assert_eq!(ancestor_connection(50, &parent, &env(&[(40, "TERM=xterm\0SSH_CONNECTION=192.0.2.7 50122 192.0.2.1 22\0")])).as_deref(), Some(conn));
        assert_eq!(ancestor_connection(50, &parent, &env(&[(40, "TERM=xterm\0"), (30, "SSH_CONNECTION=192.0.2.7 50122 192.0.2.1 22\0"), (20, "SSH_CONNECTION=10.0.0.1 1 10.0.0.2 22\0")])).as_deref(), Some(conn), "the nearest one");
        assert_eq!(ancestor_connection(50, &parent, &env(&[(40, "XSSH_CONNECTION=1 2 3 4\0")])), None);
        assert_eq!(ancestor_connection(50, &|p| Some(p), &env(&[])), None, "a loop ends");
        // which port a firewall rule set always allows may not come from an ancestor's word alone: the
        // kernel must show that connection, with sshd at this end
        let l = |remote: &str, port: u16, process: &str| crate::sys::net::Listener { proto: "tcp".into(), local: format!("192.0.2.1:{port}"), remote: remote.into(), state: "ESTABLISHED".into(), process: process.into(), port, exposed: true };
        assert!(is_ssh_connection(conn, &[l("192.0.2.7:50122", 22, "900/sshd-session")]));
        assert!(is_ssh_connection("2001:db8::7 50122 2001:db8::1 22", &[l("[2001:db8::7]:50122", 22, "900/sshd")]));
        assert!(is_ssh_connection(conn, &[l("[::ffff:192.0.2.7]:50122", 22, "900/sshd")]));
        assert!(!is_ssh_connection(conn, &[]) && !is_ssh_connection("x", &[l("192.0.2.7:50122", 22, "900/sshd")]));
        assert!(!is_ssh_connection("192.0.2.7 50122 192.0.2.1 5432", &[l("192.0.2.7:50122", 5432, "77/postgres")]), "not SSH");
        assert!(!is_ssh_connection(conn, &[l("192.0.2.7:50123", 22, "900/sshd")]), "another connection");
    }

    /// Tabs part a line's fields as spaces do (OpenSSH's sshkey_read and skip_space): a key written with them
    /// logs in, so it is listed, counted and removable. What isn't understood is listed as that, not
    /// left out.
    #[test]
    fn a_key_written_with_tabs_is_seen() {
        let tab = ED.replace(' ', "\t");
        let text = format!("# ann's\n\n{tab}\n");
        assert_eq!(keys(&text).iter().map(|k| (k.fingerprint.as_str(), k.comment.as_str(), k.line.as_str())).collect::<Vec<_>>(), [(ED_FP, "admin@laptop", tab.as_str())]);
        let o = parse_line(&format!("from=\"10.0.0.0/8\",command=\"a  b\"\t{}", ED.replacen(' ', " \t ", 1))).unwrap();
        assert_eq!((o.options.as_str(), o.fingerprint.as_str()), ("from=\"10.0.0.0/8\",command=\"a  b\"", ED_FP));
        assert!(add_plan("ann", 1000, 1000, "/home/ann", Some(&text), ED).unwrap_err().contains("already"));
        let p = remove_plan("ann", "/x", &text, ED_FP, None).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if content == "# ann's\n\n"));
        assert!(unrecognised(&text).is_empty());
        assert_eq!(unrecognised(&format!("{text}ssh-rsa AAAA cut@short\n  # x\ncommand=\"x\" \n")), [(4, "ssh-rsa AAAA cut@short".to_string()), (6, "command=\"x\"".to_string())]);
    }

    /// Adding, a duplicate, removing, and the lockout refusal.
    #[test]
    fn plans() {
        let p = add_plan("ann", 1000, 1000, "/nonexistent/ann", None, ED).unwrap();
        assert!(matches!(&p.steps[0], Step::Mkdir { path, mode: 0o700 } if path == "/nonexistent/ann/.ssh"));
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, mode: 0o600, .. } if path == "/nonexistent/ann/.ssh/authorized_keys")));
        let text = format!("# keys\n{ED}\n");
        assert!(add_plan("ann", 1000, 1000, "/home/ann", Some(&text), ED).unwrap_err().contains("already"));
        let fp = parse_line(ED).unwrap().fingerprint;
        let p = remove_plan("ann", "/home/ann/.ssh/authorized_keys", &text, &fp, None).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if content == "# keys\n"));
        assert!(p.notes.iter().any(|n| n.contains("no other key")));
        assert!(remove_plan("ann", "/x", &text, &fp, Some(&fp)).unwrap_err().contains("lock you out"));
    }
}
