// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! SSH key pairs: the private keys in each account's ~/.ssh (what the account logs in to other
//! machines with) and this server's host keys. Listing them with what matters (type and size,
//! fingerprint, whether a passphrase protects them, permissions, where they log in here), making
//! one, importing one by paste, copying the public half, exporting a copy of the private half,
//! setting its passphrase and deleting it.
//!
//! A passphrase never passes through ctrlpanel: making a key and changing its passphrase hand the
//! terminal to ssh-keygen, run as the account (the way `passwd` is run). A private key the panel
//! writes (an import, an exported copy) is never shown in a preview, and the change history keeps
//! only its hash ([`crate::engine::is_private_key`]); deleting one is one-way, as a backup would
//! be one more copy of it.
//!
//! | What | How | Reference |
//! |---|---|---|
//! | OpenSSH's key file | "openssh-key-v1\0", cipher, KDF, the public key in the clear, then the (maybe encrypted) private part with the comment | OpenSSH PROTOCOL.key |
//! | the wire encoding of keys | uint32 length-prefixed strings and mpints | RFC 4251 section 5 |
//! | older formats | PEM "RSA/EC PRIVATE KEY" (encrypted when Proc-Type: 4,ENCRYPTED), PKCS#8 "PRIVATE KEY" / "ENCRYPTED PRIVATE KEY" | RFC 7468; ssh-keygen(1) -m |
//! | the public key of a PEM key | `ssh-keygen -y -P "" -f FILE` (an empty passphrase given, so it never prompts) | ssh-keygen(1) -y |
//! | permissions | ssh refuses a private key others can read; ~/.ssh 0700, the key 0600, the .pub 0644 | ssh(1) FILES |
//! | key types | ed25519 the default; RSA 4096 for old peers; ECDSA P-256/P-384 where NIST curves are required; DSA removed in OpenSSH 10.0 | ssh-keygen(1) -t; OpenSSH 10.0 release notes |
//! | SSHFP records | algorithm 1 RSA, 3 ECDSA, 4 Ed25519; type 2 SHA-256 of the key blob, hex | RFC 4255, RFC 6594, RFC 7479 |

use crate::engine::{Plan, Step};
use crate::sys::sshkeys::{b64_decode, b64_encode, parse_line};

/// Files in ~/.ssh that are never key pairs.
const NOT_KEYS: [&str; 8] = ["authorized_keys", "authorized_keys2", "known_hosts", "known_hosts.old", "config", "environment", "rc", "allowed_signers"];

/// The most of a file read when looking for keys: key files are a few KiB.
const MAX_KEY_FILE: u64 = 64 << 10;

/// How bad a finding about a key is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sev {
    /// ssh refuses it or it is unsafe (red).
    Bad,
    /// worth knowing (yellow).
    Warn,
}

/// A key pair (or a public key left without its private half, or a host key).
#[derive(Clone, Debug, Default)]
pub struct Pair {
    /// The account it belongs to; empty for this server's host keys.
    pub user: String,
    /// The private key's path; empty when only the .pub is there.
    pub path: String,
    /// The public key's path; empty when there is none.
    pub pub_path: String,
    /// ssh-ed25519, ssh-rsa...; empty when it can't be told (an encrypted PEM key without a .pub).
    pub kind: String,
    /// The key size in bits (RSA's modulus, the curve), 0 unknown.
    pub bits: u32,
    /// "SHA256:..." as ssh-keygen -l prints it; empty when unknown.
    pub fingerprint: String,
    /// The comment (often user@host).
    pub comment: String,
    /// OpenSSH, PEM (RSA), PKCS#8..., "public key only", "host key".
    pub format: String,
    /// Whether a passphrase protects it (None: no private key here, or the format can't say).
    pub encrypted: Option<bool>,
    /// The private key's permission bits (the .pub's when there is no private key).
    pub mode: u32,
    /// The private key file's owner.
    pub uid: u32,
    /// "TYPE BASE64 COMMENT": the line for authorized_keys; empty when unknown.
    pub public_line: String,
    /// When the file was last changed (seconds since 1970).
    pub mtime: i64,
    /// What is wrong with it, worst first.
    pub problems: Vec<(Sev, String)>,
}

impl Pair {
    /// The file name in ~/.ssh (or /etc/ssh), which the CLI and the forms call it by.
    pub fn name(&self) -> String {
        let p = if self.path.is_empty() { self.pub_path.trim_end_matches(".pub") } else { &self.path };
        p.rsplit('/').next().unwrap_or(p).to_string()
    }

    /// Whether this is one of the server's host keys (read only here).
    pub fn is_host(&self) -> bool {
        self.user.is_empty()
    }

    /// The type without OpenSSH's prefixes and suffixes, with its size: "ed25519", "rsa 4096".
    pub fn kind_label(&self) -> String {
        let k = self.kind.trim_start_matches("ssh-").trim_end_matches("@openssh.com").replace("ecdsa-sha2-nistp", "ecdsa p");
        match (k.as_str(), self.bits) {
            ("", _) => "?".into(),
            (k, b) if b > 0 && (k == "rsa" || k == "dss") => format!("{k} {b}"),
            (k, _) => k.to_string(),
        }
    }
}

/// A private key read from its text.
#[derive(Clone, Debug, PartialEq)]
pub struct Private {
    /// OpenSSH, PEM (RSA), PEM (EC), PKCS#8.
    pub format: &'static str,
    /// Whether a passphrase protects it.
    pub encrypted: bool,
    /// The public key's wire blob, when the file holds it in the clear (OpenSSH's format does).
    pub blob: Option<Vec<u8>>,
    /// The comment, when the file is OpenSSH's and not encrypted.
    pub comment: String,
}

/// A reader of SSH wire-format data (RFC 4251 section 5).
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    /// A big-endian uint32.
    fn u32(&mut self) -> Option<u32> {
        let (h, t) = (self.0.get(..4)?, self.0.get(4..)?);
        self.0 = t;
        Some(u32::from_be_bytes([h[0], h[1], h[2], h[3]]))
    }

    /// A length-prefixed string (or mpint).
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let (h, t) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = t;
        Some(h)
    }

    /// One byte.
    fn byte(&mut self) -> Option<u8> {
        let (h, t) = self.0.split_first()?;
        self.0 = t;
        Some(*h)
    }
}

/// Standard base64 with padding, as .pub files write it.
pub fn b64_padded(data: &[u8]) -> String {
    let mut s = b64_encode(data);
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    s
}

/// The key type written at the start of a public key blob.
pub fn blob_kind(blob: &[u8]) -> Option<String> {
    Wire(blob).string().and_then(|k| std::str::from_utf8(k).ok()).map(str::to_string)
}

/// The size of the key in a public key blob: RSA's and DSA's modulus in bits, the curve's size,
/// 256 for Ed25519; 0 when unknown.
pub fn key_bits(blob: &[u8]) -> u32 {
    let mut w = Wire(blob);
    let Some(kind) = w.string() else { return 0 };
    let mpint_bits = |m: &[u8]| {
        let m: Vec<u8> = m.iter().copied().skip_while(|b| *b == 0).collect();
        m.first().map_or(0, |b| (m.len() as u32 - 1) * 8 + (8 - b.leading_zeros()))
    };
    match kind {
        b"ssh-rsa" | b"ssh-rsa-cert-v01@openssh.com" => {
            let _e = w.string();
            w.string().map_or(0, mpint_bits)
        }
        b"ssh-dss" => w.string().map_or(0, mpint_bits),
        k if k.starts_with(b"ecdsa-sha2-nistp") || k.starts_with(b"sk-ecdsa-sha2-nistp") => match w.string() {
            Some(b"nistp256") => 256,
            Some(b"nistp384") => 384,
            Some(b"nistp521") => 521,
            _ => 0,
        },
        k if k.starts_with(b"ssh-ed25519") || k.starts_with(b"sk-ssh-ed25519") => 256,
        _ => 0,
    }
}

/// "TYPE BASE64 COMMENT", the public key line for a blob.
pub fn public_line(blob: &[u8], comment: &str) -> String {
    let kind = blob_kind(blob).unwrap_or_default();
    let comment = comment.trim();
    if comment.is_empty() { format!("{kind} {}", b64_padded(blob)) } else { format!("{kind} {} {comment}", b64_padded(blob)) }
}

/// OpenSSH's own private key file, decoded (PROTOCOL.key): whether it is encrypted, the public
/// key (always in the clear), and the comment when it isn't encrypted.
fn parse_openssh(bin: &[u8]) -> Result<Private, String> {
    let bad = || "the key data is cut short or isn't an OpenSSH key".to_string();
    let rest = bin.strip_prefix(b"openssh-key-v1\0").ok_or("the key data doesn't start as an OpenSSH key does")?;
    let mut w = Wire(rest);
    let cipher = w.string().ok_or_else(bad)?;
    let _kdf = w.string().ok_or_else(bad)?;
    let _kdfopts = w.string().ok_or_else(bad)?;
    let n = w.u32().ok_or_else(bad)?;
    if n != 1 {
        return Err(format!("the file holds {n} keys: ssh reads one key a file"));
    }
    let blob = w.string().ok_or_else(bad)?.to_vec();
    let private = w.string().ok_or_else(bad)?;
    let kind = blob_kind(&blob).ok_or_else(bad)?;
    let encrypted = cipher != b"none";
    let mut comment = String::new();
    if !encrypted {
        let mut p = Wire(private);
        let (c1, c2) = (p.u32().ok_or_else(bad)?, p.u32().ok_or_else(bad)?);
        if c1 != c2 {
            return Err("the private part doesn't check out (damaged or cut short)".into());
        }
        let inner = p.string().ok_or_else(bad)?;
        if inner != kind.as_bytes() {
            return Err("the private part is a different key type from the public one".into());
        }
        // the fields of each type before the comment (sshkey_private_serialize in OpenSSH)
        let fields = match kind.as_str() {
            // the hybrid of OpenSSH 10.6: its public and private parts, as Ed25519's
            "ssh-ed25519" | "ssh-mldsa44-ed25519" => &[0, 0][..],
            "ssh-rsa" => &[0, 0, 0, 0, 0, 0][..],
            "ssh-dss" => &[0, 0, 0, 0, 0][..],
            "sk-ssh-ed25519@openssh.com" => &[0, 0, 1, 0, 0][..],
            "sk-ecdsa-sha2-nistp256@openssh.com" => &[0, 0, 0, 1, 0, 0][..],
            k if k.starts_with("ecdsa-sha2-nistp") => &[0, 0, 0][..],
            // a type newer than this list: the key is fine, only its comment can't be found
            _ => return Ok(Private { format: "OpenSSH", encrypted, blob: Some(blob), comment }),
        };
        for f in fields {
            if *f == 1 { p.byte().map(|_| ()) } else { p.string().map(|_| ()) }.ok_or_else(bad)?;
        }
        comment = p.string().map(|c| String::from_utf8_lossy(c).into_owned()).unwrap_or_default();
    }
    Ok(Private { format: "OpenSSH", encrypted, blob: Some(blob), comment })
}

/// A private key from its text (a pasted key or a file), or why it can't be used. One key a
/// text; PuTTY's and ssh.com's formats are refused with how to convert them; DSA is refused
/// (OpenSSH 10.0 removed it).
pub fn parse_private(text: &str) -> Result<Private, String> {
    let text = text.replace('\r', "");
    let t = text.trim();
    if t.starts_with("PuTTY-User-Key-File-") {
        return Err("a PuTTY key (.ppk): convert it first with puttygen KEY.ppk -O private-openssh -o id_key, then import id_key".into());
    }
    if t.contains("BEGIN SSH2 ENCRYPTED PRIVATE KEY") {
        return Err("an ssh.com (SSH2) key: convert it first with ssh-keygen -i -f KEY > id_key (it must not be encrypted), then import id_key".into());
    }
    if parse_line(t).is_ok() {
        return Err("that is a public key: paste the private key here (the file without .pub); public keys that may log in go under SSH keys".into());
    }
    if t.matches("-----BEGIN ").count() != 1 {
        return Err(if t.contains("-----BEGIN ") { "paste one private key at a time".into() } else { "not a private key: it starts with a -----BEGIN ... PRIVATE KEY----- line".into() });
    }
    let lines: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let label = lines.first().and_then(|l| l.strip_prefix("-----BEGIN ")).and_then(|l| l.strip_suffix("-----")).ok_or("the text must start with its -----BEGIN line (nothing before it)")?;
    if lines.last() != Some(&format!("-----END {label}-----").as_str()) {
        return Err(format!("the key is cut short: its last line is -----END {label}-----"));
    }
    let inner = &lines[1..lines.len() - 1];
    // PEM headers (Proc-Type, DEK-Info) come before the data
    let headers: Vec<&&str> = inner.iter().take_while(|l| l.contains(':')).collect();
    let body: String = inner[headers.len()..].concat();
    let bin = b64_decode(&body).filter(|b| !b.is_empty()).ok_or("the key data isn't valid base64 (was it changed when it was copied?)")?;
    let pem_encrypted = headers.iter().any(|h| h.starts_with("Proc-Type:") && h.contains("ENCRYPTED"));
    match label {
        "OPENSSH PRIVATE KEY" => parse_openssh(&bin),
        "RSA PRIVATE KEY" => Ok(Private { format: "PEM (RSA)", encrypted: pem_encrypted, blob: None, comment: String::new() }),
        "EC PRIVATE KEY" => Ok(Private { format: "PEM (EC)", encrypted: pem_encrypted, blob: None, comment: String::new() }),
        "PRIVATE KEY" => Ok(Private { format: "PKCS#8", encrypted: false, blob: None, comment: String::new() }),
        "ENCRYPTED PRIVATE KEY" => Ok(Private { format: "PKCS#8", encrypted: true, blob: None, comment: String::new() }),
        "DSA PRIVATE KEY" => Err("a DSA key: OpenSSH 10.0 removed DSA, so ssh won't use it; make a new ed25519 key instead".into()),
        l => Err(format!("not a private key ssh reads (BEGIN {l})")),
    }
}

/// The public key line of a PEM or PKCS#8 key that isn't encrypted, from ssh-keygen: the key
/// goes to a root-only file in /run/ctrlpanel, removed at once. `-P ""` gives the empty
/// passphrase, so ssh-keygen never waits for one.
pub fn derive_public(private_text: &str) -> Result<String, String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if !crate::util::which("ssh-keygen") {
        return Err("ssh-keygen isn't installed (openssh-client): paste the public key too".into());
    }
    let dir = std::path::Path::new("/run/ctrlpanel");
    let _ = std::fs::DirBuilder::new().mode(0o700).recursive(true).create(dir);
    let path = dir.join(format!("import-{}-{}.key", std::process::id(), crate::util::now_epoch()));
    let written = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).and_then(|mut f| f.write_all(private_text.as_bytes()).and_then(|_| f.sync_all()));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&path);
        return Err(format!("can't read the key's public half: {e}"));
    }
    let o = crate::util::run(&["ssh-keygen", "-y", "-P", "", "-f", &path.to_string_lossy()]);
    let _ = std::fs::remove_file(&path);
    match o.out.lines().find(|l| parse_line(l).is_ok()) {
        Some(l) if o.code == 0 => Ok(l.trim().to_string()),
        _ => Err(format!("ssh-keygen can't read this key: {}", crate::util::sanitize(o.err.lines().next().unwrap_or("no reason given")))),
    }
}

/// A file name for a key in ~/.ssh: letters, digits and . _ - + @, not hidden, not a .pub, not
/// one of ssh's own files.
pub fn valid_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty() && name.len() <= 64 && !name.starts_with('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-+@".contains(c));
    if !ok {
        return Err("Name: a file name in ~/.ssh: letters, digits and . _ - + @ (id_ed25519, deploy_github)".into());
    }
    if name.ends_with(".pub") {
        return Err("Name: the private key's name, without .pub (the .pub is written next to it)".into());
    }
    if NOT_KEYS.contains(&name) {
        return Err(format!("Name: {name} is one of ssh's own files"));
    }
    Ok(())
}

/// The key types offered when making a key, with ssh-keygen's arguments and why to pick each.
pub const TYPES: [(&str, &[&str], &str); 4] = [
    ("ed25519", &["-t", "ed25519"], "the default: small and fast, for OpenSSH 6.5 and later"),
    ("rsa", &["-t", "rsa", "-b", "4096"], "RSA 4096, for old servers and appliances without ed25519"),
    ("ecdsa", &["-t", "ecdsa", "-b", "256"], "ECDSA on NIST P-256, where policy asks for NIST curves"),
    ("ecdsa384", &["-t", "ecdsa", "-b", "384"], "ECDSA on NIST P-384 (BSI TR-02102-4)"),
];

/// The usual file name for a type, numbered when taken: id_ed25519, id_ed25519_2...
pub fn default_name(home: &str, kind: &str) -> String {
    let base = match kind {
        "rsa" => "id_rsa",
        "ecdsa" | "ecdsa384" => "id_ecdsa",
        _ => "id_ed25519",
    };
    let dir = format!("{}/.ssh", home.trim_end_matches('/'));
    let taken = |n: &str| std::path::Path::new(&format!("{dir}/{n}")).exists() || std::path::Path::new(&format!("{dir}/{n}.pub")).exists();
    (1..100).map(|i| if i == 1 { base.to_string() } else { format!("{base}_{i}") }).find(|n| !taken(n)).unwrap_or_else(|| base.to_string())
}

/// Read one key file of ~/.ssh (or a host key's .pub) into a [`Pair`]; None when it isn't a key.
fn read_pair(user: &str, path: &str, pub_path: Option<&str>, derive: &dyn Fn(&str) -> Option<String>) -> Option<Pair> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok().filter(|m| m.is_file() && m.len() <= MAX_KEY_FILE)?;
    let text = crate::util::read_text(path).ok()?;
    let mut p = Pair { user: user.into(), path: path.into(), mode: meta.mode() & 0o7777, uid: meta.uid(), mtime: meta.mtime(), ..Default::default() };
    let pubtext = pub_path.and_then(|q| crate::util::read_text(q).ok()).unwrap_or_default();
    let public = parse_line(pubtext.lines().next().unwrap_or("")).ok();
    if let Some(q) = pub_path.filter(|_| public.is_some()) {
        p.pub_path = q.into();
    }
    match parse_private(&text) {
        Ok(k) => {
            p.format = k.format.into();
            p.encrypted = Some(k.encrypted);
            p.comment = k.comment.clone();
            let line = match (&k.blob, &public) {
                (Some(b), _) => Some(public_line(b, &public.as_ref().map(|x| x.comment.clone()).filter(|c| !c.is_empty()).unwrap_or(k.comment.clone()))),
                (None, Some(x)) => Some(x.line.clone()),
                (None, None) if !k.encrypted => derive(path),
                _ => None,
            };
            if let (Some(b), Some(x)) = (&k.blob, &public)
                && parse_line(&public_line(b, "")).map(|y| y.fingerprint) != Ok(x.fingerprint.clone())
            {
                p.problems.push((Sev::Bad, format!("{} is the public half of another key", p.pub_path.rsplit('/').next().unwrap_or(""))));
            }
            if let Some(Ok(x)) = line.as_deref().map(parse_line) {
                p.kind = x.kind.clone();
                p.fingerprint = x.fingerprint.clone();
                if p.comment.is_empty() {
                    p.comment = x.comment.clone();
                }
                p.bits = b64_decode(x.line.split_whitespace().find(|w| b64_decode(w).is_some_and(|b| blob_kind(&b).is_some())).unwrap_or("")).map_or(0, |b| key_bits(&b));
                p.public_line = public_line(&b64_decode(x.line.split_whitespace().nth(1).unwrap_or("")).unwrap_or_default(), &p.comment);
            }
        }
        Err(e) if text.contains("PRIVATE KEY") || text.starts_with("PuTTY-User-Key-File-") => {
            p.format = "unusable".into();
            p.problems.push((Sev::Bad, crate::util::ellipsize(&e, 80)));
        }
        Err(_) => return None,
    }
    judge(&mut p);
    Some(p)
}

/// The findings about a key: permissions ssh refuses, sizes too small, retired types, no
/// passphrase.
fn judge(p: &mut Pair) {
    if !p.path.is_empty() && p.mode & 0o077 != 0 {
        p.problems.insert(0, (Sev::Bad, format!("mode {:04o}: others can read it, and ssh refuses it (f fixes it)", p.mode)));
    }
    if let Some((uid, _, _)) = crate::sys::sshkeys::owner(&p.user).filter(|_| !p.path.is_empty())
        && uid != p.uid
    {
        p.problems.push((Sev::Bad, format!("owned by uid {}, not {}: ssh as {} can't use it (f fixes it)", p.uid, p.user, p.user)));
    }
    if p.kind == "ssh-dss" {
        p.problems.push((Sev::Bad, "DSA: OpenSSH 10.0 removed it, ssh won't use it".into()));
    }
    if p.kind == "ssh-rsa" && p.bits > 0 && p.bits < 2048 {
        p.problems.push((Sev::Bad, format!("RSA {} bits: too short (OpenSSH refuses keys under 1024 bits; 3072 or more is advised)", p.bits)));
    }
    if p.encrypted == Some(false) {
        p.problems.push((Sev::Warn, "no passphrase: whoever copies the file can use it (p sets one)".into()));
    }
}

/// The key pairs in `home`/.ssh of `user`: every private key file (by its content, whatever its
/// name), its .pub when there is one, and .pub files whose private half is gone.
pub fn scan(user: &str, home: &str, derive: &dyn Fn(&str) -> Option<String>) -> Result<Vec<Pair>, String> {
    use std::os::unix::fs::MetadataExt;
    let dir = format!("{}/.ssh", home.trim_end_matches('/'));
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(format!("{dir} can't be read: root needed")),
        Err(e) => return Err(format!("{dir}: {e}")),
    };
    let mut names: Vec<String> = entries.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !NOT_KEYS.contains(&n.as_str())).collect();
    names.sort();
    let mut out = Vec::new();
    for n in names.iter().filter(|n| !n.ends_with(".pub")) {
        let path = format!("{dir}/{n}");
        let pubp = format!("{path}.pub");
        if let Some(p) = read_pair(user, &path, names.contains(&format!("{n}.pub")).then_some(pubp.as_str()), derive) {
            out.push(p);
        }
    }
    // a public key without its private half: often left behind, sometimes copied in by mistake
    for n in names.iter().filter(|n| n.ends_with(".pub") && !names.contains(&n.trim_end_matches(".pub").to_string())) {
        let path = format!("{dir}/{n}");
        let Some(meta) = std::fs::symlink_metadata(&path).ok().filter(|m| m.is_file() && m.len() <= MAX_KEY_FILE) else { continue };
        if let Ok(k) = parse_line(crate::util::read_text(&path).unwrap_or_default().lines().next().unwrap_or("")) {
            let bits = b64_decode(k.line.split_whitespace().nth(1).unwrap_or("")).map_or(0, |b| key_bits(&b));
            out.push(Pair { user: user.into(), pub_path: path, kind: k.kind, bits, fingerprint: k.fingerprint, comment: k.comment, format: "public key only".into(), mode: meta.mode() & 0o7777, uid: meta.uid(), public_line: k.line, mtime: meta.mtime(), ..Default::default() });
        }
    }
    Ok(out)
}

/// [`derive_public`] for a key file on disk: ssh-keygen reads it in place.
pub fn derive_file(path: &str) -> Option<String> {
    let o = crate::util::run(&["ssh-keygen", "-y", "-P", "", "-f", path]);
    o.out.lines().find(|l| parse_line(l).is_ok()).filter(|_| o.code == 0).map(|l| l.trim().to_string())
}

/// This server's host keys (/etc/ssh/ssh_host_*_key.pub): what a client is asked to trust on its
/// first connection.
pub fn host_keys(dir: &str) -> Vec<Pair> {
    use std::os::unix::fs::MetadataExt;
    let mut names: Vec<String> = std::fs::read_dir(dir).map(|e| e.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    names.retain(|n| n.starts_with("ssh_host_") && n.ends_with("_key.pub"));
    names.sort();
    let mut out = Vec::new();
    for n in names {
        let path = format!("{dir}/{n}");
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        let Ok(k) = parse_line(crate::util::read_text(&path).unwrap_or_default().lines().next().unwrap_or("")) else { continue };
        let bits = b64_decode(k.line.split_whitespace().nth(1).unwrap_or("")).map_or(0, |b| key_bits(&b));
        let mut p = Pair { pub_path: path, kind: k.kind, bits, fingerprint: k.fingerprint, comment: k.comment, format: "host key".into(), mode: meta.mode() & 0o7777, uid: meta.uid(), public_line: k.line, mtime: meta.mtime(), ..Default::default() };
        judge(&mut p);
        out.push(p);
    }
    out
}

/// The SSHFP record of a host key for `host` (RFC 4255; SHA-256, type 2): None for key types
/// without an SSHFP number.
pub fn sshfp(host: &str, public_line: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let k = parse_line(public_line).ok()?;
    let alg = match k.kind.as_str() {
        "ssh-rsa" => 1,
        "ssh-dss" => 2,
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => 3,
        "ssh-ed25519" => 4,
        _ => return None,
    };
    let blob = b64_decode(k.line.split_whitespace().nth(1)?)?;
    let hex: String = Sha256::digest(&blob).iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("{host} IN SSHFP {alg} 2 {hex}"))
}

/// `argv` run as `user`: with runuser(1), else with su(1), which every system has (the command's
/// words go to the shell as arguments, so none of them is read as script or as an option of su's).
/// Never as root on a file in their home: root would write where a link there leads.
fn as_user(user: &str, argv: Vec<String>, runuser: bool) -> Vec<String> {
    let mut v = if runuser { crate::engine::owned(&["runuser", "-u", user, "--"]) } else { crate::engine::owned(&["su", "-s", "/bin/sh", "-c", "exec \"$@\"", "--", user, "sh"]) };
    v.extend(argv);
    v
}

/// The plan that makes a key pair for `user`: ~/.ssh made if missing, then ssh-keygen run in the
/// terminal as the account, which asks for the passphrase itself (ctrlpanel never sees it).
/// `kind` is one of [`TYPES`]; `runuser` says whether runuser(1) is there (else su(1) runs
/// ssh-keygen as the account).
#[allow(clippy::too_many_arguments)]
pub fn new_plan(user: &str, uid: u32, gid: u32, home: &str, kind: &str, name: &str, comment: &str, runuser: bool) -> Result<Plan, String> {
    let (_, args, why) = TYPES.iter().find(|t| t.0 == kind).ok_or_else(|| format!("Type: one of {}", TYPES.iter().map(|t| t.0).collect::<Vec<_>>().join(", ")))?;
    valid_name(name)?;
    let comment = comment.trim();
    if comment.len() > 128 || comment.chars().any(char::is_control) {
        return Err("Comment: one line, at most 128 characters".into());
    }
    let home = home.trim_end_matches('/');
    if !std::path::Path::new(home).is_dir() {
        return Err(format!("{user}'s home directory {home} doesn't exist"));
    }
    let dir = format!("{home}/.ssh");
    let path = format!("{dir}/{name}");
    for p in [&path, &format!("{path}.pub")] {
        if std::fs::symlink_metadata(p).is_ok() {
            return Err(format!("{p} exists already: choose another name"));
        }
    }
    let mut plan = Plan::new(format!("Make a {kind} key pair for {user} ({name})"), "users");
    if !std::path::Path::new(&dir).exists() {
        plan.steps.push(Step::Mkdir { path: dir.clone(), mode: 0o700 });
        plan.steps.push(Step::Chown { path: dir.clone(), uid, gid });
    }
    // checked again when applied: nothing has taken the name since the preview
    plan.steps.push(Step::check(&["test", "!", "-e", &path]));
    plan.steps.push(Step::check(&["test", "!", "-e", &format!("{path}.pub")]));
    let mut keygen: Vec<String> = vec!["ssh-keygen".into()];
    keygen.extend(args.iter().map(|a| a.to_string()));
    keygen.extend(["-f".to_string(), path.clone(), "-C".to_string(), comment.to_string()]);
    plan.then_run = as_user(user, keygen, runuser);
    plan.notes.push(format!("{kind}: {why}"));
    plan.notes.push(format!("ssh-keygen runs in this terminal next, as {user}: type a passphrase there (ctrlpanel never sees it); an empty one leaves the key unprotected on disk"));
    plan.notes.push(format!("the key pair: {path} (0600) and {path}.pub (0644)"));
    plan.notes.push("rolling this change back doesn't delete the key: x on Key pairs does".into());
    Ok(plan)
}

/// The plan that imports a pasted private key as `name` in `user`'s ~/.ssh, with its public half
/// next to it: taken from the key itself (OpenSSH's format holds it in the clear), from
/// `public` when given, or worked out by `derive` (a PEM key without a passphrase). The key is
/// written 0600 and given to the account; the preview never shows it.
#[allow(clippy::too_many_arguments)]
pub fn import_plan(user: &str, uid: u32, gid: u32, home: &str, name: &str, private_text: &str, public: &str, derive: &dyn Fn(&str) -> Result<String, String>) -> Result<Plan, String> {
    if private_text.trim().is_empty() {
        return Err("Private key: paste the key file's text (from -----BEGIN to -----END)".into());
    }
    let k = parse_private(private_text)?;
    let given = match public.trim() {
        "" => None,
        p => Some(parse_line(p).map_err(|e| format!("Public key: {e}"))?),
    };
    let line = match (&k.blob, &given) {
        (Some(b), Some(g)) => {
            if parse_line(&public_line(b, "")).map(|x| x.fingerprint) != Ok(g.fingerprint.clone()) {
                return Err("Public key: it isn't this private key's public half (leave it empty: the key holds its own)".into());
            }
            public_line(b, if g.comment.is_empty() { &k.comment } else { &g.comment })
        }
        (Some(b), None) => public_line(b, &k.comment),
        (None, Some(g)) => g.line.split_whitespace().skip_while(|w| !w.starts_with("ssh-") && !w.starts_with("ecdsa-") && !w.starts_with("sk-")).collect::<Vec<_>>().join(" "),
        (None, None) if k.encrypted => return Err(format!("this {} key is encrypted, so its public half can't be read without the passphrase: paste the public key (.pub) too, or convert the key first with ssh-keygen -p -f FILE", k.format)),
        (None, None) => derive(private_text)?,
    };
    let pk = parse_line(&line)?;
    if pk.kind == "ssh-dss" {
        return Err("a DSA key: OpenSSH 10.0 removed DSA, so ssh won't use it".into());
    }
    let name = if name.trim().is_empty() { default_name(home, pk.kind.trim_start_matches("ssh-").split('-').next().unwrap_or("ed25519")) } else { name.trim().to_string() };
    valid_name(&name)?;
    let home = home.trim_end_matches('/');
    if !std::path::Path::new(home).is_dir() {
        return Err(format!("{user}'s home directory {home} doesn't exist"));
    }
    let dir = format!("{home}/.ssh");
    let path = format!("{dir}/{name}");
    for p in [&path, &format!("{path}.pub")] {
        if std::fs::symlink_metadata(p).is_ok() {
            return Err(format!("{p} exists already: choose another name"));
        }
    }
    let mut body = private_text.replace('\r', "").trim().to_string();
    body.push('\n');
    let mut plan = Plan::new(format!("Import a {} key for {user} ({name})", pk.kind.trim_start_matches("ssh-")), "users");
    if !std::path::Path::new(&dir).exists() {
        plan.steps.push(Step::Mkdir { path: dir.clone(), mode: 0o700 });
        plan.steps.push(Step::Chown { path: dir.clone(), uid, gid });
    }
    plan.steps.push(Step::Write { path: path.clone(), content: body, mode: 0o600 });
    plan.steps.push(Step::Chown { path: path.clone(), uid, gid });
    plan.steps.push(Step::Write { path: format!("{path}.pub"), content: format!("{line}\n"), mode: 0o644 });
    plan.steps.push(Step::Chown { path: format!("{path}.pub"), uid, gid });
    plan.notes.push(format!("fingerprint {} ({}, {})", pk.fingerprint, k.format, if k.encrypted { "protected by a passphrase" } else { "no passphrase" }));
    if !k.encrypted {
        plan.notes.push("it has no passphrase: p on Key pairs sets one".into());
    }
    if k.blob.is_none() && given.is_some() && k.encrypted {
        plan.notes.push("the public key you pasted can't be checked against the private one while it is encrypted".into());
    }
    plan.notes.push("the change history keeps a hash of the key, not the key; a rollback deletes both files".into());
    Ok(plan)
}

/// The plan that copies `p`'s private key to `dest` (a new file, 0600, owned by `uid`:`gid`).
pub fn export_plan(p: &Pair, dest: &str, uid: u32, gid: u32) -> Result<Plan, String> {
    if p.path.is_empty() {
        return Err("there is no private key here to export (c copies the public key)".into());
    }
    let dest = dest.trim().trim_end_matches('/');
    if !dest.starts_with('/') || dest.contains("/../") || dest.ends_with("/..") || dest.chars().any(char::is_control) {
        return Err("Save to: an absolute path for the new file".into());
    }
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(format!("{dest} exists already: choose a new file"));
    }
    let parent = std::path::Path::new(dest).parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
    let Ok(pm) = std::fs::metadata(&parent).map(|m| (m.is_dir(), std::os::unix::fs::PermissionsExt::mode(&m.permissions()))) else { return Err(format!("{parent} doesn't exist")) };
    if !pm.0 {
        return Err(format!("{parent} isn't a directory"));
    }
    let text = crate::util::read_text(&p.path).map_err(|e| format!("{}: {e}", p.path))?;
    let mut plan = Plan::new(format!("Copy the private key {} of {} to {dest}", p.name(), p.user), "users")
        .step(Step::Write { path: dest.to_string(), content: text, mode: 0o600 })
        .step(Step::Chown { path: dest.to_string(), uid, gid });
    plan.notes.push(format!("a copy of the private key {} ({}): whoever has it can log in wherever this key is accepted", p.name(), if p.fingerprint.is_empty() { "fingerprint unknown" } else { &p.fingerprint }));
    if p.encrypted == Some(false) {
        plan.notes.push("it has no passphrase, so the copy works for anyone who reads it: p sets one first".into());
    }
    if pm.1 & 0o002 != 0 {
        plan.notes.push(format!("{parent} is writable by everyone: move the copy somewhere private soon"));
    }
    plan.notes.push("delete the copy once it has been moved; a rollback deletes it".into());
    Ok(plan)
}

/// The plan that deletes a key pair for good: the private key and its .pub. One-way: a backup
/// would be one more copy of the key.
pub fn delete_plan(p: &Pair) -> Result<Plan, String> {
    if p.is_host() {
        return Err("host keys are sshd's: they aren't deleted here".into());
    }
    let mut plan = Plan::new(format!("Delete the key pair {} of {}", p.name(), p.user), "users");
    for f in [&p.path, &p.pub_path].into_iter().filter(|f| !f.is_empty()) {
        plan.steps.push(Step::Delete { path: f.clone() });
    }
    plan.notes.push("one-way: ctrlpanel keeps no copy of a private key".into());
    plan.notes.push("servers that accept this key keep accepting it until it is taken out of their authorized_keys".into());
    Ok(plan)
}

/// The plan that sets or changes a key's passphrase: ssh-keygen -p, run in the terminal as the
/// account, asks for the old one and the new one itself.
pub fn passphrase_plan(p: &Pair, runuser: bool) -> Result<Plan, String> {
    if p.path.is_empty() || p.is_host() {
        return Err("only a private key of an account has a passphrase here".into());
    }
    let mut plan = Plan::new(format!("Set the passphrase of {} ({})", p.name(), p.user), "users").step(Step::check(&["test", "-f", &p.path]));
    let keygen = ["ssh-keygen".to_string(), "-p".into(), "-f".into(), p.path.clone()];
    plan.then_run = as_user(&p.user, keygen.to_vec(), runuser);
    plan.notes.push(format!("ssh-keygen runs in this terminal next, as {}: it asks for the old passphrase (if the key has one), then the new one twice (ctrlpanel never sees them)", p.user));
    if p.format != "OpenSSH" {
        plan.notes.push(format!("the {} key is rewritten in OpenSSH's own format (ssh-keygen -p does that since OpenSSH 7.8)", p.format));
    }
    plan.notes.push("a rollback can't put the old passphrase back: no copy of the key is kept".into());
    Ok(plan)
}

/// The plan that gives a key pair the owner and modes ssh wants: the account's, 0600 and 0644.
pub fn fix_plan(p: &Pair, uid: u32, gid: u32) -> Result<Plan, String> {
    if p.is_host() {
        return Err("host keys are sshd's: their permissions aren't changed here".into());
    }
    let mut plan = Plan::new(format!("Fix the permissions of {} ({})", p.name(), p.user), "users");
    if !p.path.is_empty() {
        plan.steps.push(Step::Chown { path: p.path.clone(), uid, gid });
        plan.steps.push(Step::Chmod { path: p.path.clone(), mode: 0o600 });
    }
    if !p.pub_path.is_empty() {
        plan.steps.push(Step::Chown { path: p.pub_path.clone(), uid, gid });
        plan.steps.push(Step::Chmod { path: p.pub_path.clone(), mode: 0o644 });
    }
    Ok(plan.note("ssh refuses a private key that others can read (\"UNPROTECTED PRIVATE KEY FILE\")"))
}

/// What the details popup says about a key pair: what it is, where it logs in here (`logins`:
/// accounts whose authorized_keys hold it), and how to use it.
pub fn describe(p: &Pair, logins: &[String], host: &str) -> Vec<String> {
    let mut v = Vec::new();
    let kv = |k: &str, val: &str| format!("{k:<14}{val}");
    if !p.path.is_empty() {
        v.push(kv("private key", &p.path));
    }
    if !p.pub_path.is_empty() {
        v.push(kv("public key", &p.pub_path));
    }
    v.push(kv("type", &format!("{}{}", p.kind, if p.bits > 0 { format!(", {} bits", p.bits) } else { String::new() })));
    v.push(kv("fingerprint", if p.fingerprint.is_empty() { "unknown (an encrypted key without its .pub)" } else { &p.fingerprint }));
    if !p.comment.is_empty() {
        v.push(kv("comment", &crate::util::sanitize(&p.comment)));
    }
    v.push(kv("format", &p.format));
    if let Some(e) = p.encrypted {
        v.push(kv("passphrase", if e { "yes" } else { "none: anyone who copies the file can use it" }));
    }
    v.push(kv("mode", &format!("{:04o}, owner uid {}", p.mode, p.uid)));
    v.push(kv("changed", &crate::util::fmt_local(p.mtime)));
    if !p.is_host() {
        v.push(kv("logs in here", &if logins.is_empty() { "as nobody (a key to log in elsewhere)".to_string() } else { format!("as {}", logins.join(", ")) }));
    }
    for (s, m) in &p.problems {
        v.push(format!("{}{m}", if *s == Sev::Bad { "✗ " } else { "! " }));
    }
    if !p.public_line.is_empty() {
        v.push(String::new());
        v.push("Public key (c copies it):".into());
        v.push(p.public_line.clone());
        v.push(String::new());
        if p.is_host() {
            v.push("A client's known_hosts line for this server:".into());
            v.push(format!("{host} {}", p.public_line.split_whitespace().take(2).collect::<Vec<_>>().join(" ")));
            if let Some(r) = sshfp(host, &p.public_line) {
                v.push("Its DNS SSHFP record (ssh -o VerifyHostKeyDNS=yes checks it):".into());
                v.push(r);
            }
        } else if !p.path.is_empty() {
            v.push("To log in to another server with it:".into());
            v.push(format!("  ssh-copy-id -i {} USER@SERVER   (adds the public key there)", if p.pub_path.is_empty() { format!("{}.pub", p.path) } else { p.pub_path.clone() }));
            v.push(format!("  ssh -i {} USER@SERVER", p.path));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An unencrypted OpenSSH ed25519 key file built here (PROTOCOL.key), so no key text sits in
    /// the source: a public key of 32 bytes `pk`, the private part filled with a pattern.
    fn openssh_key(pk: [u8; 32], comment: &str) -> String {
        let s = |v: &mut Vec<u8>, b: &[u8]| {
            v.extend((b.len() as u32).to_be_bytes());
            v.extend(b);
        };
        let mut blob = Vec::new();
        s(&mut blob, b"ssh-ed25519");
        s(&mut blob, &pk);
        let mut private = Vec::new();
        private.extend([0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a]);
        s(&mut private, b"ssh-ed25519");
        s(&mut private, &pk);
        s(&mut private, &[[0x11u8; 32], pk].concat());
        s(&mut private, comment.as_bytes());
        let mut pad = 1u8;
        while private.len() % 8 != 0 {
            private.push(pad);
            pad += 1;
        }
        let mut bin = b"openssh-key-v1\0".to_vec();
        for f in [&b"none"[..], b"none", b""] {
            s(&mut bin, f);
        }
        bin.extend(1u32.to_be_bytes());
        s(&mut bin, &blob);
        s(&mut bin, &private);
        let b64 = b64_padded(&bin);
        let body: Vec<String> = b64.as_bytes().chunks(70).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        format!("-----BEGIN OPENSSH {}-----\n{}\n-----END OPENSSH {}-----\n", "PRIVATE KEY", body.join("\n"), "PRIVATE KEY")
    }

    /// The public line of [`openssh_key`]'s key.
    fn openssh_pub(pk: [u8; 32], comment: &str) -> String {
        let mut blob = Vec::new();
        for f in [&b"ssh-ed25519"[..], &pk] {
            blob.extend((f.len() as u32).to_be_bytes());
            blob.extend(f);
        }
        public_line(&blob, comment)
    }

    /// An OpenSSH key's public half, comment and protection, read without ssh-keygen.
    #[test]
    fn reads_openssh_keys() {
        let (ed_priv, ed_pub) = (openssh_key([7; 32], "lab@test"), openssh_pub([7; 32], "lab@test"));
        let k = parse_private(&ed_priv).unwrap();
        assert_eq!((k.format, k.encrypted, k.comment.as_str()), ("OpenSSH", false, "lab@test"));
        let line = public_line(k.blob.as_ref().unwrap(), &k.comment);
        assert_eq!(line, ed_pub);
        assert_eq!(parse_line(&line).unwrap().fingerprint, parse_line(&ed_pub).unwrap().fingerprint);
        assert_eq!(key_bits(k.blob.as_ref().unwrap()), 256);
        // pasted from a Windows clipboard, with blank lines around it
        let crlf = format!("\r\n{}\r\n", ed_priv.replace('\n', "\r\n"));
        assert_eq!(parse_private(&crlf).unwrap(), k);
        // an encrypted one: the public key is still there in the clear, the comment isn't
        let mut bin = b"openssh-key-v1\0".to_vec();
        for s in [&b"aes256-ctr"[..], b"bcrypt", b"opts"] {
            bin.extend((s.len() as u32).to_be_bytes());
            bin.extend(s);
        }
        bin.extend(1u32.to_be_bytes());
        let blob = k.blob.clone().unwrap();
        bin.extend((blob.len() as u32).to_be_bytes());
        bin.extend(&blob);
        bin.extend(16u32.to_be_bytes());
        bin.extend([7u8; 16]);
        let enc = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", b64_padded(&bin));
        let e = parse_private(&enc).unwrap();
        assert!(e.encrypted && e.comment.is_empty() && e.blob == Some(blob));
    }

    /// Other formats: told apart, the unusable ones refused with how to convert them.
    #[test]
    fn other_formats() {
        let (ed_priv, ed_pub) = (openssh_key([7; 32], "lab@test"), openssh_pub([7; 32], "lab@test"));
        let pem = |label: &str, hdr: &str| format!("-----BEGIN {label}-----\n{hdr}TUlJRXBBSUJBQUtDQVFFQQ==\n-----END {label}-----\n");
        assert_eq!(parse_private(&pem("RSA PRIVATE KEY", "")).unwrap().format, "PEM (RSA)");
        assert!(!parse_private(&pem("RSA PRIVATE KEY", "")).unwrap().encrypted);
        assert!(parse_private(&pem("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n")).unwrap().encrypted);
        assert!(parse_private(&pem("ENCRYPTED PRIVATE KEY", "")).unwrap().encrypted);
        assert_eq!(parse_private(&pem("EC PRIVATE KEY", "")).unwrap().format, "PEM (EC)");
        assert!(parse_private(&pem("DSA PRIVATE KEY", "")).unwrap_err().contains("DSA"));
        assert!(parse_private("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n").unwrap_err().contains("puttygen"));
        assert!(parse_private(&ed_pub).unwrap_err().contains("public key"));
        assert!(parse_private(&ed_priv[..200]).unwrap_err().contains("cut short"));
        assert!(parse_private(&format!("{ed_priv}{ed_priv}")).unwrap_err().contains("one private key"));
        assert!(parse_private("hello").is_err());
        // a character lost in the copy breaks the check words or the base64
        assert!(parse_private(&ed_priv.replacen("b3Bl", "b3B", 1)).is_err());
    }

    /// Names in ~/.ssh, and the plans.
    #[test]
    fn plans() {
        let (ed_priv, ed_pub) = (openssh_key([7; 32], "lab@test"), openssh_pub([7; 32], "lab@test"));
        let (ed_priv, ed_pub) = (ed_priv.as_str(), ed_pub.as_str());
        assert!(valid_name("id_ed25519").is_ok() && valid_name("deploy-github@x").is_ok());
        for bad in ["", ".hidden", "a/b", "id.pub", "authorized_keys", "x y"] {
            assert!(valid_name(bad).is_err(), "{bad}");
        }
        let home = std::env::temp_dir().join(format!("cp-sshpairs-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let h = home.to_string_lossy().to_string();
        let p = new_plan("ann", 1000, 1000, &h, "ed25519", "id_ed25519", "ann@box", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Mkdir { mode: 0o700, .. }));
        assert_eq!(p.then_run[..4], ["runuser", "-u", "ann", "--"]);
        assert!(p.then_run.ends_with(&["-t".into(), "ed25519".into(), "-f".into(), format!("{h}/.ssh/id_ed25519"), "-C".into(), "ann@box".into()]));
        let r = new_plan("ann", 1000, 1000, &h, "rsa", "id_rsa", "", false).unwrap();
        assert!(r.then_run[..9] == ["su", "-s", "/bin/sh", "-c", "exec \"$@\"", "--", "ann", "sh", "ssh-keygen"] && r.then_run.contains(&"4096".to_string()), "{:?}", r.then_run);
        assert!(new_plan("ann", 1000, 1000, &h, "dsa", "id_dsa", "", true).is_err());
        assert!(new_plan("ann", 1000, 1000, "/nonexistent/ann", "ed25519", "id_ed25519", "", true).unwrap_err().contains("doesn't exist"));
        // the import: both halves written, the private one never in a preview
        let no_derive = |_: &str| -> Result<String, String> { panic!("an OpenSSH key holds its public half") };
        let i = import_plan("ann", 1000, 1000, &h, "", ed_priv, "", &no_derive).unwrap();
        let writes: Vec<(&String, &String, u32)> = i.steps.iter().filter_map(|s| if let Step::Write { path, content, mode } = s { Some((path, content, *mode)) } else { None }).collect();
        assert_eq!(writes[0].0, &format!("{h}/.ssh/id_ed25519"));
        assert_eq!((writes[0].2, writes[1].2), (0o600, 0o644));
        assert_eq!(writes[1].1, &format!("{ed_pub}\n"));
        assert!(crate::engine::is_private_key(writes[0].1));
        let other = openssh_pub([9; 32], "x");
        let other = other.as_str();
        assert!(import_plan("ann", 1000, 1000, &h, "k", ed_priv, other, &no_derive).unwrap_err().contains("isn't this private key"));
        // a PEM key: its public half from ssh-keygen, or refused while encrypted and no .pub given
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nTUlJRXBBSUJBQUtDQVFFQQ==\n-----END RSA PRIVATE KEY-----\n";
        let derived = move |_: &str| -> Result<String, String> { Ok(ed_pub.to_string()) };
        assert!(import_plan("ann", 1000, 1000, &h, "old", pem, "", &derived).is_ok());
        let enc = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nTUlJRXBBSUJBQUtDQVFFQQ==\n-----END RSA PRIVATE KEY-----\n";
        assert!(import_plan("ann", 1000, 1000, &h, "old", enc, "", &derived).unwrap_err().contains("paste the public key"));
        assert!(import_plan("ann", 1000, 1000, &h, "old", enc, ed_pub, &derived).is_ok());
        // listing what was imported, then exporting, deleting and fixing it
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("id_ed25519"), ed_priv).unwrap();
        std::fs::write(ssh.join("id_ed25519.pub"), format!("{ed_pub}\n")).unwrap();
        std::fs::write(ssh.join("old_key.pub"), format!("{other}\n")).unwrap();
        std::fs::write(ssh.join("known_hosts"), "x\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(ssh.join("id_ed25519"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let pairs = scan("nobody-here", &h, &|_| None).unwrap();
        assert_eq!(pairs.len(), 2, "{pairs:?}");
        let k = &pairs[0];
        assert_eq!((k.name().as_str(), k.kind.as_str(), k.comment.as_str(), k.encrypted), ("id_ed25519", "ssh-ed25519", "lab@test", Some(false)));
        assert_eq!(k.fingerprint, parse_line(ed_pub).unwrap().fingerprint);
        assert!(k.problems[0].0 == Sev::Bad && k.problems[0].1.contains("0644"));
        assert!(k.problems.iter().any(|(_, m)| m.contains("no passphrase")));
        assert_eq!((pairs[1].format.as_str(), pairs[1].name().as_str()), ("public key only", "old_key"));
        let e = export_plan(k, &format!("{h}/copy"), 0, 0).unwrap();
        assert!(matches!(&e.steps[0], Step::Write { mode: 0o600, content, .. } if content == ed_priv));
        assert!(export_plan(k, &format!("{h}/.ssh/id_ed25519"), 0, 0).unwrap_err().contains("exists"));
        assert!(export_plan(k, "relative", 0, 0).is_err());
        let d = delete_plan(k).unwrap();
        assert_eq!(d.steps.len(), 2);
        assert!(d.steps.iter().all(|s| matches!(s, Step::Delete { .. })));
        let pp = passphrase_plan(k, true).unwrap();
        assert_eq!(pp.then_run, ["runuser", "-u", "nobody-here", "--", "ssh-keygen", "-p", "-f", &k.path]);
        assert_eq!(fix_plan(k, 1000, 1000).unwrap().steps.len(), 4);
        let text = describe(k, &["ann".into()], "box").join("\n");
        assert!(text.contains("ssh-copy-id -i") && text.contains("as ann") && text.contains(ed_pub));
        // a host key: read only, with its SSHFP record
        let host = Pair { pub_path: "/etc/ssh/ssh_host_ed25519_key.pub".into(), public_line: ed_pub.into(), kind: "ssh-ed25519".into(), ..Default::default() };
        assert!(delete_plan(&host).is_err() && passphrase_plan(&host, true).is_err());
        let fp = sshfp("box.example.org", ed_pub).unwrap();
        assert!(fp.starts_with("box.example.org IN SSHFP 4 2 ") && fp.len() == "box.example.org IN SSHFP 4 2 ".len() + 64);
        assert!(describe(&host, &[], "box").join("\n").contains("IN SSHFP 4 2"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
