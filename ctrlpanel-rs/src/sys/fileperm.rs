// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A file's permissions, owner, ACL, SELinux context and capabilities, and the changes that put
//! them right: the "diagnose and correct file permission problems" and "restore default file
//! contexts" work of an administrator, from Storage > Disk usage.
//!
//! | Change | Through | Undo |
//! |---|---|---|
//! | mode | the engine's Chmod (fchmod on a file opened with O_NOFOLLOW) | the old mode |
//! | owner, group | the engine's Chown (fchown, likewise) | the old owner and group |
//! | SELinux context | `restorecon -v PATH` (restorecon(8)) | `chcon OLD PATH` (chcon(1)) |
//!
//! Only regular files and directories are changed: a symbolic link's own mode means nothing and
//! chmod(2) would follow it; a device or a socket is left to what created it.

use std::os::unix::fs::{FileTypeExt, MetadataExt};

use serde::{Deserialize, Serialize};

use crate::engine::{Plan, Step};
use crate::util::sanitize;

/// What a change of owner takes from a program: its setuid and setgid bits (chown(2)) and its file
/// capabilities (capabilities(7)), with the hash of the content they were given to. A change of mode can
/// take the bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Privileges {
    /// The permission bits, with the special ones.
    pub mode: u32,
    /// The security.capability attribute, as it is stored; empty for none.
    pub caps: Vec<u8>,
    /// The content.
    pub sha256: String,
}

/// The attribute file capabilities are stored in.
const CAPS: &std::ffi::CStr = c"security.capability";

/// The hash of an open file's content, from its start.
fn content(f: &std::fs::File) -> std::io::Result<String> {
    use sha2::Digest;
    use std::io::{Read, Seek};
    let mut f = f;
    f.rewind()?;
    let (mut h, mut b) = (sha2::Sha256::new(), vec![0u8; 1 << 16]);
    loop {
        match f.read(&mut b)? {
            0 => return Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect()),
            n => h.update(&b[..n]),
        }
    }
}

impl Privileges {
    /// Those of an open file; None when it has none (a directory keeps its bits).
    pub fn of(f: &std::fs::File) -> Option<Privileges> {
        use std::os::fd::AsRawFd;
        let m = f.metadata().ok().filter(|m| m.is_file())?;
        let mut caps = vec![0u8; 256];
        // SAFETY: an open file, a NUL-terminated name, and a buffer as long as the length passed.
        let n = unsafe { libc::fgetxattr(f.as_raw_fd(), CAPS.as_ptr(), caps.as_mut_ptr().cast(), caps.len()) };
        caps.truncate(usize::try_from(n).unwrap_or(0));
        let mode = m.mode() & 0o7777;
        (mode & 0o6000 != 0 || !caps.is_empty()).then(|| content(f).ok()).flatten().map(|sha256| Privileges { mode, caps, sha256 })
    }

    /// Give the bits and the capabilities back to a file opened for reading, which has its owner and the
    /// rest of its mode back: only while it holds what it held, and nobody can change that. The account it
    /// belonged to meanwhile could have put a program of its own there, or still have it open or mapped,
    /// and that one would run as root.
    ///
    /// A lease (fcntl(2), F_SETLEASE) says whether somebody can: it is refused while the file is open for
    /// writing or mapped to be written, and while it is held, opening it for that waits. That the kernel
    /// takes setuid away at a write isn't enough, as it doesn't at one through a mapping. It is held until
    /// the file is closed. SIGURG, which nobody handles, in place of the SIGIO that would end the panel.
    pub fn give_back(&self, f: std::fs::File) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        // <asm-generic/fcntl.h>
        const F_SETSIG: libc::c_int = 10;
        const OFF: &str = "its setuid and setgid bits and capabilities stay off";
        let fd = f.as_raw_fd();
        // A command that another thread of the panel starts has a copy of every open file between its fork
        // and its exec, this one's writer included: such a refusal is gone in a moment, a real one isn't.
        let mut tries = 0;
        let refused = loop {
            // SAFETY: an open file and integers.
            if unsafe { libc::fcntl(fd, F_SETSIG, libc::SIGURG) >= 0 && libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) >= 0 } {
                break None;
            }
            let e = std::io::Error::last_os_error();
            tries += 1;
            if e.raw_os_error() != Some(libc::EAGAIN) || tries > 10 {
                break Some(e);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        if let Some(e) = refused {
            return Err(if e.raw_os_error() == Some(libc::EAGAIN) { format!("somebody has it open for writing: {OFF}") } else { format!("whether somebody has it open for writing can't be told ({e}): {OFF}") });
        }
        if content(&f).ok().as_ref() != Some(&self.sha256) {
            return Err(format!("it isn't the program it was: {OFF}"));
        }
        // (whoever wants to write has waited long enough, lease-break-time, while it was read)
        // SAFETY: an open file.
        if unsafe { libc::fcntl(fd, libc::F_GETLEASE) } != libc::F_RDLCK {
            return Err(format!("somebody opened it for writing: {OFF}"));
        }
        let now = f.metadata().map_err(|e| e.to_string())?.mode();
        f.set_permissions(std::fs::Permissions::from_mode(now & 0o1777 | self.mode & 0o6000)).map_err(|e| e.to_string())?;
        // SAFETY: an open file, a NUL-terminated name, and as many bytes as the length passed.
        if !self.caps.is_empty() && unsafe { libc::fsetxattr(fd, CAPS.as_ptr(), self.caps.as_ptr().cast(), self.caps.len(), 0) } != 0 {
            return Err(format!("its capabilities: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

/// What a path is and who may do what with it.
#[derive(Clone, Debug, Default)]
pub struct Info {
    pub path: String,
    /// file, directory, symbolic link -> target, fifo, socket, block device, char device
    pub kind: String,
    /// The permission bits with setuid, setgid and sticky (the low 12 bits of st_mode).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub owner: String,
    pub group: String,
    pub size: u64,
    /// Extended ACL entries (getfacl --skip-base), if any.
    pub acl: Vec<String>,
    /// The SELinux context, when SELinux is on.
    pub context: Option<String>,
    /// File capabilities (getcap), if any.
    pub caps: Option<String>,
}

/// rwxr-x--- style, with s, S, t and T in place of x where setuid, setgid and sticky are set
/// (as ls -l shows them, ls(1)).
pub fn mode_string(mode: u32) -> String {
    let bit = |b: u32, c: char| if mode & b != 0 { c } else { '-' };
    let x = |exec: u32, special: u32, on: char, off: char| match (mode & exec != 0, mode & special != 0) {
        (true, true) => on,
        (false, true) => off,
        (true, false) => 'x',
        (false, false) => '-',
    };
    [bit(0o400, 'r'), bit(0o200, 'w'), x(0o100, 0o4000, 's', 'S'), bit(0o040, 'r'), bit(0o020, 'w'), x(0o010, 0o2000, 's', 'S'), bit(0o004, 'r'), bit(0o002, 'w'), x(0o001, 0o1000, 't', 'T')].iter().collect()
}

/// Names for user and group ids, from /etc/passwd and /etc/group.
fn name_of(file: &str, id: u32) -> String {
    crate::util::read(file).lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[2].parse() == Ok(id)).then(|| f[0].to_string())
    }).unwrap_or_else(|| id.to_string())
}

/// Whether SELinux is on (its file system is mounted and says enforcing or permissive).
pub fn selinux_on() -> bool {
    std::path::Path::new("/sys/fs/selinux/enforce").exists()
}

/// Everything about `path` (not following a link at the end).
pub fn info(at: impl AsRef<std::path::Path>) -> Result<Info, String> {
    let at = at.as_ref();
    let shown = at.to_string_lossy();
    let path = shown.as_ref();
    let m = std::fs::symlink_metadata(at).map_err(|e| format!("{path}: {e}"))?;
    let t = m.file_type();
    let kind = if t.is_symlink() {
        format!("symbolic link -> {}", std::fs::read_link(at).map(|p| sanitize(&p.to_string_lossy())).unwrap_or_default())
    } else if t.is_dir() {
        "directory".into()
    } else if t.is_file() {
        "file".into()
    } else if t.is_fifo() {
        "fifo".into()
    } else if t.is_socket() {
        "socket".into()
    } else if t.is_block_device() {
        "block device".into()
    } else {
        "character device".into()
    };
    let mut i = Info { path: path.to_string(), kind, mode: m.mode() & 0o7777, uid: m.uid(), gid: m.gid(), owner: name_of("/etc/passwd", m.uid()), group: name_of("/etc/group", m.gid()), size: m.len(), ..Info::default() };
    if at.to_str().is_none() {
        // the tools are asked by a name that is text
        i.acl = vec!["not read, nor its other attributes: its name isn't text".into()];
        return Ok(i);
    }
    if crate::util::which("getfacl") {
        let o = crate::util::run(&["getfacl", "--absolute-names", "--skip-base", "--omit-header", "--", path]);
        i.acl = o.out.lines().map(str::trim).filter(|l| !l.is_empty()).map(sanitize).collect();
    }
    if selinux_on() {
        let o = crate::util::run(&["stat", "-c", "%C", "--", path]);
        i.context = o.ok().then(|| sanitize(o.out.trim())).filter(|c| !c.is_empty());
    }
    if !t.is_symlink() && crate::util::which("getcap") {
        let o = crate::util::run(&["getcap", "--", path]);
        i.caps = o.out.split_once(' ').map(|(_, c)| sanitize(c.trim())).filter(|c| !c.is_empty());
    }
    Ok(i)
}

/// What to say about a mode: world-writable, setuid and setgid, the usual traps. Nothing about a
/// symbolic link's: it always reads 0777 and is never asked for (symlink(7)).
pub fn mode_notes(i: &Info, mode: u32) -> Vec<String> {
    let mut v = Vec::new();
    if i.kind.starts_with("symbolic link") {
        return v;
    }
    if mode & 0o002 != 0 && !(i.kind == "directory" && mode & 0o1000 != 0) {
        v.push("anyone can write to it (o+w): any user can change it, or (a directory) replace what is in it".into());
    }
    if i.kind == "file" && mode & 0o4000 != 0 {
        v.push(format!("setuid: whoever runs it runs it as {} (a classic privilege escalation path, ATT&CK T1548.001)", i.owner));
    }
    if i.kind == "file" && mode & 0o2000 != 0 {
        v.push(format!("setgid: it runs with group {}", i.group));
    }
    if i.kind == "directory" && mode & 0o100 == 0 && mode & 0o400 != 0 {
        v.push("a directory its owner can read but not enter (no x): its files can be listed but not opened".into());
    }
    v
}

/// Only regular files and directories are changed.
fn changeable(i: &Info) -> Result<(), String> {
    if i.kind == "file" || i.kind == "directory" {
        Ok(())
    } else if i.kind.starts_with("symbolic link") {
        Err(format!("{} is a symbolic link: its own permissions mean nothing; change its target ({})", i.path, i.kind.trim_start_matches("symbolic link -> ")))
    } else {
        Err(format!("{} is a {}: leave it to what made it", i.path, i.kind))
    }
}

/// The plan that sets the mode: octal (750, 0640, 2775) as chmod(1) takes it.
pub fn chmod_plan(i: &Info, mode: &str) -> Result<Plan, String> {
    changeable(i)?;
    let m = mode.trim();
    let new = (m.len() >= 3 && m.len() <= 4 && m.chars().all(|c| ('0'..='7').contains(&c))).then(|| u32::from_str_radix(m, 8).ok()).flatten().ok_or("Mode: octal digits, such as 644, 750 or 2775")?;
    if new == i.mode {
        return Err(format!("{} is {:04o} already", i.path, new));
    }
    let mut p = Plan::new(format!("Permissions of {}: {} ({:04o}) -> {} ({:04o})", i.path, mode_string(i.mode), i.mode, mode_string(new), new), "storage").step(Step::Chmod { path: i.path.clone(), mode: new });
    p.notes.extend(mode_notes(i, new).into_iter().map(|n| format!("⚠ {n}")));
    if !i.acl.is_empty() {
        p.notes.push(format!("it has ACL entries too ({}), which can grant more than the mode shows", i.acl.join(", ")));
    }
    Ok(p)
}

/// A user or group id from a name or a number, in /etc/passwd or /etc/group.
fn id_of(file: &str, s: &str) -> Option<u32> {
    if let Ok(n) = s.parse() {
        return Some(n);
    }
    crate::fsys::lookup_id(&crate::fsys::Root::default(), file, s)
}

/// The plan that sets the owner and group (names or numbers; an empty one stays as it is).
pub fn chown_plan(i: &Info, owner: &str, group: &str) -> Result<Plan, String> {
    changeable(i)?;
    let (owner, group) = (owner.trim(), group.trim());
    let uid = if owner.is_empty() { i.uid } else { id_of("/etc/passwd", owner).ok_or_else(|| format!("Owner: no account named {}", sanitize(owner)))? };
    let gid = if group.is_empty() { i.gid } else { id_of("/etc/group", group).ok_or_else(|| format!("Group: no group named {}", sanitize(group)))? };
    if (uid, gid) == (i.uid, i.gid) {
        return Err(format!("{} belongs to {}:{} already", i.path, i.owner, i.group));
    }
    let mut p = Plan::new(format!("Owner of {}: {}:{} -> {}:{}", i.path, i.owner, i.group, name_of("/etc/passwd", uid), name_of("/etc/group", gid)), "storage").step(Step::Chown { path: i.path.clone(), uid, gid });
    if (i.mode & 0o6000 != 0 || i.caps.is_some()) && i.kind == "file" {
        p.notes.push("the kernel clears setuid, setgid and file capabilities when the owner changes: set them again if they must stay (a rollback does, while the file's content is the same)".into());
    }
    if i.kind == "directory" {
        p.notes.push("only the directory itself changes, not what is in it".into());
    }
    Ok(p)
}

/// The plan that puts back the SELinux context the policy gives this path (restorecon), undone
/// by the context it has now (chcon). The preview says what restorecon would change.
pub fn restorecon_plan(i: &Info) -> Result<Plan, String> {
    changeable(i)?;
    if !selinux_on() {
        return Err("SELinux isn't on here".into());
    }
    if !crate::util::which("restorecon") {
        return Err("restorecon isn't installed (policycoreutils)".into());
    }
    let old = i.context.clone().ok_or("its current context can't be read")?;
    let dry = crate::util::run(&["restorecon", "-n", "-v", "--", &i.path]);
    let would = dry.out.lines().chain(dry.err.lines()).find(|l| l.contains("Would relabel") || l.contains("relabel")).map(sanitize);
    let Some(would) = would else { return Err(format!("{} has its default context already ({old})", i.path)) };
    let mut p = Plan::new(format!("Restore the SELinux context of {}", i.path), "storage").step(Step::run_undo(&["restorecon", "-v", "--", &i.path], &["chcon", "--", &old, &i.path]));
    p.notes.push(would);
    p.notes.push("only this path: restorecon -R on a directory relabels what is in it too (run it in the terminal, F12, if that is meant)".into());
    Ok(p)
}

/// The popup's lines for `i`: kind, mode with its octal, owner, size, ACL, context, capabilities,
/// and what to watch out for.
pub fn describe(i: &Info) -> Vec<(String, String)> {
    let mut v = vec![
        ("Path".into(), i.path.clone()),
        ("Kind".into(), i.kind.clone()),
        ("Permissions".into(), format!("{}  ({:04o})", mode_string(i.mode), i.mode)),
        ("Owner".into(), format!("{} ({})", i.owner, i.uid)),
        ("Group".into(), format!("{} ({})", i.group, i.gid)),
        ("Size".into(), crate::util::fmt_bytes(i.size)),
    ];
    if !i.acl.is_empty() {
        v.push(("ACL".into(), i.acl.join(", ")));
    }
    if let Some(c) = &i.context {
        v.push(("SELinux".into(), c.clone()));
    }
    if let Some(c) = &i.caps {
        v.push(("Capabilities".into(), c.clone()));
    }
    for n in mode_notes(i, i.mode) {
        v.push(("Watch".into(), n));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ls -l's letters, the special bits included.
    #[test]
    fn modes() {
        assert_eq!(mode_string(0o755), "rwxr-xr-x");
        assert_eq!(mode_string(0o4755), "rwsr-xr-x");
        assert_eq!(mode_string(0o2640), "rw-r-S---");
        assert_eq!(mode_string(0o1777), "rwxrwxrwt");
        assert_eq!(mode_string(0o1776), "rwxrwxrwT");
    }

    /// Plans for a file of this test's own: a mode change with its warnings, no change refused,
    /// a bad mode refused, an owner change to the same owner refused; a link refused.
    #[test]
    fn plans() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("f");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        let i = info(f.to_str().unwrap()).unwrap();
        assert_eq!((i.kind.as_str(), i.mode), ("file", 0o644));
        let p = chmod_plan(&i, "4777").unwrap();
        assert!(matches!(&p.steps[0], Step::Chmod { mode, .. } if *mode == 0o4777));
        assert!(p.notes.iter().any(|n| n.contains("anyone can write")) && p.notes.iter().any(|n| n.contains("setuid")));
        assert!(chmod_plan(&i, "644").is_err());
        assert!(chmod_plan(&i, "8x").is_err());
        assert!(chown_plan(&i, &i.uid.to_string(), "").is_err());
        let l = dir.join("l");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        let li = info(l.to_str().unwrap()).unwrap();
        assert!(li.kind.starts_with("symbolic link"));
        assert!(chmod_plan(&li, "600").unwrap_err().contains("symbolic link"));
        // a link reads 0777, which says nothing about who can change anything
        assert_eq!(li.mode, 0o777);
        assert!(mode_notes(&li, li.mode).is_empty() && !describe(&li).iter().any(|(k, _)| k == "Watch"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
