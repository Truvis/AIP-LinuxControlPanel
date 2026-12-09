// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! File operations relative to a root directory ("/" in production, a temp dir in tests),
//! with atomic writes: temp file in the same directory, fsync, rename, fsync the directory.
//!
//! Why a root: every function that reads or changes the managed system takes a [`Root`], so
//! the same code runs against the real `/` and against a scratch directory in unit tests and
//! the fuzz tests, which can create any /etc they like without touching the machine.
//!
//! Why atomic writes: a configuration file must never be seen half-written. If the machine
//! loses power, or another program reads the file at the wrong moment, it finds either the
//! old content or the new content, never a truncated mix. rename(2) within one filesystem is
//! atomic, the two fsyncs make the data and the new directory entry durable before the call
//! returns, and the temp file is private (0600) until it has its final mode, so a secret is
//! never briefly world-readable.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The directory that stands for `/` of the system being managed: `/` itself in production,
/// a temp directory in tests. Paths passed to its methods are written as absolute paths
/// ("/etc/fstab") and are mapped under the root with [`Root::p`].
#[derive(Clone, Debug)]
pub struct Root(pub PathBuf);

/// What the engine records about a file before changing it, so a rollback can restore its
/// mode and owner along with its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    /// Permission bits including setuid, setgid and sticky (mode & 0o7777), without the file type.
    pub mode: u32,
    /// Owning user ID.
    pub uid: u32,
    /// Owning group ID.
    pub gid: u32,
    /// Size in bytes.
    pub len: u64,
    /// Is it a directory (after following symlinks)?
    pub is_dir: bool,
}

/// The real system.
impl Default for Root {
    fn default() -> Self {
        Root(PathBuf::from("/"))
    }
}

impl Root {
    /// Does this root manage the running system? Code that would affect more than files (start a
    /// service, run a tool that ignores the root) checks this first, so tests never do that.
    pub fn is_real(&self) -> bool {
        self.0 == Path::new("/")
    }

    /// Map an absolute path inside the managed system to a real path.
    ///
    /// The leading slash is stripped first because `Path::join` with an absolute path replaces
    /// the whole path instead of appending to it: `Path::new("/tmp/t").join("/etc")` is `/etc`.
    pub fn p(&self, abs: &str) -> PathBuf {
        self.0.join(abs.trim_start_matches('/'))
    }

    /// The raw bytes of a file under the root.
    pub fn read(&self, abs: &str) -> io::Result<Vec<u8>> {
        fs::read(self.p(abs))
    }

    /// A file as text (invalid UTF-8 becomes U+FFFD), or None when it can't be read.
    pub fn read_string(&self, abs: &str) -> Option<String> {
        self.read(abs).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// Does the path exist? A dangling symlink counts (symlink_metadata doesn't follow it),
    /// because for "may I create this file" purposes the name is taken.
    pub fn exists(&self, abs: &str) -> bool {
        fs::symlink_metadata(self.p(abs)).is_ok()
    }

    /// Mode, owner, size and type of a path (following symlinks), or None when it is missing.
    pub fn stat(&self, abs: &str) -> Option<Meta> {
        fs::metadata(self.p(abs)).ok().map(|m| Meta {
            mode: m.permissions().mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            len: m.len(),
            is_dir: m.is_dir(),
        })
    }

    /// Names in a directory, sorted (so output and plans are the same on every run), or an empty
    /// list when the directory is missing or unreadable.
    pub fn list(&self, abs: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.p(abs))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    /// Atomically replace `abs` with `data`, creating parent directories (0755) if needed.
    pub fn write_atomic(&self, abs: &str, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
        // The temp file goes in the target's own directory: rename(2) is only atomic within one
        // filesystem, and /tmp is often a different one (tmpfs).
        let target = self.p(abs);
        let dir = target.parent().ok_or_else(|| io::Error::other("no parent directory"))?;
        fs::create_dir_all(dir)?;
        let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        // A dot-name, so globs like /etc/cron.d/* and conf.d/*.conf don't pick it up mid-write,
        // with our PID in it, so two ctrlpanel processes can't collide on the same temp file.
        let tmp = dir.join(format!(".{name}.ctrlpanel-{}.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp); // left by a killed process that had this PID
        // The steps that can fail, in a closure so one `?` anywhere lands in the cleanup below.
        let result = (|| {
            // create_new refuses to follow or reuse anything already at the temp path (a symlink
            // planted there would otherwise redirect the write). 0600 until the final mode is set below,
            // so a file that ends up 0600 (shadow, a keyfile) is never readable by others meanwhile.
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(data)?;
            // Flush the data to disk before the rename makes it visible, so a crash can't leave the new
            // name pointing at empty or partial data.
            f.sync_all()?;
            drop(f);
            // set_permissions after creation: the mode given to open() would be reduced by the umask.
            fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
            if let Some((uid, gid)) = owner {
                chown_path(&tmp, uid, gid)?;
            }
            // Keep the replaced file's SELinux label and ACL (see copy_labels for why).
            copy_labels(&target, &tmp);
            // The atomic step: readers see the old file or the new one, never a mix.
            fs::rename(&tmp, &target)?;
            // fsync the directory too, so the rename itself survives a crash.
            File::open(dir)?.sync_all()
        })();
        // Don't leave a stray temp file behind when anything failed.
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Remove a file, or a whole directory tree. A symlink is removed itself, never followed
    /// (symlink_metadata), so removing a link to a directory can't delete what it points to.
    pub fn remove(&self, abs: &str) -> io::Result<()> {
        let p = self.p(abs);
        if fs::symlink_metadata(&p).map(|m| m.is_dir()).unwrap_or(false) {
            fs::remove_dir_all(p)
        } else {
            fs::remove_file(p)
        }
    }

    /// Set a path's permission bits.
    pub fn chmod(&self, abs: &str, mode: u32) -> io::Result<()> {
        open_nofollow(&self.p(abs))?.set_permissions(fs::Permissions::from_mode(mode))
    }

    /// Set a path's owner and group. Like [`Root::chmod`], never through a symbolic link.
    pub fn chown(&self, abs: &str, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::fchown(open_nofollow(&self.p(abs))?, Some(uid), Some(gid))
    }
}

/// The SELinux label and POSIX ACL of a file being replaced, copied to its replacement. A file
/// renamed into place otherwise gets its directory's defaults, and some files need their own:
/// /etc/crontab is system_cron_spool_t in an etc_t directory, and cron refuses to run its jobs
/// when it is labeled etc_t. Nothing happens where the file is new or has neither.
fn copy_labels(from: &Path, to: &Path) {
    use std::os::unix::ffi::OsStrExt;
    // The xattr calls take C strings; a path with a NUL byte can't exist, so just skip.
    let (Ok(src), Ok(dst)) = (std::ffi::CString::new(from.as_os_str().as_bytes()), std::ffi::CString::new(to.as_os_str().as_bytes())) else { return };
    // The two attributes that decide access: the SELinux context and the POSIX access ACL. 8 KiB
    // is far more than either needs (labels are tens of bytes, ACLs a few entries); a longer
    // value fails to read (ERANGE) and is simply not copied. The l* variants act on a symlink
    // itself, not its target. Errors are ignored on purpose: on a system without SELinux or
    // ACLs there is nothing to copy, and the write must not fail for that.
    for name in [c"security.selinux", c"system.posix_acl_access"] {
        let mut buf = vec![0u8; 8192];
        // SAFETY: NUL-terminated paths and name; the buffer is as long as the length passed.
        let n = unsafe { libc::lgetxattr(src.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            // SAFETY: as above, with the n bytes lgetxattr filled in.
            unsafe { libc::lsetxattr(dst.as_ptr(), name.as_ptr(), buf.as_ptr().cast(), n as usize, 0) };
        }
    }
}

/// chown(2) with both IDs, following symlinks.
fn chown_path(p: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::chown(p, Some(uid), Some(gid))
}

/// Open a path to change its mode or owner through the open file (fchmod, fchown), refusing a
/// symbolic link (O_NOFOLLOW: ELOOP). chmod(2) and chown(2) follow links, so a link swapped in
/// where a user can write (their home directory, /tmp) between the check and the change would
/// make root change the link's target instead: /etc/shadow, say (CWE-59). O_NONBLOCK keeps a
/// FIFO from blocking the open; O_NOCTTY keeps a terminal from becoming the controlling one.
fn open_nofollow(p: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC).open(p)
}

/// Look up a user or group id by name in the managed system's passwd/group files.
///
/// `file` is /etc/passwd or /etc/group: `name:x:id:...`, so the ID is the third field. Read
/// from the files under the root rather than through NSS (getpwnam), so tests can supply
/// their own and the answer never comes from LDAP or another network directory.
pub fn lookup_id(root: &Root, file: &str, name: &str) -> Option<u32> {
    root.read_string(file)?.lines().find_map(|l| {
        let mut f = l.split(':');
        // First field is the name; nth(1) skips the password field and yields the ID.
        (f.next()? == name).then(|| f.nth(1)?.parse().ok()).flatten()
    })
}

/// The reverse: the name for a user or group ID, or the number itself when no entry has it
/// (a file owned by a deleted user, say), so there is always something to show.
pub fn name_of(root: &Root, file: &str, id: u32) -> String {
    root.read_string(file)
        .and_then(|t| {
            t.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2].parse() == Ok(id)).then(|| f[0].to_string())
            })
        })
        .unwrap_or_else(|| id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// chmod and chown change a file and a directory, and refuse a symbolic link rather than
    /// change what it points to.
    #[test]
    fn chmod_and_chown_never_follow_a_link() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-fsys-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("d")).unwrap();
        fs::write(dir.join("secret"), "x").unwrap();
        fs::set_permissions(dir.join("secret"), fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(dir.join("secret"), dir.join("link")).unwrap();
        let root = Root(dir.clone());
        root.chmod("/d", 0o750).unwrap();
        assert_eq!(fs::metadata(dir.join("d")).unwrap().permissions().mode() & 0o7777, 0o750);
        assert!(root.chmod("/link", 0o666).is_err(), "a link is refused");
        assert_eq!(fs::metadata(dir.join("secret")).unwrap().permissions().mode() & 0o7777, 0o600, "its target is untouched");
        let (uid, gid) = (fs::metadata(dir.join("secret")).unwrap().uid(), fs::metadata(dir.join("secret")).unwrap().gid());
        assert!(root.chown("/link", uid, gid).is_err());
        root.chown("/secret", uid, gid).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    /// Write a new file (parents created), check content and mode, replace it, list, remove.
    #[test]
    fn atomic_write_and_stat() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-fsys-{}", std::process::id()));
        let root = Root(dir.clone());
        root.write_atomic("/etc/x/y.conf", b"a=1\n", 0o640, None).unwrap();
        assert_eq!(root.read_string("/etc/x/y.conf").unwrap(), "a=1\n");
        assert_eq!(root.stat("/etc/x/y.conf").unwrap().mode, 0o640);
        root.write_atomic("/etc/x/y.conf", b"a=2\n", 0o600, None).unwrap();
        assert_eq!(root.read_string("/etc/x/y.conf").unwrap(), "a=2\n");
        assert_eq!(root.list("/etc/x"), vec!["y.conf".to_string()]);
        root.remove("/etc/x/y.conf").unwrap();
        assert!(!root.exists("/etc/x/y.conf"));
        let _ = fs::remove_dir_all(dir);
    }
}
