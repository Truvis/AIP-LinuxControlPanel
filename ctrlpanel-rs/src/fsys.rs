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
//!
//! Why open directories instead of paths: root also changes files where other people can write
//! (~/.ssh/authorized_keys, a file in /tmp). A path is looked up again at each call, so its owner
//! can answer the second lookup differently from the first: a symbolic link in place of ~/.ssh or
//! of the temp file sends root's write, chmod or chown to another file (CWE-59, CWE-367). Every
//! change here walks to the directory once ([`Root::at`]), refuses the links that lead out of
//! somebody's reach, and then works on the open directory and the open file alone.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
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

    /// The raw bytes of a file under the root (see [`read_file`]: a regular file, not too large).
    pub fn read(&self, abs: &str) -> io::Result<Vec<u8>> {
        read_file(&self.p(abs))
    }

    /// A file as text (invalid UTF-8 becomes U+FFFD), or None when it can't be read.
    pub fn read_string(&self, abs: &str) -> Option<String> {
        self.read(abs).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// The start of a file that anybody may have put there, for a list of what it holds: 16 MiB, which no
    /// start file, crontab or desktop entry has. A home has room for any number of files that are one
    /// hole of 256 MB, and each was read whole. The audit says of a larger one that it wasn't read.
    pub fn read_start(&self, abs: &str) -> Option<String> {
        read_up_to(&self.p(abs), START_MAX, false).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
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

    /// Walk to the directory `abs` is in and hold it open, so what follows can't be sent
    /// elsewhere. `make` creates the directories that are missing (0755), but none beyond another
    /// account's link: whether that leads somewhere it may is only known at the end, and by then
    /// /etc/nologin (which keeps everyone out) would be there.
    ///
    /// Symbolic links are followed only when nobody but root (or the person running this) could
    /// have put them there: /lib to usr/lib, /home to /var/home. Another account's link (one it
    /// owns, or in a directory it owns) is followed only if it ends in a directory of that same
    /// account: ~/.ssh kept in ~/dotfiles works, ~/.ssh pointing at /root/.ssh is refused. There
    /// the account could make the change itself, so root adds nothing to what it can do. The
    /// owner is read from the directory held open, so it can't change afterwards.
    fn at(&self, abs: &str, make: bool) -> io::Result<At> {
        let mut todo: VecDeque<String> = abs.split('/').filter(|c| !c.is_empty() && *c != ".").map(str::to_string).collect();
        let name = todo.pop_back().unwrap_or_else(|| ".".into());
        if name == ".." {
            return Err(io::Error::other(format!("{abs}: a path that ends in .. names no file")));
        }
        if make {
            fs::create_dir_all(&self.0)?;
        }
        let walk = libc::O_PATH | libc::O_NOFOLLOW;
        let mut cur = OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(&self.0)?;
        // The account whose link was followed: where the walk ends must be its own.
        let mut whose: Option<u32> = None;
        let mut links = 0;
        let refuse = |uid: u32| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{abs} leads through a symbolic link that the account with uid {uid} controls, to a directory that isn't its own: not followed, as it could point at any file on the system"),
            )
        };
        while let Some(c) = todo.pop_front() {
            let cname = CString::new(c.as_str())?;
            let next = match openat(&cur, &cname, walk, 0) {
                Err(e) if make && e.kind() == io::ErrorKind::NotFound => {
                    if let Some(uid) = whose {
                        return Err(io::Error::new(e.kind(), format!("{abs} leads through a symbolic link that the account with uid {uid} controls, to a directory that isn't there: make it first, as that account")));
                    }
                    // SAFETY: an open directory and a NUL-terminated name.
                    if unsafe { libc::mkdirat(cur.as_raw_fd(), cname.as_ptr(), 0o777) } != 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::AlreadyExists {
                            return Err(e);
                        }
                    }
                    openat(&cur, &cname, walk, 0)?
                }
                r => r?,
            };
            let m = next.metadata()?;
            if m.file_type().is_symlink() {
                links += 1;
                if links > 40 {
                    return Err(io::Error::from_raw_os_error(libc::ELOOP));
                }
                let dir_uid = cur.metadata()?.uid();
                if let Some(uid) = [m.uid(), dir_uid].into_iter().find(|u| !trusted(*u)) {
                    if whose.is_some_and(|w| w != uid) {
                        return Err(refuse(uid));
                    }
                    whose = Some(uid);
                }
                let target = link_target(&next, c"")?;
                if target.starts_with('/') {
                    cur = OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open("/")?;
                }
                for part in target.split('/').filter(|p| !p.is_empty() && *p != ".").rev() {
                    todo.push_front(part.to_string());
                }
            } else if m.is_dir() {
                cur = next;
            } else {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
        }
        if let Some(uid) = whose
            && cur.metadata()?.uid() != uid
        {
            return Err(refuse(uid));
        }
        Ok(At { dir: cur, name: CString::new(name)? })
    }

    /// Open the directory `abs` to list it and to open what is in it by name: links are followed as
    /// [`Root::at`] does, and its access time stays as it is.
    pub(crate) fn open_dir(&self, abs: &str) -> io::Result<File> {
        // at() opens the directory a name is in; which name doesn't matter
        let dir = self.at(&format!("{abs}/x"), false)?.dir;
        untouched(|quiet| openat(&dir, c".", libc::O_RDONLY | libc::O_DIRECTORY | quiet, 0))
    }

    /// The SELinux context and the ACL of a file, for a record that brings it back after it was removed; none
    /// where it has none.
    pub fn labels(&self, abs: &str) -> Labels {
        self.at(abs, false).and_then(|at| openat(&at.dir, &at.name, LOOK, 0)).map(|f| LABELS.iter().filter_map(|n| Some((n.to_str().ok()?.to_string(), crate::sys::forensics::hash::hex(&label(&f, n)?)))).collect()).unwrap_or_default()
    }

    /// Atomically replace `abs` with `data`, creating parent directories (0755) if needed.
    pub fn write_atomic(&self, abs: &str, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
        self.write_labelled(abs, data, mode, owner, &Labels::new())
    }

    /// The same, for a file that may be gone: it gets the labels it had then ([`Root::labels`]). One that is
    /// there keeps its own.
    pub fn write_labelled(&self, abs: &str, data: &[u8], mode: u32, owner: Option<(u32, u32)>, had: &Labels) -> io::Result<()> {
        // The temp file goes in the target's own directory: rename(2) is only atomic within one
        // filesystem, and /tmp is often a different one (tmpfs).
        let at = self.at(abs, true)?;
        // A dot-name, so globs like /etc/cron.d/* and conf.d/*.conf don't pick it up mid-write,
        // with our PID in it, so two ctrlpanel processes can't collide on the same temp file.
        let tmp = CString::new([b".", at.name.as_bytes(), format!(".ctrlpanel-{}.tmp", std::process::id()).as_bytes()].concat())?;
        let _ = at.unlink(&tmp, 0); // left by a killed process that had this PID
        // The steps that can fail, in a closure so one `?` anywhere lands in the cleanup below.
        let result = (|| {
            // O_EXCL refuses to follow or reuse anything already at the temp path (a symlink
            // planted there would otherwise redirect the write). 0600 until the final mode is set below,
            // so a file that ends up 0600 (shadow, a keyfile) is never readable by others meanwhile.
            let mut f = openat(&at.dir, &tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW, 0o600)?;
            f.write_all(data)?;
            // Owner, mode and labels on the open file, never by name: in a directory someone else
            // can write to, the name may be a link to /etc/shadow by now. The owner first, as
            // chown(2) clears the setuid and setgid bits of the mode.
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
            }
            // set after creation: the mode given to open() would be reduced by the umask.
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            // Keep the replaced file's SELinux label and ACL (see copy_labels for why).
            match openat(&at.dir, &at.name, LOOK, 0) {
                Ok(old) => copy_labels(&old, &f),
                Err(_) => put_labels(had, &f),
            }
            // Flush it to disk before the rename makes it visible, so a crash can't leave the new
            // name pointing at empty or partial data.
            f.sync_all()?;
            // The atomic step: readers see the old file or the new one, never a mix.
            // SAFETY: an open directory and NUL-terminated names.
            cvt(unsafe { libc::renameat(at.dir.as_raw_fd(), tmp.as_ptr(), at.dir.as_raw_fd(), at.name.as_ptr()) })?;
            // fsync the directory too, so the rename itself survives a crash.
            openat(&at.dir, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?.sync_all()
        })();
        // Don't leave a stray temp file behind when anything failed.
        if result.is_err() {
            let _ = at.unlink(&tmp, 0);
        }
        result
    }

    /// Remove a file, or a whole directory tree. A symlink is removed itself, never followed,
    /// so removing a link to a directory can't delete what it points to.
    pub fn remove(&self, abs: &str) -> io::Result<()> {
        let at = self.at(abs, false)?;
        if openat(&at.dir, &at.name, libc::O_PATH | libc::O_NOFOLLOW, 0)?.metadata()?.is_dir() {
            // the directory held open, by its name in /proc: remove_dir_all walks down from there
            // on open directories itself (CVE-2022-21658 was that std once didn't)
            let held = PathBuf::from(format!("/proc/self/fd/{}", at.dir.as_raw_fd()));
            let base = if held.exists() { held } else { self.p(abs).parent().map(Path::to_path_buf).unwrap_or_default() };
            fs::remove_dir_all(base.join(at.name.to_string_lossy().as_ref()))
        } else {
            at.unlink(&at.name, 0)
        }
    }

    /// Set a path's permission bits.
    pub fn chmod(&self, abs: &str, mode: u32) -> io::Result<()> {
        self.open_to_change(abs)?.set_permissions(fs::Permissions::from_mode(mode))
    }

    /// Set a path's owner and group. Like [`Root::chmod`], never through a symbolic link.
    pub fn chown(&self, abs: &str, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::fchown(self.open_to_change(abs)?, Some(uid), Some(gid))
    }

    /// Open a path to change its mode or owner through the open file (fchmod, fchown), refusing a
    /// symbolic link (O_NOFOLLOW: ELOOP). chmod(2) and chown(2) follow links, so a link swapped in
    /// where a user can write (their home directory, /tmp) between the check and the change would
    /// make root change the link's target instead: /etc/shadow, say (CWE-59). A hard link would do
    /// the same where the kernel lets users link files they don't own (fs.protected_hardlinks=0):
    /// a file with other names, in the directory of an account that doesn't own it, is refused.
    pub(crate) fn open_to_change(&self, abs: &str) -> io::Result<File> {
        let at = self.at(abs, false)?;
        let f = openat(&at.dir, &at.name, LOOK, 0)?;
        let (m, dir) = (f.metadata()?, at.dir.metadata()?.uid());
        if !m.is_dir() && m.nlink() > 1 && !trusted(dir) && m.uid() != dir {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{abs} is a hard link to a file of another account (uid {}), in a directory of uid {dir}: not changed, as the file has other names", m.uid())));
        }
        Ok(f)
    }

    /// Make a directory with this mode, its parents too (0755). False when the name is taken.
    pub fn mkdir(&self, abs: &str, mode: u32) -> io::Result<bool> {
        let at = self.at(abs, true)?;
        // SAFETY: an open directory and a NUL-terminated name. 0700 until it has its own mode.
        if unsafe { libc::mkdirat(at.dir.as_raw_fd(), at.name.as_ptr(), 0o700) } != 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::AlreadyExists { Ok(false) } else { Err(e) };
        }
        // through the open directory: the mode given to mkdir is reduced by the umask
        openat(&at.dir, &at.name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)?.set_permissions(fs::Permissions::from_mode(mode))?;
        Ok(true)
    }

    /// Remove an empty directory.
    pub fn rmdir(&self, abs: &str) -> io::Result<()> {
        let at = self.at(abs, false)?;
        at.unlink(&at.name, libc::AT_REMOVEDIR)
    }

    /// Make a symbolic link at `abs` to `target`, with the directories above it; fails when the
    /// name is taken.
    pub fn symlink(&self, abs: &str, target: &str) -> io::Result<()> {
        let at = self.at(abs, true)?;
        let t = CString::new(target)?;
        // SAFETY: an open directory and NUL-terminated names.
        cvt(unsafe { libc::symlinkat(t.as_ptr(), at.dir.as_raw_fd(), at.name.as_ptr()) }).map(drop)
    }

    /// Remove the symbolic link at `abs`, if it is one and (with `only`) still points there:
    /// what it pointed to, or None when something else is there now.
    pub fn unlink_symlink(&self, abs: &str, only: Option<&str>) -> io::Result<Option<String>> {
        let at = self.at(abs, false)?;
        if !openat(&at.dir, &at.name, libc::O_PATH | libc::O_NOFOLLOW, 0)?.metadata()?.file_type().is_symlink() {
            return Ok(None);
        }
        let target = link_target(&at.dir, &at.name)?;
        if only.is_some_and(|o| o != target) {
            return Ok(None);
        }
        at.unlink(&at.name, 0)?;
        Ok(Some(target))
    }

    /// rename(2) that fails instead of replacing an existing `to`: see [`rename_new`].
    pub fn rename_noreplace(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (self.at(from, false)?, self.at(to, false)?);
        rename_new((&f.dir, &f.name), (&t.dir, &t.name))
    }
}

/// Rename a name in one open directory to a name in another (or the same) without replacing one that is
/// there (renameat2 RENAME_NOREPLACE, called through syscall(2) so the binary still loads on glibc older
/// than 2.28). File systems without the flag get a check-then-rename fallback.
pub(crate) fn rename_new(from: (&File, &CStr), to: (&File, &CStr)) -> io::Result<()> {
    let ((fd, name), (to_fd, to_name)) = (from, to);
    // The flag's value from <linux/fs.h>; see rename(2).
    const RENAME_NOREPLACE: libc::c_uint = 1;
    // SAFETY: open directories and NUL-terminated names that live across the call.
    let r = unsafe { libc::syscall(libc::SYS_renameat2, fd.as_raw_fd(), name.as_ptr(), to_fd.as_raw_fd(), to_name.as_ptr(), RENAME_NOREPLACE) };
    if r == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    // EINVAL: the file system doesn't support the flag. ENOSYS: the kernel has no renameat2
    // (it arrived in Linux 3.15). Either way, check and then rename: a small race, acceptable
    // for what this is used on: root's configuration directories, and evidence on a share.
    match e.raw_os_error() {
        Some(libc::EINVAL) | Some(libc::ENOSYS) => {
            if openat(to_fd, to_name, libc::O_PATH | libc::O_NOFOLLOW, 0).is_ok() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            // SAFETY: as above.
            cvt(unsafe { libc::renameat(fd.as_raw_fd(), name.as_ptr(), to_fd.as_raw_fd(), to_name.as_ptr()) }).map(drop)
        }
        _ => Err(e),
    }
}

/// A name in a directory held open: what [`Root::at`] walks to.
struct At {
    /// The directory (O_PATH: only a place to work from).
    dir: File,
    /// The last component of the path.
    name: CString,
}

impl At {
    /// unlinkat(2) of a name in the directory.
    fn unlink(&self, name: &CStr, flags: libc::c_int) -> io::Result<()> {
        // SAFETY: an open directory and a NUL-terminated name.
        cvt(unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), flags) }).map(drop)
    }
}

/// How a file is opened to look at it or to change its mode, owner or labels: never through a
/// link; O_NONBLOCK keeps a FIFO from blocking the open; O_NOCTTY keeps a terminal from becoming
/// the controlling one.
const LOOK: libc::c_int = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;

/// Whether links of this account are followed: root's, and those of whoever runs this.
fn trusted(uid: u32) -> bool {
    uid == 0 || uid == crate::util::euid()
}

/// A system call's -1 as the error it left in errno.
fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// Open without changing the access time: `open` gets O_NOATIME to add, which only the owner and root may
/// ask for, and without it where that is refused.
pub(crate) fn untouched(open: impl Fn(libc::c_int) -> io::Result<File>) -> io::Result<File> {
    open(libc::O_NOATIME).or_else(|e| if e.raw_os_error() == Some(libc::EPERM) { open(0) } else { Err(e) })
}

/// openat(2), close-on-exec; tried again when a signal interrupts it.
pub(crate) fn openat(dir: &File, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
    loop {
        // SAFETY: an open directory and a NUL-terminated name; mode is passed as the unsigned int
        // a variadic call promotes it to.
        match cvt(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) }) {
            // SAFETY: a descriptor openat just returned, owned by nobody else.
            Ok(fd) => return Ok(unsafe { File::from_raw_fd(fd) }),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// [`link_bytes`] as text.
fn link_target(dir: &File, name: &CStr) -> io::Result<String> {
    String::from_utf8(link_bytes(dir, name)?).map_err(|_| io::Error::other("a symbolic link whose target isn't UTF-8"))
}

/// readlinkat(2); an empty name reads the link `dir` itself is open on (O_PATH).
pub(crate) fn link_bytes(dir: &File, name: &CStr) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: an open descriptor, a NUL-terminated name and a buffer as long as the length passed.
    let n = unsafe { libc::readlinkat(dir.as_raw_fd(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// A directory only this process can enter, removed with everything in it when this is dropped.
/// mkdtemp(3) makes it new, mode 0700, with a random name: a name worked out from the PID and the
/// time could be made first by somebody else, who would then own what root puts in it (CWE-377).
pub struct PrivateDir(PathBuf);

impl PrivateDir {
    /// In $TMPDIR when that is a directory, else in /tmp; `tag` says whose it is (letters).
    pub fn new(tag: &str) -> io::Result<PrivateDir> {
        let base = std::env::var("TMPDIR").ok().filter(|d| Path::new(d).is_dir()).unwrap_or_else(|| "/tmp".into());
        let mut buf = CString::new(format!("{base}/ctrlpanel-{tag}-XXXXXX"))?.into_bytes_with_nul();
        // SAFETY: a writable, NUL-terminated template ending in XXXXXX, which it fills in place.
        if unsafe { libc::mkdtemp(buf.as_mut_ptr().cast()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        buf.pop();
        Ok(PrivateDir(PathBuf::from(String::from_utf8_lossy(&buf).into_owned())))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The most [`read_file`] reads.
pub(crate) const READ_MAX: u64 = 256 << 20;

/// A regular file's bytes. A FIFO in a home directory would block a plain open or read until
/// somebody writes to it, a device could have side effects or never end, and a file of any size
/// would be read into memory: O_NONBLOCK, the type and [`READ_MAX`] stop all three, so an account
/// can't hang or kill a scan that root runs over its files. /proc and /sys files are regular ones.
pub fn read_file(p: &Path) -> io::Result<Vec<u8>> {
    read_up_to(p, READ_MAX, true)
}

/// What [`Root::read_start`] reads of a file.
const START_MAX: u64 = 16 << 20;

/// [`read_file`] with this limit: a larger file is an error where it has to be read `whole`, and else its
/// start is enough. The access time stays as it is: when a history or a program was last read is a trace
/// that an investigation needs.
fn read_up_to(p: &Path, max: u64, whole: bool) -> io::Result<Vec<u8>> {
    let f = untouched(|quiet| OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | quiet).open(p))?;
    let m = f.metadata()?;
    if m.is_dir() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    if !m.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    // /proc and /sys files say 0 (or 4096): the size is a hint, the limit is on what is read
    let mut v = Vec::with_capacity(m.len().min(1 << 20) as usize);
    f.take(max + u64::from(whole)).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        return Err(io::Error::other(format!("larger than {} MiB", max >> 20)));
    }
    Ok(v)
}

/// The SELinux label and POSIX ACL of a file being replaced, copied to its replacement. A file
/// renamed into place otherwise gets its directory's defaults, and some files need their own:
/// /etc/crontab is system_cron_spool_t in an etc_t directory, and cron refuses to run its jobs
/// when it is labeled etc_t. Nothing happens where the file is new or has neither.
fn copy_labels(from: &File, to: &File) {
    for name in LABELS {
        if let Some(v) = label(from, name) {
            set_label(to, name, &v);
        }
    }
}

/// Labels as a record keeps them: the attribute's name, and its value in hex.
pub type Labels = Vec<(String, String)>;

/// The two attributes that decide access: the SELinux context and the POSIX access ACL.
const LABELS: [&std::ffi::CStr; 2] = [c"security.selinux", c"system.posix_acl_access"];

fn put_labels(had: &Labels, to: &File) {
    for name in LABELS {
        let hex = had.iter().find(|(n, _)| n.as_bytes() == name.to_bytes()).map_or("", |(_, v)| v.as_str());
        let v: Option<Vec<u8>> = hex.as_bytes().chunks(2).map(|b| u8::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok()).collect();
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            set_label(to, name, &v);
        }
    }
}

/// One attribute of an open file. 8 KiB is far more than either needs (labels are tens of bytes, ACLs a few
/// entries); a longer value fails to read (ERANGE) and is simply not copied.
fn label(f: &File, name: &std::ffi::CStr) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 8192];
    // SAFETY: an open file and a NUL-terminated name; the buffer is as long as the length passed.
    let n = unsafe { libc::fgetxattr(f.as_raw_fd(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    buf.truncate(usize::try_from(n).ok().filter(|n| *n > 0)?);
    Some(buf)
}

/// Errors are ignored on purpose: on a system without SELinux or ACLs there is nothing to set, and the write
/// must not fail for that.
fn set_label(f: &File, name: &std::ffi::CStr, v: &[u8]) {
    // SAFETY: an open file, a NUL-terminated name, and as many bytes as the length passed.
    unsafe { libc::fsetxattr(f.as_raw_fd(), name.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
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

    /// A file somebody made huge at no cost is read only as far as any real one goes; one that has to be
    /// whole is refused, as before.
    #[test]
    fn only_the_start_of_a_huge_file() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-huge-{}", std::process::id())));
        root.write_atomic("/home/u/.ssh/rc", b"xauth\n", 0o644, None).unwrap();
        let grow = |n: u64| File::options().write(true).open(root.p("/home/u/.ssh/rc")).unwrap().set_len(n).unwrap();
        assert_eq!(root.read_start("/home/u/.ssh/rc").as_deref(), Some("xauth\n"));
        grow(READ_MAX + 1);
        let t = root.read_start("/home/u/.ssh/rc").unwrap();
        assert!(t.starts_with("xauth\n") && t.len() as u64 == START_MAX);
        assert!(root.read("/home/u/.ssh/rc").unwrap_err().to_string().contains("larger than"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// Reading a file leaves the time it was last read alone, and so does listing a directory opened for it;
    /// a directory is reached through the links that root made.
    #[test]
    fn reading_leaves_the_access_time() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-atime-{}", std::process::id())));
        let _ = fs::remove_dir_all(&root.0);
        root.write_atomic("/d/history", b"id\n", 0o600, None).unwrap();
        std::os::unix::fs::symlink("d", root.p("/link")).unwrap();
        // older than a day: relatime would write a new one
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        for p in ["/d/history", "/d"] {
            File::open(root.p(p)).unwrap().set_times(fs::FileTimes::new().set_accessed(old)).unwrap();
        }
        assert_eq!(root.read_string("/d/history").as_deref(), Some("id\n"));
        assert_eq!(root.read_start("/d/history").as_deref(), Some("id\n"));
        let d = root.open_dir("/link").unwrap();
        assert_eq!(d.metadata().unwrap().ino(), fs::metadata(root.p("/d")).unwrap().ino());
        for p in ["/d/history", "/d"] {
            assert_eq!(fs::metadata(root.p(p)).unwrap().accessed().unwrap(), old, "{p}");
        }
        assert!(root.open_dir("/d/history").is_err() && root.open_dir("/none").is_err());
        let _ = fs::remove_dir_all(&root.0);
    }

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

    /// A tree of its own for a test, empty.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-fsys-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Links on the way to a file: root's own are followed (and the directories behind them are
    /// where the change lands); another account's only to a directory of that same account.
    #[test]
    fn a_users_link_never_leads_root_out_of_their_files() {
        use std::os::unix::fs::{chown, lchown, symlink};
        let dir = scratch("walk");
        let root = Root(dir.clone());
        // a link of our own, absolute and relative
        fs::create_dir_all(dir.join("usr/lib")).unwrap();
        symlink("usr/lib", dir.join("lib")).unwrap();
        symlink(dir.join("usr"), dir.join("abs")).unwrap();
        root.write_atomic("/lib/a.conf", b"1", 0o644, None).unwrap();
        root.write_atomic("/abs/lib/b.conf", b"2", 0o644, None).unwrap();
        assert_eq!((fs::read(dir.join("usr/lib/a.conf")).unwrap(), fs::read(dir.join("usr/lib/b.conf")).unwrap()), (b"1".to_vec(), b"2".to_vec()));
        symlink("loop", dir.join("loop")).unwrap();
        assert!(root.write_atomic("/loop/x", b"", 0o644, None).is_err());
        if !crate::util::is_root() {
            let _ = fs::remove_dir_all(dir);
            return; // the rest gives files to other accounts
        }
        let (ann, bob) = (4242, 4243);
        for (d, uid) in [("root/.ssh", 0), ("home/ann/dotfiles/ssh", ann), ("home/bob/.ssh", bob)] {
            fs::create_dir_all(dir.join(d)).unwrap();
            fs::write(dir.join(d).join("authorized_keys"), "old\n").unwrap();
            chown(dir.join(d).join("authorized_keys"), Some(uid), Some(uid)).unwrap();
            chown(dir.join(d), Some(uid), Some(uid)).unwrap();
        }
        chown(dir.join("home/ann"), Some(ann), Some(ann)).unwrap();
        let link = dir.join("home/ann/.ssh");
        let keys = "/home/ann/.ssh/authorized_keys";
        // pointing at root's or bob's directory, whoever owns the link itself: nothing is changed there
        for (to, victim, link_uid) in [("root/.ssh", 0, ann), ("root/.ssh", 0, 0), ("home/bob/.ssh", bob, ann)] {
            let _ = fs::remove_file(&link);
            symlink(dir.join(to), &link).unwrap();
            lchown(&link, Some(link_uid), Some(link_uid)).unwrap();
            for e in [
                root.write_atomic(keys, b"evil", 0o600, None).unwrap_err(),
                root.chown(keys, ann, ann).unwrap_err(),
                root.chmod(keys, 0o666).unwrap_err(),
                root.remove(keys).unwrap_err(),
                root.mkdir("/home/ann/.ssh/d", 0o777).unwrap_err(),
                root.symlink("/home/ann/.ssh/l", "/x").unwrap_err(),
                root.rename_noreplace(keys, "/home/ann/k").unwrap_err(),
            ] {
                assert!(e.to_string().contains("symbolic link that the account with uid 4242 controls"), "{to}: {e}");
            }
            let m = fs::metadata(dir.join(to).join("authorized_keys")).unwrap();
            assert_eq!((m.uid(), m.mode() & 0o777, fs::read(dir.join(to).join("authorized_keys")).unwrap()), (victim, 0o644, b"old\n".to_vec()));
            assert_eq!(fs::read_dir(dir.join(to)).unwrap().count(), 1, "nothing new in {to}");
        }
        // a link to a place that isn't there makes nothing, wherever it points: /etc/nologin, even
        // as an empty directory, keeps everyone out
        for to in [dir.join("etc/nologin"), dir.join("home/ann/not/made/yet")] {
            fs::create_dir_all(dir.join("etc")).unwrap();
            fs::remove_file(&link).unwrap();
            symlink(&to, &link).unwrap();
            lchown(&link, Some(ann), Some(ann)).unwrap();
            for e in [root.write_atomic(keys, b"evil", 0o600, None).unwrap_err(), root.mkdir("/home/ann/.ssh/d", 0o755).unwrap_err()] {
                assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
            }
            assert!(!to.exists() && !dir.join("home/ann/not").exists(), "{}", to.display());
        }
        // their own directory, kept elsewhere: followed
        fs::remove_file(&link).unwrap();
        symlink("dotfiles/ssh", &link).unwrap();
        lchown(&link, Some(ann), Some(ann)).unwrap();
        root.write_atomic(keys, b"new\n", 0o600, Some((ann, ann))).unwrap();
        let m = fs::metadata(dir.join("home/ann/dotfiles/ssh/authorized_keys")).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777), (ann, 0o600));
        // a hard link to someone else's file in their directory (fs.protected_hardlinks=0)
        fs::hard_link(dir.join("root/.ssh/authorized_keys"), dir.join("home/ann/hard")).unwrap();
        assert!(root.chown("/home/ann/hard", ann, ann).unwrap_err().to_string().contains("hard link"));
        assert_eq!(fs::metadata(dir.join("root/.ssh/authorized_keys")).unwrap().uid(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    /// The race itself: while root writes a file in someone's directory again and again, they keep
    /// putting a link to a file of root's in place of the temp file. Whatever they win, that file
    /// keeps its owner, mode and content. (With chmod and chown by name it lost its owner within a
    /// few hundred tries.)
    #[test]
    fn a_temp_file_swapped_for_a_link_changes_nothing_else() {
        use std::sync::atomic::{AtomicBool, Ordering};
        if !crate::util::is_root() {
            return;
        }
        let dir = scratch("race");
        let home = dir.join("ann");
        fs::create_dir_all(&home).unwrap();
        fs::write(dir.join("shadow"), "secret").unwrap();
        fs::set_permissions(dir.join("shadow"), fs::Permissions::from_mode(0o600)).unwrap();
        let (stop, tmp) = (AtomicBool::new(false), home.join(format!(".f.ctrlpanel-{}.tmp", std::process::id())));
        let root = Root(dir.clone());
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    if fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_file()) && fs::remove_file(&tmp).is_ok() {
                        let _ = std::os::unix::fs::symlink(dir.join("shadow"), &tmp);
                    }
                }
            });
            for _ in 0..400 {
                let _ = root.write_atomic("/ann/f", b"x", 0o644, Some((4242, 4242)));
            }
            stop.store(true, Ordering::Relaxed);
        });
        let m = fs::metadata(dir.join("shadow")).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777, fs::read(dir.join("shadow")).unwrap()), (0, 0o600, b"secret".to_vec()));
        let _ = fs::remove_dir_all(dir);
    }

    /// A FIFO, a device and a directory are refused at once, not waited for; /proc files, whose
    /// size reads 0, are read whole.
    #[test]
    fn only_regular_files_are_read() {
        let dir = scratch("read");
        let c = CString::new(dir.join("fifo").to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        fs::File::create(dir.join("huge")).unwrap().set_len(READ_MAX + 1).unwrap();
        let root = Root(dir.clone());
        assert!(root.read("/fifo").unwrap_err().to_string().contains("not a regular file"));
        assert!(root.read("/huge").unwrap_err().to_string().contains("larger than"));
        assert!(root.read("/").is_err() && read_file(Path::new("/dev/zero")).is_err());
        assert!(String::from_utf8(read_file(Path::new("/proc/self/status")).unwrap()).unwrap().contains("Pid:"));
        let _ = fs::remove_dir_all(dir);
    }

    /// The setuid bit survives a write that also sets the owner (chown clears it).
    #[test]
    fn a_rewritten_file_keeps_its_special_bits() {
        let dir = scratch("suid");
        let root = Root(dir.clone());
        let me = fs::metadata(&dir).unwrap();
        root.write_atomic("/tool", b"x", 0o4755, Some((me.uid(), me.gid()))).unwrap();
        assert_eq!(root.stat("/tool").unwrap().mode, 0o4755);
        assert!(root.mkdir("/a/b", 0o750).unwrap() && !root.mkdir("/a/b", 0o700).unwrap());
        assert_eq!(root.stat("/a/b").unwrap().mode, 0o750);
        root.symlink("/a/l", "b").unwrap();
        assert_eq!((root.unlink_symlink("/a/l", Some("c")).unwrap(), root.unlink_symlink("/a/l", Some("b")).unwrap()), (None, Some("b".into())));
        root.rmdir("/a/b").unwrap();
        root.write_atomic("/a/d/e", b"", 0o600, None).unwrap();
        root.remove("/a").unwrap();
        assert!(!root.exists("/a"));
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
