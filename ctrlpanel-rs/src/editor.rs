// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Editing a file in the user's own editor, the way sudoedit(8) does it: the editor works on a
//! copy in a private directory, and when ctrlpanel was started with sudo it runs as the user who
//! ran sudo, so neither the editor nor its plugins run as root or touch the real file. The copy
//! is read back without following links and must still be a regular file; the change then goes
//! through a plan like every other change (preview, check, reload, record, rollback).
//!
//! The editor is $SUDO_EDITOR, $VISUAL or $EDITOR (the first that is set, split on spaces:
//! quoting isn't supported), else the first of editor, nano, vim and vi on the PATH.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use crate::fsys::PrivateDir;
use crate::util::which;

/// The largest edited copy that is read back: 16 MiB, far beyond any configuration file, so
/// a runaway editor can't make this program read an unbounded file.
const MAX: u64 = 16 << 20;

/// The editor to run, as an argument list: the first of $SUDO_EDITOR, $VISUAL and $EDITOR
/// that is set and not blank (the order sudoedit(8) uses), split on whitespace, so
/// `code --wait` works but a path with a space in it doesn't. Otherwise the first of `editor`
/// (Debian's alternatives link), nano, vim and vi found on the PATH.
pub fn editor_argv() -> Option<Vec<String>> {
    for var in ["SUDO_EDITOR", "VISUAL", "EDITOR"] {
        if let Ok(v) = std::env::var(var) {
            let argv: Vec<String> = v.split_whitespace().map(str::to_string).collect();
            if !argv.is_empty() {
                return Some(argv);
            }
        }
    }
    ["editor", "nano", "vim", "vi"].iter().find(|e| which(e)).map(|e| vec![e.to_string()])
}

/// The user to run the editor as: whoever ran sudo, when ctrlpanel runs as root through it.
///
/// The name is about dropping privileges; it has nothing to do with the `Drop` trait.
struct Drop {
    /// The invoking user's uid (SUDO_UID).
    uid: u32,
    /// Their primary group (SUDO_GID).
    gid: u32,
    /// Their supplementary groups from /etc/group, plus the primary one.
    groups: Vec<libc::gid_t>,
    /// Their login name, for USER and LOGNAME.
    name: String,
    /// Their home directory, for HOME, so the editor reads their settings (.vimrc, .nanorc), not
    /// root's.
    home: String,
}

/// The invoking user when this process is root through sudo: SUDO_UID (not 0) and SUDO_GID,
/// which sudo sets, with the name and home directory from /etc/passwd. None when not root,
/// when root ran it directly, or when the user isn't in /etc/passwd (a directory user from
/// LDAP or SSSD, say); the editor then runs as the current user, which is root in the last two
/// cases.
fn sudo_user() -> Option<Drop> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    // SUDO_UID 0 means root itself ran sudo: there is no one to drop to.
    let uid: u32 = std::env::var("SUDO_UID").ok()?.parse().ok().filter(|u| *u != 0)?;
    let gid: u32 = std::env::var("SUDO_GID").ok()?.parse().ok()?;
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let entry = passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.len() > 5 && f[2].parse() == Ok(uid))?;
    let name = entry[0].to_string();
    let home = entry[5].to_string();
    // supplementary groups, worked out before the fork: nothing in the child may allocate
    let mut groups: Vec<libc::gid_t> = vec![gid];
    for l in fs::read_to_string("/etc/group").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() > 3
            && f[3].split(',').any(|m| m == name)
            && let Ok(g) = f[2].parse()
        {
            groups.push(g);
        }
    }
    // The primary group can be listed as a member group too: keep each once.
    groups.sort_unstable();
    groups.dedup();
    Some(Drop { uid, gid, groups, name, home })
}

/// Read the edited copy: not through a link, and only if it is still a regular file.
///
/// `user` is who edited it: a hard link to a file that isn't theirs (possible where
/// fs.protected_hardlinks is 0) would have root read them that file.
fn read_back(p: &Path, user: Option<u32>) -> Result<String, String> {
    // The directory belongs to the user while the editor runs, so anything may be there now.
    // O_NOFOLLOW: a link put in place of the copy fails to open instead of being followed (to
    // /etc/shadow, say). O_NONBLOCK: a FIFO there can't make the open hang; it is then refused as
    // not a regular file. See open(2).
    let mut f: File = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).map_err(|e| format!("can't read the edited copy back: {e}"))?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err("the edited copy is no longer a regular file; nothing changed".into());
    }
    if m.nlink() > 1 && user.is_some_and(|u| u != m.uid()) {
        return Err("the edited copy is now a link to somebody else's file; nothing changed".into());
    }
    if m.len() > MAX {
        return Err("the edited copy is larger than 16 MiB; nothing changed".into());
    }
    let mut b = Vec::new();
    f.read_to_end(&mut b).map_err(|e| e.to_string())?;
    String::from_utf8(b).map_err(|_| "the edited copy isn't UTF-8 text; nothing changed".to_string())
}

/// Let the user edit `initial` as a file named like `target`. Ok(None): saved unchanged or
/// not saved. The terminal must already be in normal (cooked) mode.
pub fn edit(target: &str, initial: &str) -> Result<Option<String>, String> {
    let argv = editor_argv().ok_or("no editor found: set EDITOR (or install nano or vi)")?;
    // Removed however this ends, when `private` goes out of scope.
    let private = PrivateDir::new("edit").map_err(|e| format!("can't create a private directory: {e}"))?;
    let dir = private.path();
    // The copy keeps the target's file name, so the editor picks the right syntax highlighting. A
    // name starting with a dot (".." among them) becomes "file", so the copy stays in the directory.
    let name = target.rsplit('/').next().filter(|n| !n.is_empty() && !n.starts_with('.')).unwrap_or("file");
    let copy = dir.join(name);
    // Everything runs before `private` is dropped, so the copy is gone however it ends.
    (|| {
        // A new file (create_new) that only this process can read until it is handed over.
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&copy).map_err(|e| e.to_string())?;
        f.write_all(initial.as_bytes()).map_err(|e| e.to_string())?;
        let user = sudo_user();
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]).arg(&copy);
        if let Some(u) = &user {
            // Hand the directory and the copy to the user. Editors save by writing a new file and
            // renaming it over the old one, or keep swap files next to it, which needs the directory.
            // The copy first, through the open file: once the directory is theirs, the copy's name may
            // be a link to anything, and chown(2) would follow it.
            std::os::unix::fs::fchown(&f, Some(u.uid), Some(u.gid)).map_err(|e| e.to_string())?;
            std::os::unix::fs::chown(dir, Some(u.uid), Some(u.gid)).map_err(|e| e.to_string())?;
            // The basics of the user's own environment, so the editor reads their settings.
            cmd.env("HOME", &u.home).env("USER", &u.name).env("LOGNAME", &u.name).current_dir(dir);
            let (uid, gid, groups) = (u.uid, u.gid, u.groups.clone());
            // In the child, between fork and exec: Ctrl-C and Ctrl-\ get their default action back (this
            // process ignores them while the editor runs, and ignoring survives exec), then privileges
            // are dropped: supplementary groups and gid first, uid last, as after setuid(2) to the user
            // the groups can no longer be changed.
            // SAFETY: only async-signal-safe calls between fork and exec.
            unsafe {
                cmd.pre_exec(move || {
                    libc::signal(libc::SIGINT, libc::SIG_DFL);
                    libc::signal(libc::SIGQUIT, libc::SIG_DFL);
                    if libc::setgroups(groups.len(), groups.as_ptr()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        } else {
            // Not root through sudo: run the editor as this user, with the default signal handling back.
            // SAFETY: only async-signal-safe calls between fork and exec.
            unsafe {
                cmd.pre_exec(|| {
                    libc::signal(libc::SIGINT, libc::SIG_DFL);
                    libc::signal(libc::SIGQUIT, libc::SIG_DFL);
                    Ok(())
                });
            }
        }
        // Ctrl-C in an editor that doesn't take the terminal over would stop this program too
        // SAFETY: setting and restoring signal dispositions.
        let (old_int, old_quit) = unsafe { (libc::signal(libc::SIGINT, libc::SIG_IGN), libc::signal(libc::SIGQUIT, libc::SIG_IGN)) };
        let status = cmd.status();
        // SAFETY: as above.
        unsafe {
            libc::signal(libc::SIGINT, old_int);
            libc::signal(libc::SIGQUIT, old_quit);
        }
        let status = status.map_err(|e| format!("can't run {}: {e}", argv[0]))?;
        if !status.success() {
            return Err(format!("{} exited with {status}; nothing changed", argv[0]));
        }
        let new = read_back(&copy, user.map(|u| u.uid))?;
        // An unchanged copy (saved as it was, or not saved at all) means there is nothing to do.
        Ok(if new == initial { None } else { Some(new) })
    })()
}

/// The editor is a non-interactive stand-in (sed, false), so the tests run unattended.
#[cfg(test)]
mod tests {
    use super::*;

    /// A change made in the copy comes back, an unchanged copy comes back as None, and a failing
    /// editor changes nothing.
    #[test]
    fn edits_a_private_copy_and_reads_it_back() {
        // a non-interactive "editor": sed changing the copy in place
        // SAFETY: tests in this module don't run other threads that read the environment.
        unsafe { std::env::set_var("SUDO_EDITOR", "sed -i s/80/8080/") };
        let r = edit("/etc/nginx/sites-available/shop", "listen 80;\n").unwrap();
        assert_eq!(r.as_deref(), Some("listen 8080;\n"));
        let r = edit("/etc/x.conf", "nothing to change\n").unwrap();
        assert_eq!(r, None);
        // SAFETY: as above.
        unsafe { std::env::set_var("SUDO_EDITOR", "false") };
        assert!(edit("/etc/x.conf", "a\n").unwrap_err().contains("nothing changed"));
        // SAFETY: as above.
        unsafe { std::env::remove_var("SUDO_EDITOR") };
    }

    /// A link put where the copy was is refused, not followed.
    #[test]
    fn a_link_in_place_of_the_copy_is_refused() {
        let dir = PrivateDir::new("edit").unwrap();
        let link = dir.path().join("x.conf");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        assert!(read_back(&link, None).is_err(), "O_NOFOLLOW: a link to another file is never read");
        // a hard link to a file that isn't the editing user's; one of their own is fine
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::write(&a, "secret").unwrap();
        fs::hard_link(&a, &b).unwrap();
        let me = fs::metadata(&a).unwrap().uid();
        assert!(read_back(&b, Some(me + 1)).unwrap_err().contains("somebody else's"));
        assert_eq!(read_back(&b, Some(me)).unwrap(), "secret");
        let kept = dir.path().to_path_buf();
        drop(dir);
        assert!(!kept.exists());
    }
}
