// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Everything that starts automatically, and how to change it.
//!
//! - [`units`]: systemd units (start at boot, mask), the default target, boot timing.
//! - [`items`]: everything else that starts by itself: desktop autostart, rc.local, boot
//!   modules, lingering, user units, cron and the cron.* folders.
//! - [`hooks`]: the rest of the Linux autostart locations: generators, anacron, at jobs,
//!   login scripts, sshrc, udev rules, network hooks, cloud-init scripts, ld.so.preload.
//! - [`guests`](mod@guests): VMs and containers that start with the host (Proxmox, libvirt, LXC, Incus,
//!   LXD, Docker, Podman and its quadlets).
//! - [`boot`]: the boot loader, kernel command line, menu timeout and default entry.
//!
//! Each mechanism is switched off the way its own documentation says (see each module), so
//! turning it back on restores exactly what was there. Nothing here changes the system: these
//! functions read state and build [`Plan`]s for the change engine. File parsing goes through
//! [`Root`], so it is tested on temporary trees.

// boot loader, kernel command line, menu timeout and default entry
mod boot;
// VMs and containers that start with the host
mod guests;
// generators, anacron, at, login scripts, udev rules, network and cloud-init hooks
mod hooks;
// desktop autostart, rc.local, boot modules, lingering, user units, cron
mod items;
// systemd units, the default target and boot timing
mod units;

pub use boot::*;
pub use guests::*;
// only the fuzz tests use these outside the module, so a normal build sees them unused
#[allow(unused_imports)]
pub use hooks::{at_commands, parse_anacrontab, parse_at_name, run_parts_lsb_name, run_parts_name, AnacronJob};
pub use items::*;
pub use units::*;

use std::fs;

use sha2::{Digest, Sha256};

use crate::engine::Plan;
use crate::fsys::Root;
use crate::sys::systemd::valid_unit;

/// Prefix for lines ctrlpanel switched off.
/// The rest of the line stays as it was, so switching it back on strips the prefix and
/// restores the line byte for byte. The prefix makes the line a comment to cron, anacron and
/// systemd unit files (Podman quadlets), and tells ctrlpanel's own lines from the
/// administrator's comments.
pub const MARK: &str = "#ctrlpanel-off# ";

/// A file's lines with their own terminators ("\r\n", "\n", or "" for a last line without
/// one), so an edit changes only the line it means to: no CRLF rewritten to LF, no final
/// newline added (cron ignores an unterminated last line; adding one would switch it on).
pub(crate) fn split_lines(text: &str) -> Vec<(String, String)> {
    text.split_inclusive('\n')
        .map(|l| match l.strip_suffix("\r\n") {
            Some(b) => (b.to_string(), "\r\n".to_string()),
            None => match l.strip_suffix('\n') {
                Some(b) => (b.to_string(), "\n".to_string()),
                None => (l.to_string(), String::new()),
            },
        })
        .collect()
}

/// The inverse of `split_lines`: each line followed by its own terminator.
pub(crate) fn join_lines(v: &[(String, String)]) -> String {
    v.iter().map(|(b, t)| format!("{b}{t}")).collect()
}

/// The line ending an inserted line should use: the file's own.
pub(crate) fn eol_of(v: &[(String, String)]) -> String {
    if v.iter().any(|(_, t)| t == "\r\n") { "\r\n".into() } else { "\n".into() }
}

/// Append a line, giving the current last line a terminator first if it has none.
pub(crate) fn push_line(v: &mut Vec<(String, String)>, line: String) {
    let eol = eol_of(v);
    if let Some(last) = v.last_mut()
        && last.1.is_empty()
    {
        last.1 = eol.clone();
    }
    v.push((line, eol));
}

/// The first 4 bytes of the SHA-256 of `s`, as 8 hex digits. Cron and anacron lines are named
/// by the hash of their text, so a switch finds its line even after other lines moved.
pub(crate) fn short_hash(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().take(4).map(|b| format!("{b:02x}")).collect()
}

/// Whether the path itself is a symbolic link (the link is not followed).
pub(crate) fn is_symlink(root: &Root, path: &str) -> bool {
    fs::symlink_metadata(root.p(path)).is_ok_and(|m| m.file_type().is_symlink())
}

/// Whether the path is a symbolic link to /dev/null: how systemd's configuration directories
/// let a file in /etc switch off a vendor file of the same name (a masked unit, generator or
/// modules-load.d file).
pub(crate) fn is_link_to_null(root: &Root, path: &str) -> bool {
    fs::read_link(root.p(path)).is_ok_and(|t| t.to_string_lossy() == "/dev/null")
}

/// Is any component of `path` below `home` a symbolic link? Root writing into a user's
/// home must not follow a link the user planted (it could point at system files).
pub(crate) fn crosses_link(root: &Root, home: &str, path: &str) -> bool {
    // a path outside the home, or a part that can't be looked at, counts as crossing: refuse
    // rather than guess
    let Some(rel) = path.strip_prefix(home.trim_end_matches('/')) else { return true };
    let mut cur = home.trim_end_matches('/').to_string();
    for c in rel.split('/').filter(|c| !c.is_empty()) {
        cur = format!("{cur}/{c}");
        match fs::symlink_metadata(root.p(&cur)) {
            Ok(m) if m.file_type().is_symlink() => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    false
}

/// Human accounts: (name, uid, home).
pub fn humans(root: &Root) -> Vec<(String, u32, String)> {
    // UID_MIN from login.defs (the first such line; shadow's tools use the last, the same caveat
    // as security::login_defs_value), 1000 when unset as login.defs(5) documents; 65534 is
    // nobody
    let min = root
        .read_string("/etc/login.defs")
        .and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("UID_MIN")?.trim().parse().ok()))
        .unwrap_or(1000);
    crate::sys::users::parse_passwd(&root.read_string("/etc/passwd").unwrap_or_default())
        .into_iter()
        .filter(|(_, uid, ..)| *uid >= min && *uid < 65534)
        .map(|(n, uid, _, _, home, _)| (n, uid, home))
        .collect()
}

/// Follow symbolic links inside `root` (up to 8 hops) and return the final absolute path.
pub fn resolve(root: &Root, path: &str) -> String {
    let mut p = path.to_string();
    for _ in 0..8 {
        let Ok(t) = fs::read_link(root.p(&p)) else { break };
        let t = t.to_string_lossy().into_owned();
        // a relative target is relative to the link's directory; then . and .. are worked out
        // lexically, and .. at the top stays at / (it can't climb out of `root`)
        p = if t.starts_with('/') { t } else { format!("{}/{t}", p.rsplit_once('/').map_or("", |(d, _)| d)) };
        let mut parts: Vec<&str> = Vec::new();
        for c in p.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                c => parts.push(c),
            }
        }
        p = format!("/{}", parts.join("/"));
    }
    p
}

/// The units enabled into each target of a unit directory: (target, unit) for every entry of
/// every `TARGET.wants/` directory, which is where `systemctl enable` links a unit with
/// WantedBy=. Hidden entries and names that aren't valid unit names are skipped.
pub(crate) fn wants_entries(root: &Root, dir: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for sub in root.list(dir).into_iter().filter(|s| s.ends_with(".wants")) {
        for unit in root.list(&format!("{dir}/{sub}")).into_iter().filter(|u| !u.starts_with('.') && valid_unit(u)) {
            out.push((sub.trim_end_matches(".wants").to_string(), unit));
        }
    }
    out
}

/// Helpers shared by the tests of the startup modules.
#[cfg(test)]
pub(crate) mod testutil {
    use std::fs;

    use crate::engine::{Plan, Step};
    use crate::fsys::Root;

    /// A throwaway root holding these files; the tag and the process id keep parallel tests and
    /// separate runs apart.
    pub fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-startup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// A plan's steps as their one-line descriptions, for comparing in asserts.
    pub fn argvs(p: &Plan) -> Vec<String> {
        p.steps.iter().map(Step::describe).collect()
    }
}
