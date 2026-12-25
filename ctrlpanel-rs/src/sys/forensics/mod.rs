// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Tools for an investigation (Investigate in the panel, `ctrlpanel investigate`): what happened when
//! ([`timeline`]), everything about one file ([`file`]), the commands people typed ([`history`]), where
//! known-bad things are ([`indicators`]), and a copy of the evidence taken in the right order
//! ([`evidence`]). They read; only the evidence collection writes, and only into its own archive.
//!
//! The order of work is NIST SP 800-61's and SP 800-86's: collect first, then examine, and note every
//! step with its time. RFC 3227 gives the order of volatility: what is gone soonest is taken first.

use crate::fsys::Root;

pub mod elf;
pub mod evidence;
pub mod file;
pub mod hash;
pub mod history;
pub mod indicators;
pub mod timeline;

/// So many names are looked at in a directory that can hold the homes of a domain.
const DOMAIN: usize = 5000;

/// The homes to look in: those of people ([`crate::sys::preload::homes`]) and, after them, those of the other
/// accounts that something was left in, which a name with a dot at its start says. An intruder who came in
/// through a web server or a database is that account, and types and keeps his keys in /var/www or
/// /var/lib/postgresql.
pub(crate) fn homes(root: &Root) -> Vec<String> {
    let mut v = crate::sys::preload::homes(root);
    // a Windows domain's accounts have theirs in /home/CORP (winbind's template homedir), and aren't in
    // /etc/passwd: a directory of root's with homes in it (in a test's tree: of whoever runs it)
    let is_home = |d: &str| [".bashrc", ".profile", ".bash_profile", ".bash_history", ".zshrc", ".ssh"].iter().any(|f| root.stat(&format!("{d}/{f}")).is_some());
    let accounts = crate::sys::users::parse_passwd(&root.read_string("/etc/passwd").unwrap_or_default());
    let roots = |d: &str| root.stat(d).is_some_and(|m| m.uid == 0 || m.uid == crate::util::euid());
    for d in v.clone().iter().filter(|d| d.starts_with("/home/") && d.matches('/').count() == 2 && roots(d) && !is_home(d)) {
        v.extend(root.list(d).into_iter().take(DOMAIN).map(|n| format!("{d}/{n}")).filter(|h| root.stat(h).is_some_and(|m| m.is_dir) && is_home(h)));
    }
    for account in accounts {
        let home = account.4.trim_end_matches('/');
        // (many accounts have / for theirs)
        if home.starts_with('/') && !v.iter().any(|h| h.trim_end_matches('/') == home) && root.list(home).iter().any(|n| n.starts_with('.')) {
            v.push(home.to_string());
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service's home counts once something is in it; one that isn't there, that is the whole system, or that
    /// only holds programs doesn't.
    #[test]
    fn homes_of_people_and_services() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-homes-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        // (a domain's accounts, and a project somebody keeps in his home)
        std::fs::create_dir_all(root.p("/home/al/project/.ssh")).unwrap();
        std::fs::write(root.p("/home/al/.profile"), "").unwrap();
        for d in ["/root", "/home/al", "/home/CORP/bo/.ssh", "/home/CORP/shared", "/var/www/.ssh", "/var/lib/postgresql", "/usr/sbin", "/var/mail"] {
            std::fs::create_dir_all(root.p(d)).unwrap();
        }
        std::fs::create_dir_all(root.p("/etc")).unwrap();
        std::fs::write(root.p("/usr/sbin/x"), "").unwrap();
        std::fs::write(root.p("/.x"), "").unwrap();
        std::fs::write(root.p("/var/lib/postgresql/.psql_history"), "x").unwrap();
        std::fs::write(root.p("/etc/passwd"), "root:x:0:0::/root:/bin/sh\nbin:x:1:1::/usr/sbin:/bin/false\nal:x:1000:1000::/home/al:/bin/sh\nmail:x:8:8::/var/mail:/bin/false\nwww-data:x:33:33::/var/www/:/bin/false\ngit:x:34:33::/var/www:/bin/sh\npostgres:x:999:999::/var/lib/postgresql:/bin/bash\n_apt:x:42:1::/nonexistent:/bin/false\ndbus:x:81:81::/:/bin/false\n").unwrap();
        let v = homes(&root);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(v, ["/home/CORP", "/home/al", "/root", "/home/CORP/bo", "/var/www", "/var/lib/postgresql"]);
    }
}
