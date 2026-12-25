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

/// The homes to look in: those of people ([`crate::sys::preload::homes`]) and, after them, those of the other
/// accounts that something was left in, which a name with a dot at its start says. An intruder who came in
/// through a web server or a database is that account, and types and keeps his keys in /var/www or
/// /var/lib/postgresql.
pub(crate) fn homes(root: &Root) -> Vec<String> {
    let mut v = crate::sys::preload::homes(root);
    for account in crate::sys::users::parse_passwd(&root.read_string("/etc/passwd").unwrap_or_default()) {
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
        for d in ["/root", "/home/al", "/var/www/.ssh", "/var/lib/postgresql", "/usr/sbin", "/var/mail"] {
            std::fs::create_dir_all(root.p(d)).unwrap();
        }
        std::fs::create_dir_all(root.p("/etc")).unwrap();
        std::fs::write(root.p("/usr/sbin/x"), "").unwrap();
        std::fs::write(root.p("/.x"), "").unwrap();
        std::fs::write(root.p("/var/lib/postgresql/.psql_history"), "x").unwrap();
        std::fs::write(root.p("/etc/passwd"), "root:x:0:0::/root:/bin/sh\nbin:x:1:1::/usr/sbin:/bin/false\nal:x:1000:1000::/home/al:/bin/sh\nmail:x:8:8::/var/mail:/bin/false\nwww-data:x:33:33::/var/www/:/bin/false\ngit:x:34:33::/var/www:/bin/sh\npostgres:x:999:999::/var/lib/postgresql:/bin/bash\n_apt:x:42:1::/nonexistent:/bin/false\ndbus:x:81:81::/:/bin/false\n").unwrap();
        let v = homes(&root);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(v, ["/home/al", "/root", "/var/www", "/var/lib/postgresql"]);
    }
}
