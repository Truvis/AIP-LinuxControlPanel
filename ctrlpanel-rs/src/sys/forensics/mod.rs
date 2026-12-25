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

/// The homes of the accounts here.
pub(crate) struct Homes {
    /// Those of people, and after them those of services.
    pub all: Vec<String>,
    /// How many of them are people's.
    pub people: usize,
    /// The directories in /home that hold those of a Windows domain's accounts, /home/CORP, each with these. There can
    /// be thousands, so that nothing of theirs may be at the cost of the others.
    pub domains: Vec<(String, Vec<String>)>,
}

/// The homes to look in: those of people ([`crate::sys::preload::homes`]) and, after them, those of the other
/// accounts that something was left in, which a name with a dot at its start says. An intruder who came in
/// through a web server or a database is that account, and types and keeps his keys in /var/www or
/// /var/lib/postgresql. Those of a domain's accounts come last.
pub(crate) fn homes(root: &Root) -> Vec<String> {
    let its = homes_of(root);
    its.all.into_iter().chain(its.domains.into_iter().flat_map(|d| d.1)).collect()
}

/// [`homes`], told apart.
pub(crate) fn homes_of(root: &Root) -> Homes {
    let (mut all, mut domains) = (crate::sys::preload::homes(root), Vec::new());
    // a Windows domain's accounts have theirs in /home/CORP (winbind's template homedir), and aren't in
    // /etc/passwd. Only root may make one there: in a directory where others may, somebody could make thousands
    // (in a test's tree it is whoever runs it)
    let roots = |d: &str| root.stat(d).is_some_and(|m| (m.uid == 0 || m.uid == crate::util::euid()) && m.mode & 0o022 == 0);
    let is_home = |d: &str| [".bashrc", ".profile", ".bash_profile", ".bash_history", ".zshrc", ".ssh"].iter().any(|f| root.stat(&format!("{d}/{f}")).is_some());
    for d in all.clone().into_iter().filter(|d| d.strip_prefix("/home/").is_some_and(|n| !n.contains('/')) && roots(d) && !is_home(d)) {
        // (one of them can be in /etc/passwd as well)
        let its: Vec<String> = root.list(&d).into_iter().take(DOMAIN).map(|n| format!("{d}/{n}")).filter(|h| std::fs::symlink_metadata(root.p(h)).is_ok_and(|m| m.is_dir()) && is_home(h) && !all.contains(h)).collect();
        if !its.is_empty() {
            all.retain(|h| *h != d);
            domains.push((d, its));
        }
    }
    let people = all.len();
    for account in crate::sys::users::parse_passwd(&root.read_string("/etc/passwd").unwrap_or_default()) {
        let home = account.4.trim_end_matches('/');
        // (many accounts have / for theirs)
        if home.starts_with('/') && !all.iter().any(|h| h.trim_end_matches('/') == home) && !domains.iter().any(|d| d.0 == home) && root.list(home).iter().any(|n| n.starts_with('.')) {
            all.push(home.to_string());
        }
    }
    Homes { all, people, domains }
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
        for d in ["/root", "/home/al", "/home/CORP/bo/.ssh", "/home/CORP/shared", "/home/team/cy/.ssh", "/var/www/.ssh", "/var/lib/postgresql", "/usr/sbin", "/var/mail"] {
            std::fs::create_dir_all(root.p(d)).unwrap();
        }
        std::fs::create_dir_all(root.p("/etc")).unwrap();
        std::fs::write(root.p("/usr/sbin/x"), "").unwrap();
        std::fs::write(root.p("/.x"), "").unwrap();
        std::fs::write(root.p("/var/lib/postgresql/.psql_history"), "x").unwrap();
        std::fs::write(root.p("/etc/passwd"), "root:x:0:0::/root:/bin/sh\nbin:x:1:1::/usr/sbin:/bin/false\nal:x:1000:1000::/home/al:/bin/sh\nmail:x:8:8::/var/mail:/bin/false\nwww-data:x:33:33::/var/www/:/bin/false\ngit:x:34:33::/var/www:/bin/sh\npostgres:x:999:999::/var/lib/postgresql:/bin/bash\n_apt:x:42:1::/nonexistent:/bin/false\ndbus:x:81:81::/:/bin/false\n").unwrap();
        // a directory that others may write to is no domain's, and a link in one is no home
        std::os::unix::fs::symlink(root.p("/home/al"), root.p("/home/CORP/link")).unwrap();
        for (d, mode) in [("/home/CORP", 0o755), ("/home/team", 0o775)] {
            std::fs::set_permissions(root.p(d), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
        }
        let v = homes_of(&root);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(v.all, ["/home/al", "/home/team", "/root", "/var/www", "/var/lib/postgresql"]);
        assert_eq!((v.people, v.domains), (3, vec![("/home/CORP".to_string(), vec!["/home/CORP/bo".to_string()])]));
    }
}
