// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The system's tools, core libraries and PAM modules checked against their packages: a
//! trojaned ls, ps or sshd, a patched libc or libkeyutils (Ebury), a pam_unix that logs
//! passwords (Skidmap's PAMDOR) keep their package's name but not its checksum.
//!
//! | Family | Owner | Verify | Output (man page) |
//! |---|---|---|---|
//! | Debian | `dpkg -S PATH...` ("pkg[, pkg]: path") | `dpkg --verify PKG...` | "??5?????? c path" or "missing   c path": only the md5 test works, so a '5' is the finding (dpkg(1)) |
//! | RHEL | `rpm -qf --qf '%{NAME}\n' PATH` | `rpm -V PKG...` | "S.5....T.  c path": S size, M mode, 5 digest, D device, L link, U user, G group, T mtime, P capabilities (rpm(8)) |
//! | Arch | `pacman -Qqo PATH` | `pacman -Qkk PKG...` | "warning: pkg: path (SHA256 checksum mismatch)" and the other mismatch reasons (pacman(8), check.c) |
//!
//! The package databases belong to root, and a root attacker can rewrite them too: a match
//! here is evidence, not proof. On Debian 12 the database still names /bin and /lib paths that
//! now live under /usr, so both are asked.

use std::collections::{BTreeMap, BTreeSet};

use crate::distro::Family;
use crate::security::Ctx;
use crate::sys::preload::{Hit, Level};

/// The tools an intruder replaces to hide (they show processes, files, sockets, logins and
/// modules) or to keep access (login, su, sudo, sshd, cron).
pub const TOOLS: [&str; 44] = [
    "ls", "ps", "ss", "netstat", "top", "find", "lsof", "du", "df", "stat", "login", "su", "sudo", "passwd", "crontab", "ssh", "sshd", "kmod", "modprobe", "insmod", "lsmod", "rmmod", "systemctl", "journalctl", "bash", "dash", "sh", "cron", "crond", "ip", "mount", "who", "w", "last", "pgrep", "pkill", "kill", "lsattr", "chattr", "ldd", "dmesg", "tcpdump", "iptables", "nft",
];

/// The libraries every program, or every login, loads (liblzma: CVE-2024-3094's xz backdoor).
pub const LIBS: [&str; 12] = ["libc.so.6", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1", "libkeyutils.so.1", "libpam.so.0", "libcrypt.so.1", "libcrypt.so.2", "libselinux.so.1", "libaudit.so.1", "libsystemd.so.0", "liblzma.so.5", "libcrypto.so.3"];

/// Where the tools, libraries and PAM modules live.
const BIN_DIRS: [&str; 4] = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"];
const LIB_DIRS: [&str; 8] = ["/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib64", "/lib64", "/usr/lib", "/lib", "/usr/lib/aarch64-linux-gnu", "/lib/aarch64-linux-gnu"];
pub const PAM_DIRS: [&str; 8] = ["/usr/lib/x86_64-linux-gnu/security", "/lib/x86_64-linux-gnu/security", "/usr/lib64/security", "/lib64/security", "/usr/lib/security", "/lib/security", "/usr/lib/aarch64-linux-gnu/security", "/lib/aarch64-linux-gnu/security"];

/// The modules a pam.d file names: the third word of each rule, after a control that may be a
/// bracketed list (`[success=1 default=ignore]`); comments and the lines that name another file
/// (`@include`, include, substack) are skipped.
pub fn pam_modules(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    // continued lines joined: a module's path on a line of its own is a rule's all the same
    for l in crate::security::persist::pam_text(text) {
        if l.trim_start().starts_with('@') {
            continue;
        }
        let mut w = l.split_whitespace();
        let Some(_ty) = w.next() else { continue };
        let Some(ctl) = w.next() else { continue };
        if ctl.starts_with('[') && !ctl.ends_with(']') {
            for t in w.by_ref() {
                if t.ends_with(']') {
                    break;
                }
            }
        }
        if let Some(m) = w.next().filter(|_| !ctl.eq_ignore_ascii_case("include") && !ctl.eq_ignore_ascii_case("substack")) {
            v.push(m.to_string());
        }
    }
    v
}

/// What to check, by canonical path, with its kind (tool, library, PAM module).
pub fn targets(ctx: &Ctx) -> BTreeMap<String, &'static str> {
    let mut v = BTreeMap::new();
    let canon = |p: &str| std::fs::canonicalize(ctx.root.p(p)).ok().and_then(|c| c.strip_prefix(&ctx.root.0).ok().map(|r| format!("/{}", r.to_string_lossy())));
    for t in TOOLS {
        if let Some(c) = BIN_DIRS.iter().find_map(|d| canon(&format!("{d}/{t}"))) {
            v.entry(c).or_insert("tool");
        }
    }
    for l in LIBS {
        if let Some(c) = LIB_DIRS.iter().find_map(|d| canon(&format!("{d}/{l}"))) {
            v.entry(c).or_insert("library");
        }
    }
    for (m, _) in pam_targets(ctx) {
        v.entry(m).or_insert("PAM module");
    }
    v
}

/// The PAM modules the pam.d files load, resolved to files: (path, the pam.d file naming it).
pub fn pam_targets(ctx: &Ctx) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    for file in crate::security::pamstack::files(ctx) {
        for m in pam_modules(&ctx.file(&file).unwrap_or_default()) {
            let path = if m.starts_with('/') { Some(m.clone()) } else { PAM_DIRS.iter().map(|d| format!("{d}/{m}")).find(|p| ctx.root.p(p).is_file()) };
            let Some(p) = path else { continue };
            let p = std::fs::canonicalize(ctx.root.p(&p)).ok().and_then(|c| c.strip_prefix(&ctx.root.0).ok().map(|r| format!("/{}", r.to_string_lossy()))).unwrap_or(p);
            if !v.iter().any(|(x, _)| *x == p) {
                v.push((p, file.clone()));
            }
        }
    }
    v
}

/// Path -> the package that installed it, read from the package database itself: dpkg's
/// info/*.list files, rpm's file lists (one `rpm -qa`), pacman's local/*/files. None when there
/// is no database to read (another family, or none installed).
pub fn owner_db(ctx: &Ctx) -> Option<std::collections::HashMap<String, String>> {
    let mut m = std::collections::HashMap::new();
    let read = |p: &str| std::fs::read_to_string(ctx.root.p(p)).ok();
    match ctx.family {
        Family::Debian => {
            // dpkg-divert(1): the file that a package lists under one name is at another one, unless the
            // package is the one that asked for it. Three lines each: from, to, and who (":" for an
            // administrator, or somebody else who is root, who also means the name with or without /usr)
            let moved = read("/var/lib/dpkg/diversions").unwrap_or_default();
            let moved: Vec<&str> = moved.lines().collect();
            let moved: std::collections::HashMap<String, (&str, &str)> = moved.as_chunks().0.iter().flat_map(|[from, to, by]| if *by == ":" { aliases(from) } else { vec![from.to_string()] }.into_iter().map(|from| (from, (*to, *by)))).collect();
            for n in ctx.list("/var/lib/dpkg/info").into_iter().filter(|n| n.ends_with(".list")) {
                // pkg.list, or pkg:arch.list for multi-arch packages
                let pkg = n.trim_end_matches(".list").split(':').next().unwrap_or("").to_string();
                for l in read(&format!("/var/lib/dpkg/info/{n}")).unwrap_or_default().lines() {
                    if l.starts_with('/') && l.len() > 1 {
                        let at = moved.get(l).filter(|(_, by)| *by != pkg).map_or(l, |(to, _)| to);
                        m.entry(at.to_string()).or_insert_with(|| pkg.clone());
                    }
                }
            }
        }
        Family::Rhel => {
            if !ctx.have("rpm") {
                return None;
            }
            // %{=NAME}: the package's name repeated for each of its files (a plain %{NAME} in the
            // iterator is refused: "array iterator used with different sized arrays")
            let o = ctx.cmd(&["rpm", "-qa", "--qf", "[%{FILENAMES}\t%{=NAME}\n]"]);
            if !o.ok() {
                return None;
            }
            for l in o.out.lines() {
                if let Some((f, p)) = l.split_once('\t') {
                    m.entry(f.to_string()).or_insert_with(|| p.to_string());
                }
            }
        }
        Family::Arch => {
            for d in ctx.list("/var/lib/pacman/local") {
                let desc = read(&format!("/var/lib/pacman/local/{d}/desc")).unwrap_or_default();
                let mut lines = desc.lines();
                let Some(pkg) = lines.by_ref().skip_while(|l| *l != "%NAME%").nth(1).map(str::to_string) else { continue };
                let mut on = false;
                for l in read(&format!("/var/lib/pacman/local/{d}/files")).unwrap_or_default().lines() {
                    if l.starts_with('%') {
                        on = l == "%FILES%";
                    } else if on && !l.is_empty() {
                        m.entry(format!("/{}", l.trim_end_matches('/'))).or_insert_with(|| pkg.clone());
                    }
                }
            }
        }
        Family::Other => return None,
    }
    // a database that doesn't know ls was misread: better no answer than every file unowned
    ["/usr/bin/ls", "/bin/ls"].iter().any(|p| m.contains_key(*p)).then_some(m)
}

/// The path, and the same without /usr or with it: on a merged /usr both name one file, and the database
/// has the one its package was built with (Debian 12 /bin/ls, Ubuntu 24.04 /usr/bin/ls).
pub fn aliases(p: &str) -> Vec<String> {
    let merged = |p: &str| ["/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/"].iter().any(|d| p.starts_with(d));
    let other = match p.strip_prefix("/usr") {
        Some(r) => merged(r).then(|| r.to_string()),
        None => merged(p).then(|| format!("/usr{p}")),
    };
    [p.to_string()].into_iter().chain(other).collect()
}

/// `dpkg -S` output: path -> packages ("pkg1, pkg2: path"; diversion lines skipped).
pub fn parse_dpkg_search(out: &str) -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
    for l in out.lines() {
        if l.starts_with("diversion by") {
            continue;
        }
        if let Some((pkgs, path)) = l.split_once(": ") {
            m.insert(path.trim().to_string(), pkgs.split(", ").map(|p| p.split(':').next().unwrap_or(p).trim().to_string()).collect());
        }
    }
    m
}

/// `dpkg --verify` or `rpm -V` lines: path -> the nine result characters ("missing" for a
/// missing file). Both put the results in columns 0-8, an attribute at 10 and the path from 12.
pub fn parse_verify(out: &str) -> BTreeMap<String, String> {
    out.lines()
        .filter_map(|l| {
            let flags = l.get(0..9)?.trim_end();
            let path = l.get(12..)?.trim();
            let path = path.strip_suffix(')').and_then(|p| p.rsplit_once(" (").map(|(a, _)| a)).unwrap_or(path);
            path.starts_with('/').then(|| (path.to_string(), if l.starts_with("missing") { "missing".to_string() } else { flags.to_string() }))
        })
        .collect()
}

/// `pacman -Qkk` warnings (on stderr): path -> the reasons ("SHA256 checksum mismatch", "Size
/// mismatch"...).
pub fn parse_pacman_check(out: &str) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in out.lines() {
        let Some(rest) = l.strip_prefix("warning: ") else { continue };
        let Some((_, rest)) = rest.split_once(": ") else { continue };
        let Some((path, why)) = rest.rsplit_once(" (") else { continue };
        m.entry(path.to_string()).or_default().push(why.trim_end_matches(')').to_string());
    }
    m
}

/// What a verification result means: Some((alert, what)) when the file's content changed
/// (size or digest), or its mode or owner; mtime alone is not a finding.
pub fn judge(flags: &str) -> Option<(bool, String)> {
    if flags == "missing" {
        return None;
    }
    let c: Vec<char> = flags.chars().collect();
    let at = |i: usize, ch: char| c.get(i) == Some(&ch);
    if at(0, 'S') || at(2, '5') {
        return Some((true, format!("its content differs from the package's ({flags})")));
    }
    if at(1, 'M') || at(5, 'U') || at(6, 'G') {
        return Some((false, format!("its mode or owner differs from the package's ({flags})")));
    }
    None
}

/// The pacman reasons as the same judgement.
fn judge_pacman(why: &[String]) -> Option<(bool, String)> {
    if why.iter().any(|w| w.contains("checksum mismatch") || w.contains("Size mismatch") || w.contains("File type mismatch") || w.contains("Symlink path mismatch")) {
        return Some((true, format!("it differs from the package's: {}", why.join(", "))));
    }
    if why.iter().any(|w| w.contains("Permissions mismatch") || w.contains("UID mismatch") || w.contains("GID mismatch")) {
        return Some((false, format!("its mode or owner differs: {}", why.join(", "))));
    }
    None
}

/// Check every target against its package. Owners first, then one verification run over the
/// packages that own them.
pub fn verify(ctx: &Ctx) -> (Vec<Hit>, String) {
    let tool = match ctx.family {
        Family::Debian => "dpkg",
        Family::Rhel => "rpm",
        Family::Arch => "pacman",
        Family::Other => return (Vec::new(), "no supported package manager on this family".into()),
    };
    if !ctx.have(tool) {
        return (Vec::new(), format!("{tool} isn't installed"));
    }
    let targets = targets(ctx);
    let paths: Vec<&String> = targets.keys().collect();
    // path -> owning package
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    match ctx.family {
        Family::Debian => {
            let all: Vec<String> = paths.iter().flat_map(|p| aliases(p)).collect();
            let mut argv = vec!["dpkg", "-S"];
            argv.extend(all.iter().map(String::as_str));
            let found = parse_dpkg_search(&ctx.cmd(&argv).out);
            for p in &paths {
                if let Some(pkg) = aliases(p).iter().find_map(|a| found.get(a)).and_then(|v| v.first()) {
                    owner.insert(p.to_string(), pkg.clone());
                }
            }
        }
        Family::Rhel => {
            for p in &paths {
                let o = ctx.cmd(&["rpm", "-qf", "--qf", "%{NAME}\\n", p]);
                if o.ok()
                    && let Some(n) = o.out.lines().next().filter(|n| !n.is_empty() && !n.contains(' '))
                {
                    owner.insert(p.to_string(), n.to_string());
                }
            }
        }
        _ => {
            for p in &paths {
                let o = ctx.cmd(&["pacman", "-Qqo", p]);
                if o.ok()
                    && let Some(n) = o.out.lines().next().filter(|n| !n.is_empty())
                {
                    owner.insert(p.to_string(), n.to_string());
                }
            }
        }
    }
    let pkgs: BTreeSet<&str> = owner.values().map(String::as_str).collect();
    let mut hits = Vec::new();
    if !pkgs.is_empty() {
        let mut argv: Vec<&str> = match ctx.family {
            Family::Debian => vec!["dpkg", "--verify"],
            Family::Rhel => vec!["rpm", "-V"],
            _ => vec!["pacman", "-Qkk"],
        };
        argv.extend(pkgs.iter().copied());
        // pacman prints its warnings on stderr; dpkg and rpm print results on stdout
        let o = ctx.cmd(&argv);
        let out = format!("{}\n{}", o.out, o.err);
        let verdict = |p: &str| -> Option<(bool, String)> {
            match ctx.family {
                Family::Arch => judge_pacman(parse_pacman_check(&out).get(p)?),
                _ => {
                    let m = parse_verify(&out);
                    aliases(p).iter().find_map(|a| m.get(a)).and_then(|f| judge(f))
                }
            }
        };
        for (p, kind) in &targets {
            let Some(pkg) = owner.get(p) else { continue };
            if let Some((alert, what)) = verdict(p) {
                let note = if *kind == "PAM module" {
                    "A PAM module that differs from its package can log or accept passwords (Skidmap's pam_unix; ATT&CK T1556.003). Reinstall the package from a trusted mirror and compare."
                } else {
                    "Changed after the package installed it: a trojaned tool or library hides an intruder (ATT&CK T1554; Ebury patches libkeyutils, Skidmap replaces rm). Reinstall from a trusted mirror; keep a copy for analysis first."
                };
                hits.push(Hit::new(if alert { Level::Alert } else { Level::Review }, "package", format!("{p} ({pkg})"), what, note));
            }
        }
    }
    for (p, kind) in &targets {
        if owner.contains_key(p) {
            continue;
        }
        let note = if *kind == "PAM module" { "Every login loads it, and no package owns it: a planted module (ATT&CK T1556.003), or one built by hand (Duo, Centrify ship packages)." } else { "No package owns it: built and installed by hand, or put there by someone else. Compare with a fresh copy." };
        hits.push(Hit::new(Level::Review, "package", p, format!("a {kind} no package owns"), note));
    }
    for (m, file) in pam_targets(ctx) {
        if !PAM_DIRS.iter().any(|d| m.starts_with(&format!("{d}/"))) {
            hits.push(Hit::new(Level::Review, "pam", &m, format!("{file} loads a module from outside the PAM directories"), "A module path outside /usr/lib*/security is unusual: check who installed it (ATT&CK T1556.003)."));
        }
    }
    (hits, format!("{} files ({} tools, {} libraries, {} PAM modules) against {} packages with {tool}", targets.len(), targets.values().filter(|k| **k == "tool").count(), targets.values().filter(|k| **k == "library").count(), targets.values().filter(|k| **k == "PAM module").count(), pkgs.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The owner database from dpkg's lists (multi-arch names too) and from rpm's output, and
    /// none when what was read doesn't know ls (a misread database must not make every file
    /// look unowned).
    #[test]
    fn owner_databases() {
        use crate::fsys::Root;
        use crate::security::Ctx;
        let dir = std::env::temp_dir().join(format!("ctrlpanel-owners-{}", std::process::id()));
        let root = Root(dir.clone());
        root.write_atomic("/var/lib/dpkg/info/coreutils.list", b"/.\n/usr\n/usr/bin\n/usr/bin/ls\n", 0o644, None).unwrap();
        root.write_atomic("/var/lib/dpkg/info/libpam-modules:amd64.list", b"/usr/lib/x86_64-linux-gnu/security/pam_unix.so\n", 0o644, None).unwrap();
        let deb = Ctx::fake(root.clone(), Family::Debian, &[]);
        let db = owner_db(&deb).unwrap();
        assert_eq!(db["/usr/lib/x86_64-linux-gnu/security/pam_unix.so"], "libpam-modules");
        assert_eq!(deb.owner("/bin/ls"), Some(Some("coreutils".into())), "merged /usr: /bin/ls is /usr/bin/ls");
        assert_eq!(deb.owner("/usr/bin/cpck"), Some(None));
        // diversions: one made here, one of a package that lists the file itself, one of a package that doesn't,
        // and one of the names that a merged /usr left behind
        root.write_atomic("/var/lib/dpkg/info/coreutils.list", b"/usr/bin/ls\n/usr/bin/tac\n/usr/bin/man\n/bin/cat\n", 0o644, None).unwrap();
        root.write_atomic("/var/lib/dpkg/info/bash.list", b"/bin/sh\n", 0o644, None).unwrap();
        root.write_atomic("/var/lib/dpkg/info/dash.list", b"/bin/sh\n", 0o644, None).unwrap();
        root.write_atomic("/var/lib/dpkg/info/libc6:amd64.list", b"/usr/lib/libc.so.6\n", 0o644, None).unwrap();
        root.write_atomic("/var/lib/dpkg/diversions", b"/usr/bin/tac\n/usr/bin/tac.distrib\n:\n/usr/bin/cat\n/usr/bin/cat.real\n:\n/bin/sh\n/bin/sh.distrib\ndash\n/usr/bin/man\n/usr/bin/man.REAL\nother\n/lib/libc.so.6\n/lib/libc.so.6.usr-is-merged\nusr-is-merged\n", 0o644, None).unwrap();
        let deb = Ctx::fake(root.clone(), Family::Debian, &[]);
        let owner = |p: &str| deb.owner(p).unwrap();
        for (p, pkg) in [("/usr/bin/tac", ""), ("/usr/bin/tac.distrib", "coreutils"), ("/bin/cat", ""), ("/usr/bin/cat.real", "coreutils"), ("/bin/sh", "dash"), ("/bin/sh.distrib", "bash"), ("/usr/bin/man", ""), ("/usr/bin/man.REAL", "coreutils"), ("/usr/lib/libc.so.6", "libc6"), ("/lib/libc.so.6", "libc6")] {
            assert_eq!(owner(p).unwrap_or_default(), pkg, "{p}");
        }
        let rpm = |out: &str, code: i32| owner_db(&Ctx::fake(Root(dir.join("none")), Family::Rhel, &[("rpm -qa --qf [%{FILENAMES}\t%{=NAME}\n]", code, out)]));
        assert_eq!(rpm("/usr/bin/ls\tcoreutils\n/usr/lib64/security/pam_rootok.so\tpam\n", 0).unwrap()["/usr/lib64/security/pam_rootok.so"], "pam");
        assert!(rpm("/usr/bin/true\tcoreutils\n", 0).is_none(), "doesn't know ls: misread");
        assert!(rpm("/usr/bin/ls\tcoreutils\n", 1).is_none(), "rpm failed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// PAM rules with bracketed controls, includes, comments and optional (-) types.
    #[test]
    fn pam_rules() {
        let t = "#%PAM-1.0\n@include common-auth\nauth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth [success=done new_authtok_reqd=done default=die] pam_sss.so\n-session optional pam_systemd.so\naccount required /opt/x/pam_x.so  # local\nauth requisite pam_deny.so\n\n";
        assert_eq!(pam_modules(t), vec!["pam_unix.so", "pam_sss.so", "pam_systemd.so", "/opt/x/pam_x.so", "pam_deny.so"]);
    }

    /// dpkg -S, with Debian 12's /bin names, several owners and a diversion.
    #[test]
    fn dpkg_owners() {
        let out = "coreutils: /bin/ls\nprocps: /bin/ps\nlibc6:amd64: /lib/x86_64-linux-gnu/libc.so.6\ndiversion by dash from: /bin/sh\ndash: /bin/sh\n";
        let m = parse_dpkg_search(out);
        assert_eq!(m["/bin/ls"], vec!["coreutils"]);
        assert_eq!(m["/lib/x86_64-linux-gnu/libc.so.6"], vec!["libc6"]);
        assert_eq!(aliases("/usr/bin/ls"), vec!["/usr/bin/ls", "/bin/ls"]);
        assert_eq!(aliases("/lib64/ld-linux-x86-64.so.2"), vec!["/lib64/ld-linux-x86-64.so.2", "/usr/lib64/ld-linux-x86-64.so.2"]);
        assert_eq!(aliases("/etc/bin/x"), vec!["/etc/bin/x"]);
        assert_eq!(aliases("/usr/share/x"), vec!["/usr/share/x"]);
    }

    /// dpkg --verify and rpm -V lines (the formats of dpkg(1) and rpm(8)).
    #[test]
    fn verify_lines() {
        let dpkg = "??5??????   /bin/ls\nmissing     /usr/share/doc/coreutils/README.gz\n??5?????? c /etc/ssh/sshd_config\nmissing   c /etc/x.conf (No such file or directory)\n";
        let m = parse_verify(dpkg);
        assert_eq!(m["/bin/ls"], "??5??????");
        assert_eq!(m["/usr/share/doc/coreutils/README.gz"], "missing");
        assert_eq!(m["/etc/x.conf"], "missing");
        assert_eq!(judge(&m["/bin/ls"]).map(|j| j.0), Some(true));
        let rpm = "S.5....T.    /usr/bin/ps\n.M.......    /usr/bin/su\n.......T.  c /etc/pam.d/sshd\n";
        let r = parse_verify(rpm);
        assert_eq!(judge(&r["/usr/bin/ps"]).map(|j| j.0), Some(true));
        assert_eq!(judge(&r["/usr/bin/su"]).map(|j| j.0), Some(false));
        assert_eq!(judge(&r["/etc/pam.d/sshd"]), None, "mtime alone isn't a finding");
    }

    /// pacman -Qkk's warnings (check.c's wording).
    #[test]
    fn pacman_lines() {
        let out = "warning: coreutils: /usr/bin/ls (SHA256 checksum mismatch)\nwarning: coreutils: /usr/bin/ls (Size mismatch)\nwarning: sudo: /usr/bin/sudo (Modification time mismatch)\ncoreutils: 1000 total files, 1 altered file\n";
        let m = parse_pacman_check(out);
        assert_eq!(judge_pacman(&m["/usr/bin/ls"]).map(|j| j.0), Some(true));
        assert_eq!(judge_pacman(&m["/usr/bin/sudo"]), None);
    }
}
