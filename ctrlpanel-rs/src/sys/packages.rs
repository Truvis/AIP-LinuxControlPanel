// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Package manager adapters for the three supported families. Only Debian/Ubuntu (apt)
//! is exercised against a real system in the test suite; dnf and pacman follow their docs.

use std::collections::HashMap;

use crate::distro::Family;
use crate::util::{run, run_timeout, sanitize, which};

/// One pending update.
#[derive(Clone, Debug, Default)]
pub struct Update {
    /// The package name.
    pub name: String,
    /// The installed version (empty where dnf doesn't say).
    pub from: String,
    /// The version on offer.
    pub to: String,
    /// It comes from a security pocket or fixes a security advisory.
    pub security: bool,
    /// The advisories it fixes (dnf: ALSA-2026:1234, FEDORA-2025-...), where the package
    /// manager names them; empty elsewhere.
    pub advisory: String,
}

/// The package manager's name, for messages.
pub fn manager(f: Family) -> &'static str {
    match f {
        Family::Debian => "apt",
        Family::Rhel => "dnf",
        Family::Arch => "pacman",
        Family::Other => "unknown",
    }
}

/// Installed packages as (name, version).
pub fn installed(f: Family) -> Result<Vec<(String, String)>, String> {
    let Some(argv) = installed_argv(f) else { return Err("no supported package manager".into()) };
    let o = run(&argv);
    if !o.ok() {
        return Err(o.reason());
    }
    Ok(parse_installed(f, &o.out))
}

/// The command that lists installed packages. dpkg's lines start with a status (ii means
/// installed); rpm has none, so it prints "ii" itself and one parser reads both.
pub fn installed_argv(f: Family) -> Option<Vec<&'static str>> {
    match f {
        Family::Debian => Some(vec!["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${binary:Package}\t${Version}\n"]),
        Family::Rhel => Some(vec!["rpm", "-qa", "--qf", "ii \t%{NAME}\t%{VERSION}-%{RELEASE}\n"]),
        Family::Arch => Some(vec!["pacman", "-Q"]),
        Family::Other => None,
    }
}

/// (name, version) pairs, sorted. A dpkg line counts only with status ii: rc (removed,
/// configuration kept) and the others don't. Names keep the :arch suffix dpkg adds to
/// multi-arch packages (libc6:amd64).
pub fn parse_installed(f: Family, out: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = if f == Family::Arch {
        out.lines().filter_map(|l| l.split_once(' ')).map(|(n, ver)| (sanitize(n), sanitize(ver))).collect()
    } else {
        out.lines()
            .filter_map(|l| {
                let mut p = l.split('\t');
                if !p.next()?.starts_with("ii") {
                    return None;
                }
                Some((sanitize(p.next()?), sanitize(p.next()?)))
            })
            .collect()
    };
    v.sort();
    v
}

/// Pending updates. Uses whatever metadata is cached; `refresh_argv` updates it.
/// `dnf updateinfo list` as (advisory, package NEVRA) pairs. dnf 4 prints `ADVISORY
/// SEVERITY/Sec. NEVRA`; dnf5 a header row, then `ADVISORY TYPE SEVERITY NEVRA DATE TIME`.
pub fn dnf_advisories(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 3 || (f[0] == "Name" && f.get(1) == Some(&"Type")) {
                return None;
            }
            // dnf5: ID, type, severity, package, issued; dnf 4: ID, type (bugfix, enhancement, or a
            // severity with /Sec. for security), package
            let typed = matches!(f[1], "security" | "bugfix" | "enhancement" | "newpackage" | "unspecified");
            let p = if typed && f.len() >= 5 { f[3] } else { f[2] };
            Some((f[0].to_string(), p.to_string()))
        })
        .collect()
}

pub fn updates(f: Family) -> Result<Vec<Update>, String> {
    match f {
        Family::Debian => {
            let o = run(&["apt", "list", "--upgradable"]);
            if !o.ok() {
                return Err(o.reason());
            }
            Ok(parse_apt_upgradable(&o.out))
        }
        Family::Rhel => {
            let o = run_timeout(&["dnf", "-q", "check-update"], std::time::Duration::from_secs(180));
            // exit 100 means "updates available"
            if o.code != 0 && o.code != 100 {
                return Err(o.reason());
            }
            // Security advisories name a full NEVRA (openssl-1:3.0.7-27.el9.x86_64): the package name is
            // what is left before the last two hyphens.
            // package name -> the advisories that fix it
            let mut sec: HashMap<String, Vec<String>> = HashMap::new();
            for (adv, p) in dnf_advisories(&run(&["dnf", "-q", "updateinfo", "list", "--security"]).out) {
                let v = sec.entry(p.rsplitn(3, '-').last().unwrap_or(&p).to_string()).or_default();
                if !v.contains(&adv) {
                    v.push(adv);
                }
            }
            let mut ups: Vec<Update> = o.out
                .lines()
                // One "name.arch version repository" line per update; continuation lines start with a space,
                // and the Obsoleting section and the metadata note aren't updates.
                .filter(|l| !l.trim().is_empty() && !l.starts_with(' ') && !l.starts_with("Obsoleting") && !l.starts_with("Last metadata"))
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    (f.len() >= 3).then(|| {
                        let name = f[0].rsplit_once('.').map(|(n, _)| n).unwrap_or(f[0]);
                        let adv = sec.get(name);
                        Update { security: adv.is_some(), advisory: adv.map(|v| sanitize(&v.join(", "))).unwrap_or_default(), name: sanitize(name), to: sanitize(f[1]), from: String::new() }
                    })
                })
                .collect();
            // dnf check-update doesn't say what is installed: rpm does, for all of them at once
            if !ups.is_empty() {
                let mut argv = vec!["rpm", "-q", "--qf", "%{NAME} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\n"];
                argv.extend(ups.iter().map(|u| u.name.as_str()));
                let inst = parse_rpm_versions(&run(&argv).out);
                for u in &mut ups {
                    if let Some(v) = inst.get(&u.name) {
                        u.from = v.clone();
                    }
                }
            }
            Ok(ups)
        }
        Family::Arch => {
            if !which("checkupdates") {
                return Err("checkupdates not found: install pacman-contrib (it checks updates without touching the system's package database)".into());
            }
            let o = run_timeout(&["checkupdates"], std::time::Duration::from_secs(180));
            // exit 2 means "no updates"
            if o.code == 2 {
                return Ok(vec![]);
            }
            if !o.ok() {
                // pacman-contrib only suggests fakeroot ("fakeroot: for checkupdates")
                if o.reason().contains("fakeroot") {
                    return Err("checkupdates needs fakeroot, which pacman-contrib only suggests: install fakeroot (Packages › Recommended)".into());
                }
                return Err(o.reason());
            }
            Ok(o.out
                .lines()
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    (f.len() >= 4).then(|| Update { name: sanitize(f[0]), from: sanitize(f[1]), to: sanitize(f[3]), ..Update::default() })
                })
                .collect())
        }
        Family::Other => Err("no supported package manager".into()),
    }
}

/// `rpm -q --qf '%{NAME} [EPOCH:]VERSION-RELEASE\n'` output: name -> version, the first of each
/// name (a package installed for two architectures prints twice); "package X is not installed"
/// lines are left out.
pub fn parse_rpm_versions(out: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for l in out.lines() {
        if let Some((n, v)) = l.trim().split_once(' ')
            && !l.starts_with("package ")
        {
            m.entry(sanitize(n)).or_insert_with(|| sanitize(v.trim()));
        }
    }
    m
}

/// `apt list --upgradable` lines: name/suite version arch [upgradable from: old]
/// An update counts as a security one when one of its suites ends in -security.
pub fn parse_apt_upgradable(out: &str) -> Vec<Update> {
    out.lines()
        .filter(|l| l.contains("[upgradable from"))
        .filter_map(|l| {
            let (name_suite, rest) = l.split_once(' ')?;
            let (name, suite) = name_suite.split_once('/')?;
            let to = rest.split_whitespace().next()?;
            let from = l.rsplit("upgradable from: ").next()?.trim_end_matches(']');
            Some(Update { name: sanitize(name), to: sanitize(to), from: sanitize(from), security: suite.split(',').any(|s| s.ends_with("-security")), advisory: String::new() })
        })
        .collect()
}

/// The command that refreshes the package metadata (None on Arch, see below).
pub fn refresh_argv(f: Family) -> Option<Vec<&'static str>> {
    match f {
        Family::Debian => Some(vec!["apt-get", "update"]),
        Family::Rhel => Some(vec!["dnf", "-q", "makecache"]),
        _ => None, // Arch: checkupdates syncs a private database copy itself
    }
}

/// The full or security-only upgrade. apt keeps changed configuration files (--force-confold)
/// and may install new dependencies (--with-new-pkgs); security-only uses unattended-upgrade
/// there. Arch has only full upgrades, as partial upgrades aren't supported on Arch.
pub fn upgrade_argv(f: Family, security_only: bool) -> Option<Vec<&'static str>> {
    match (f, security_only) {
        (Family::Debian, false) => Some(vec!["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "--with-new-pkgs", "upgrade"]),
        (Family::Debian, true) if which("unattended-upgrade") => Some(vec!["unattended-upgrade", "-v"]),
        (Family::Rhel, false) => Some(vec!["dnf", "-y", "upgrade"]),
        (Family::Rhel, true) => Some(vec!["dnf", "-y", "upgrade", "--security"]),
        (Family::Arch, false) => Some(vec!["pacman", "-Syu", "--noconfirm"]),
        _ => None,
    }
}

/// The plan for a full or security-only upgrade; `n` is how many updates are pending, if known.
pub fn upgrade_plan(f: Family, security: bool, n: Option<usize>) -> Result<crate::engine::Plan, String> {
    use crate::engine::{owned, Plan, Step};
    let Some(argv) = upgrade_argv(f, security) else {
        return Err(if security { "security-only upgrades need unattended-upgrades (Debian/Ubuntu) or dnf (RHEL); Arch supports full upgrades only".into() } else { "no supported package manager".into() });
    };
    let count = n.map(|n| format!(" ({n})")).unwrap_or_default();
    Ok(Plan::new(if security { format!("Install security updates{count}") } else { format!("Upgrade all packages{count}") }, "packages")
        .step(Step::Run { argv: owned(&argv), undo: None })
        .note("package upgrades aren't rolled back automatically; services may restart, and a new kernel needs a reboot"))
}

/// The plan that refreshes the package metadata, or None where listing updates refreshes it
/// (Arch's checkupdates syncs its own copy of the databases).
pub fn refresh_plan(f: Family) -> Option<crate::engine::Plan> {
    use crate::engine::{owned, Plan, Step};
    refresh_argv(f).map(|a| Plan::new("Refresh package metadata", "packages").step(Step::Run { argv: owned(&a), undo: None }))
}

/// Install packages without prompting; pacman's --needed skips those already up to date.
/// dnf, or yum where there is no dnf (CentOS 7 and RHEL 7).
pub fn rpm_manager() -> &'static str {
    if !crate::util::which("dnf") && crate::util::which("yum") { "yum" } else { "dnf" }
}

pub fn install_argv(f: Family, pkgs: &[&str]) -> Option<Vec<String>> {
    let mut a: Vec<String> = match f {
        Family::Debian => vec!["apt-get".into(), "-y".into(), "install".into()],
        // CentOS 7 has yum, not dnf
        Family::Rhel => vec![rpm_manager().into(), "-y".into(), "install".into()],
        Family::Arch => vec!["pacman".into(), "-S".into(), "--noconfirm".into(), "--needed".into()],
        Family::Other => return None,
    };
    a.extend(pkgs.iter().map(|s| s.to_string()));
    Some(a)
}

/// Remove packages without prompting; their dependencies stay installed.
pub fn remove_argv(f: Family, pkgs: &[&str]) -> Option<Vec<String>> {
    let mut a: Vec<String> = match f {
        Family::Debian => vec!["apt-get".into(), "-y".into(), "remove".into()],
        Family::Rhel => vec![rpm_manager().into(), "-y".into(), "remove".into()],
        Family::Arch => vec!["pacman".into(), "-R".into(), "--noconfirm".into()],
        Family::Other => return None,
    };
    a.extend(pkgs.iter().map(|s| s.to_string()));
    Some(a)
}

/// Output parsers.
/// One package change from the package manager's own log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// When, as the log writes it, cut to "YYYY-MM-DD HH:MM".
    pub time: String,
    /// install, upgrade, remove or purge (dnf: Installed, Upgraded, Erased... lower-cased).
    pub action: String,
    /// The package.
    pub name: String,
    /// The version installed (or removed).
    pub version: String,
}

/// dpkg.log lines: "2026-12-06 10:00:01 install nginx:amd64 <none> 1.24.0-2ubuntu7".
pub fn parse_dpkg_log(text: &str) -> Vec<Change> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let action = *w.get(2)?;
            if !matches!(action, "install" | "upgrade" | "remove" | "purge") {
                return None;
            }
            let name = w.get(3)?.split(':').next().unwrap_or("");
            let version = if action == "remove" || action == "purge" { w.get(4)? } else { w.get(5)? };
            Some(Change { time: format!("{} {}", w[0], w[1].get(..5).unwrap_or(w[1])), action: action.into(), name: sanitize(name), version: sanitize(version) })
        })
        .collect()
}

/// dnf.rpm.log lines: "2026-12-06T10:00:01+0000 SUBDEBUG Installed: nginx-1:1.24.0-1.el9.x86_64".
pub fn parse_dnf_log(text: &str) -> Vec<Change> {
    text.lines()
        .filter_map(|l| {
            let (head, rest) = l.split_once(": ")?;
            let mut h = head.split_whitespace();
            let (t, _, action) = (h.next()?, h.next()?, h.next()?);
            let action = action.to_ascii_lowercase();
            if !matches!(action.as_str(), "installed" | "upgraded" | "upgrade" | "erase" | "erased" | "reinstalled" | "downgraded") {
                return None;
            }
            // name-[epoch:]version-release.arch: the name is what is left before the last two hyphens
            let nevra = rest.trim();
            let mut parts = nevra.rsplitn(3, '-');
            let (rel, ver, name) = (parts.next()?, parts.next()?, parts.next()?);
            Some(Change { time: t.replacen('T', " ", 1).get(..16).unwrap_or(t).to_string(), action, name: sanitize(name), version: sanitize(&format!("{ver}-{}", rel.rsplit_once('.').map_or(rel, |(r, _)| r))) })
        })
        .collect()
}

/// pacman.log lines: "[2026-12-06T10:00:01+0000] [ALPM] installed nginx (1.26.2-1)",
/// "upgraded x (1.0-1 -> 1.1-1)", "removed y (2.0-1)".
pub fn parse_pacman_log(text: &str) -> Vec<Change> {
    text.lines()
        .filter_map(|l| {
            let t = l.strip_prefix('[')?.split(']').next()?;
            let rest = l.split("[ALPM] ").nth(1)?;
            let mut w = rest.splitn(3, ' ');
            let (action, name, ver) = (w.next()?, w.next()?, w.next()?);
            if !matches!(action, "installed" | "upgraded" | "removed" | "downgraded" | "reinstalled") {
                return None;
            }
            let ver = ver.trim_matches(|c| c == '(' || c == ')').rsplit(" -> ").next().unwrap_or("");
            Some(Change { time: t.replacen('T', " ", 1).get(..16).unwrap_or(t).to_string(), action: action.into(), name: sanitize(name), version: sanitize(ver) })
        })
        .collect()
}

/// The newest `n` package changes from the package manager's log, newest first.
pub fn recent_changes(f: Family, n: usize) -> Vec<Change> {
    let (path, parse): (&str, fn(&str) -> Vec<Change>) = match f {
        Family::Debian => ("/var/log/dpkg.log", parse_dpkg_log),
        Family::Rhel => ("/var/log/dnf.rpm.log", parse_dnf_log),
        Family::Arch => ("/var/log/pacman.log", parse_pacman_log),
        Family::Other => return Vec::new(),
    };
    let mut v = parse(&std::fs::read_to_string(path).unwrap_or_default());
    v.reverse();
    v.truncate(n);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security advisories as dnf 4 (AlmaLinux 9) and dnf5 (Fedora 41) print them.
    #[test]
    fn dnf_advisory_lines() {
        let dnf4 = "ALSA-2026:100686 Important/Sec. curl-minimal-7.76.1-44.el9_9.1.x86_64\nALSA-2026:99715  Important/Sec. krb5-libs-1.21.1-10.el9_9.2.x86_64\n";
        assert_eq!(dnf_advisories(dnf4), [("ALSA-2026:100686".to_string(), "curl-minimal-7.76.1-44.el9_9.1.x86_64".to_string()), ("ALSA-2026:99715".into(), "krb5-libs-1.21.1-10.el9_9.2.x86_64".into())]);
        let dnf5 = "Name                   Type     Severity                    Package              Issued\nFEDORA-2025-d936540ef5 security Important expat-2.7.2-1.fc41.x86_64 2025-09-24 15:53:08\n";
        assert_eq!(dnf_advisories(dnf5), [("FEDORA-2025-d936540ef5".to_string(), "expat-2.7.2-1.fc41.x86_64".to_string())], "the header row isn't an advisory");
        assert!(dnf_advisories("Name Type Severity Package Issued\n").is_empty());
        // dnf 4 names bugfix and enhancement advisories in the type column, three columns in all
        assert_eq!(dnf_advisories("ALBA-2026:1234 bugfix       bash-5.1.8-10.el9.x86_64\n"), [("ALBA-2026:1234".to_string(), "bash-5.1.8-10.el9.x86_64".to_string())]);
    }

    /// Security and ordinary updates from apt's list.
    #[test]
    fn apt_upgradable_lines() {
        let out = "Listing...\nopenssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\nvim/noble-updates 2:9.1.0016-1ubuntu7.2 amd64 [upgradable from: 2:9.1.0016-1ubuntu7.1]\n";
        let u = parse_apt_upgradable(out);
        assert_eq!(u.len(), 2);
        assert_eq!((u[0].name.as_str(), u[0].security, u[0].to.as_str(), u[0].from.as_str()), ("openssl", true, "3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3.4"));
        assert!(!u[1].security);
    }

    /// Only installed (ii) packages count; the :arch suffix stays.
    #[test]
    fn dpkg_status_filter() {
        let v = parse_installed(Family::Debian, "ii \tbash\t5.2\nrc \told\t1.0\nii \tlibc6:amd64\t2.39\n");
        assert_eq!(v, vec![("bash".to_string(), "5.2".to_string()), ("libc6:amd64".to_string(), "2.39".to_string())]);
    }
    /// The three package logs: installs, upgrades and removals, with times cut to the minute.
    #[test]
    fn package_logs() {
        let d = parse_dpkg_log("2026-12-06 10:00:01 startup archives unpack\n2026-12-06 10:00:02 install nginx:amd64 <none> 1.24.0-2ubuntu7\n2026-12-06 10:00:03 status installed nginx:amd64 1.24.0-2ubuntu7\n2026-12-06 11:00:00 upgrade openssl:amd64 3.0.13-0ubuntu3 3.0.13-0ubuntu3.4\n2026-12-07 09:00:00 remove telnet:amd64 0.17-44 <none>\n");
        assert_eq!(
            d,
            [
                Change { time: "2026-12-06 10:00".into(), action: "install".into(), name: "nginx".into(), version: "1.24.0-2ubuntu7".into() },
                Change { time: "2026-12-06 11:00".into(), action: "upgrade".into(), name: "openssl".into(), version: "3.0.13-0ubuntu3.4".into() },
                Change { time: "2026-12-07 09:00".into(), action: "remove".into(), name: "telnet".into(), version: "0.17-44".into() },
            ]
        );
        let r = parse_dnf_log("2026-12-06T10:00:01+0000 SUBDEBUG Installed: nginx-1:1.24.0-1.el9.x86_64\n2026-12-06T10:00:02+0000 INFO --- logging initialized ---\n2026-12-06T11:00:00+0000 SUBDEBUG Erase: telnet-0.17-85.el9.x86_64\n");
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].name.as_str(), r[0].version.as_str(), r[0].time.as_str()), ("nginx", "1:1.24.0-1.el9", "2026-12-06 10:00"));
        assert_eq!((r[1].action.as_str(), r[1].name.as_str()), ("erase", "telnet"));
        let a = parse_pacman_log("[2026-12-06T10:00:01+0000] [PACMAN] Running 'pacman -S nginx'\n[2026-12-06T10:00:02+0000] [ALPM] installed nginx (1.26.2-1)\n[2026-12-06T11:00:00+0000] [ALPM] upgraded linux (6.12.1-1 -> 6.12.2-1)\n");
        assert_eq!(a.len(), 2);
        assert_eq!((a[1].action.as_str(), a[1].name.as_str(), a[1].version.as_str()), ("upgraded", "linux", "6.12.2-1"));
    }

    /// rpm's query for installed versions: epochs kept, a second architecture and packages that
    /// aren't installed left out.
    #[test]
    fn rpm_versions() {
        let out = "openssl 1:3.5.9-1.el9_9\nglibc 2.34-290.el9_9.1\nglibc 2.34-290.el9_9.1\npackage gone is not installed\n";
        let m = parse_rpm_versions(out);
        assert_eq!(m.len(), 2);
        assert_eq!(m["openssl"], "1:3.5.9-1.el9_9");
        assert!(!m.contains_key("package"));
    }
}
