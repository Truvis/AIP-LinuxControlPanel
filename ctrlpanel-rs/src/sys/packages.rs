// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Package manager adapters for the three supported families. Only Debian/Ubuntu (apt)
//! is exercised against a real system in the test suite; dnf and pacman follow their docs.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::distro::Family;
use crate::fsys::Root;
use crate::util::{run, run_timeout, sanitize, which, Output};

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
    /// Why an upgrade won't install it (apt): held, deferred by phasing, or kept back because
    /// it needs a package removed or a held one changed (a full upgrade can). Empty when it
    /// will be installed, or where this isn't known.
    pub status: String,
}

/// What `apt-get -s` (simulate) says an upgrade would do.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AptSim {
    /// Upgraded: (name, from, to).
    pub upgrade: Vec<(String, String, String)>,
    /// Installed new (a new dependency): (name, version).
    pub new: Vec<(String, String)>,
    /// Removed.
    pub remove: Vec<String>,
    /// "The following packages have been kept back:"
    pub kept_back: Vec<String>,
    /// "The following upgrades have been deferred due to phasing:" (Ubuntu)
    pub phased: Vec<String>,
}

/// `apt-get -s ... upgrade|dist-upgrade`: the Inst and Remv lines and the kept-back and phasing
/// lists. Inst lines: "Inst NAME [OLD] (NEW ORIGIN/SUITE [ARCH])", without [OLD] for a new
/// package; Remv: "Remv NAME [OLD]".
pub fn parse_apt_sim(out: &str) -> AptSim {
    let mut s = AptSim::default();
    // the list a run of indented names belongs to
    let mut section: Option<&str> = None;
    for l in out.lines() {
        if let Some(rest) = l.strip_prefix("  ").filter(|_| section.is_some()) {
            let names = rest.split_whitespace().map(sanitize);
            match section {
                Some("kept") => s.kept_back.extend(names),
                Some("phased") => s.phased.extend(names),
                _ => {}
            }
            continue;
        }
        section = match l {
            _ if l.starts_with("The following packages have been kept back") => Some("kept"),
            _ if l.starts_with("The following upgrades have been deferred due to phasing") => Some("phased"),
            _ if l.starts_with("The following ") => Some("other"),
            _ => None,
        };
        let w: Vec<&str> = l.split_whitespace().collect();
        match w.first() {
            Some(&"Inst") if w.len() >= 3 => {
                if w[2].starts_with('[') {
                    s.upgrade.push((sanitize(w[1]), sanitize(w[2].trim_matches(['[', ']'])), sanitize(w.get(3).map_or("", |v| v.trim_start_matches('(')))));
                } else {
                    s.new.push((sanitize(w[1]), sanitize(w[2].trim_start_matches('('))));
                }
            }
            Some(&"Remv") if w.len() >= 2 => s.remove.push(sanitize(w[1])),
            _ => {}
        }
    }
    s
}

/// The names among `names` whose candidate version carries a Phased-Update-Percentage below 100
/// (`apt-cache show --no-all-versions`): Ubuntu rolls those out gradually. apt before 2.7.11
/// (Ubuntu 22.04) lists them as kept back, with no phasing list of their own.
pub fn phased_of(names: &[String]) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    let mut argv = vec!["apt-cache", "show", "--no-all-versions"];
    argv.extend(names.iter().map(String::as_str));
    parse_phased(&run(&argv).out)
}

/// The packages of `apt-cache show` stanzas with a Phased-Update-Percentage under 100.
pub fn parse_phased(out: &str) -> Vec<String> {
    out.split("\n\n")
        .filter_map(|st| {
            let name = st.lines().find_map(|l| l.strip_prefix("Package: "))?;
            let pct: u32 = st.lines().find_map(|l| l.strip_prefix("Phased-Update-Percentage: "))?.trim().parse().ok()?;
            (pct < 100).then(|| sanitize(name.trim()))
        })
        .collect()
}

/// Move kept-back packages that are really phased into the phased list (older apt).
pub fn split_phased(sim: &mut AptSim) {
    let p = phased_of(&sim.kept_back);
    sim.kept_back.retain(|k| !p.contains(k));
    for n in p {
        if !sim.phased.contains(&n) {
            sim.phased.push(n);
        }
    }
}

/// Mark the updates an upgrade won't install, from its simulation and the held packages:
/// held, held back by a held package, deferred by phasing, or needing a full upgrade.
pub fn mark_apt_status(ups: &mut [Update], sim: &AptSim, holds: &[String]) {
    let base = |n: &str| n.split(':').next().unwrap_or(n).to_string();
    for u in ups.iter_mut() {
        let n = base(&u.name);
        if sim.upgrade.iter().any(|(m, _, _)| base(m) == n) {
            continue;
        }
        u.status = if holds.iter().any(|h| base(h) == n) {
            "held".into()
        } else if sim.phased.iter().any(|m| base(m) == n) {
            "phasing".into()
        } else if sim.kept_back.iter().any(|m| base(m) == n) {
            if holds.is_empty() { "kept back".into() } else { "kept back (a hold)".into() }
        } else {
            "kept back".into()
        };
    }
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

/// (name, version) pairs, sorted. A dpkg line counts when its state, the second letter, is i
/// (dpkg-query(1)): ii, and hi for a package on hold, but not rc (removed, configuration kept). Names keep the :arch suffix dpkg adds to
/// multi-arch packages (libc6:amd64).
pub fn parse_installed(f: Family, out: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = if f == Family::Arch {
        out.lines().filter_map(|l| l.split_once(' ')).map(|(n, ver)| (sanitize(n), sanitize(ver))).collect()
    } else {
        out.lines()
            .filter_map(|l| {
                let mut p = l.split('\t');
                if p.next()?.chars().nth(1) != Some('i') {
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

/// The updates apt offers, a line each: seconds of work, and both the Packages section and the
/// audit want it when the panel starts.
const APT_LIST: [&str; 3] = ["apt", "list", "--upgradable"];

/// What an answer from apt was read from: each file's and directory's path, inode, size, and
/// modification and change times.
type AptState = Vec<(PathBuf, [i64; 6])>;

/// What [`APT_LIST`] last printed for Packages, and from what, for the audit to take. Locked
/// while apt runs, so an audit that asks meanwhile waits for that answer.
static APT_LISTED: Mutex<Option<(AptState, Output)>> = Mutex::new(None);

/// Everything [`APT_LIST`] answers from: dpkg's record of what is installed (and its journal), the
/// package lists, and the sources, pins and settings in /etc/apt. A package installed, a list
/// refreshed or a source turned off changes it, whoever does it, in the panel or outside it.
fn apt_state(root: &Root) -> AptState {
    use std::os::unix::fs::MetadataExt;
    let mut v = Vec::new();
    let mut todo: Vec<(PathBuf, usize)> = [("/var/lib/dpkg/status", 0), ("/var/lib/dpkg/updates", 0), ("/var/lib/dpkg/arch", 0), ("/var/lib/apt/lists", 0), ("/etc/apt", 2)].map(|(p, d)| (root.p(p), d)).into();
    while let Some((p, depth)) = todo.pop() {
        let Ok(m) = std::fs::metadata(&p) else { continue };
        if depth > 0 {
            todo.extend(std::fs::read_dir(&p).into_iter().flatten().flatten().map(|e| (e.path(), depth - 1)));
        }
        v.push((p, [m.ino() as i64, m.size() as i64, m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()]));
    }
    v.sort();
    v
}

/// Ask apt with `ask`, and keep a good answer in `kept` with what it was read from. What it is
/// read from is noted first: a change while apt runs makes the answer one to ask for again.
fn apt_ask(kept: &Mutex<Option<(AptState, Output)>>, root: &Root, ask: impl FnOnce() -> Output) -> Output {
    let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
    let state = apt_state(root);
    let o = ask();
    *kept = o.ok().then(|| (state, o.clone()));
    o
}

/// The answer in `kept`, once, if nothing it was read from has changed since.
fn apt_kept(kept: &Mutex<Option<(AptState, Output)>>, root: &Root) -> Option<Output> {
    let (state, o) = kept.lock().unwrap_or_else(|e| e.into_inner()).take()?;
    (state == apt_state(root)).then_some(o)
}

/// [`APT_LIST`] for the audit: the answer Packages just had, where it still holds, else apt's own.
/// Packages itself always asks apt.
pub fn apt_upgradable(ctx: &crate::security::Ctx) -> Output {
    let kept = if ctx.is_fake() { None } else { apt_kept(&APT_LISTED, &ctx.root) };
    kept.unwrap_or_else(|| ctx.cmd(&APT_LIST))
}

pub fn updates(f: Family) -> Result<Vec<Update>, String> {
    match f {
        Family::Debian => {
            let o = apt_ask(&APT_LISTED, &Root::default(), || run(&APT_LIST));
            if !o.ok() {
                return Err(o.reason());
            }
            let mut ups = parse_apt_upgradable(&o.out);
            // what an upgrade would really install: apt list also shows held packages, ones
            // deferred by Ubuntu's phasing, and ones that need a removal (apt-get -s needs no root).
            // Both only read apt's cache, so they run side by side: seconds, and a second.
            if !ups.is_empty() {
                let (sim, holds) = std::thread::scope(|sc| {
                    let holds = sc.spawn(|| run(&["apt-mark", "showhold"]));
                    let sim = run_timeout(&["apt-get", "-s", "-o", "Debug::NoLocking=1", "--with-new-pkgs", "upgrade"], std::time::Duration::from_secs(120));
                    (sim, holds.join())
                });
                if sim.ok() {
                    let holds: Vec<String> = holds.map(|h| h.out.lines().map(sanitize).collect()).unwrap_or_default();
                    let mut s = parse_apt_sim(&sim.out);
                    split_phased(&mut s);
                    mark_apt_status(&mut ups, &s, &holds);
                }
            }
            Ok(ups)
        }
        Family::Rhel => {
            let mut o = run_timeout(&["dnf", "-q", "check-update"], std::time::Duration::from_secs(180));
            // one repository whose metadata can't be downloaded stops dnf 4 altogether
            // (skip_if_unavailable is off on EL 8 and later): the rest are listed without it
            let skip = o.code != 0 && o.code != 100 && !unavailable_repos(&format!("{}\n{}", o.err, o.out)).is_empty();
            if skip {
                o = run_timeout(&["dnf", SKIP_UNAVAILABLE, "-q", "check-update"], std::time::Duration::from_secs(180));
            }
            // exit 100 means "updates available"
            if o.code != 0 && o.code != 100 {
                return Err(o.reason());
            }
            // Security advisories name a full NEVRA (openssl-1:3.0.7-27.el9.x86_64): the package name is
            // what is left before the last two hyphens.
            // package name -> the advisories that fix it
            let mut sec: HashMap<String, Vec<String>> = HashMap::new();
            let info: &[&str] = if skip { &["dnf", SKIP_UNAVAILABLE, "-q", "updateinfo", "list", "--security"] } else { &["dnf", "-q", "updateinfo", "list", "--security"] };
            for (adv, p) in dnf_advisories(&run(info).out) {
                let v = sec.entry(p.rsplitn(3, '-').last().unwrap_or(&p).to_string()).or_default();
                if !v.contains(&adv) {
                    v.push(adv);
                }
            }
            let mut ups: Vec<Update> = o.out
                .lines()
                // One "name.arch version repository" line per update; continuation lines start with a space,
                // and the Obsoleting section and the metadata note aren't updates.
                .filter(|l| !l.trim().is_empty() && !l.starts_with(' ') && !l.starts_with("Obsoleting") && !l.starts_with("Last metadata") && !l.starts_with("Ignoring repositories"))
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    (f.len() >= 3).then(|| {
                        let name = f[0].rsplit_once('.').map(|(n, _)| n).unwrap_or(f[0]);
                        let adv = sec.get(name);
                        Update { security: adv.is_some(), advisory: adv.map(|v| sanitize(&v.join(", "))).unwrap_or_default(), name: sanitize(name), to: sanitize(f[1]), from: String::new(), status: String::new() }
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
            Some(Update { name: sanitize(name), to: sanitize(to), from: sanitize(from), security: suite.split(',').any(|s| s.ends_with("-security")), advisory: String::new(), status: String::new() })
        })
        .collect()
}

/// What a package manager's failure means, from its output, where it is one of the common ones:
/// out-of-date package lists, another package manager running, an install cut short, a mirror
/// that can't be reached, an end-of-life release.
pub fn failure_hint(out: &str) -> Option<&'static str> {
    let has = |s: &str| out.contains(s);
    Some(if has("Failed to fetch") && (has(" 404 ") || has("404  Not Found") || has("404 Not Found")) {
        "the package lists named a file the mirror no longer has: they were out of date, or the mirror is in the middle of a sync. Refresh them (r) and try again; if it happens right after a refresh, try again later"
    } else if has("Could not get lock") || has("Unable to acquire the dpkg frontend lock") || has("Unable to lock directory") {
        "another package manager is running (often unattended-upgrades or apt-daily at boot): wait for it to finish and try again"
    } else if has("dpkg was interrupted") {
        "an earlier install was cut short: repair it first (Packages: F, or ctrlpanel pkg repair), which runs dpkg --configure -a"
    } else if has("mirrorlist.centos.org") || (has("vault.centos.org") && has("Cannot find a valid baseurl")) {
        "this CentOS release is past its end of life: its mirrors are gone and its packages are only on vault.centos.org (Packages > Sources: turn on vault, or ctrlpanel pkg repo on vault)"
    } else if has("Temporary failure resolving") || has("Could not resolve host") || has("Curl error (6)") {
        "the mirror's name doesn't resolve: check DNS (Network > DNS)"
    } else if has("Failed to download metadata for repo") || has("Cannot download repomd.xml") || has("Curl error") {
        "a repository's metadata can't be downloaded: check the network, or turn that repository off in Packages > Sources"
    } else if has("unable to lock database") {
        "another pacman is running, or one was stopped and left /var/lib/pacman/db.lck behind"
    } else if has("failed retrieving file") {
        "the mirror doesn't have that file: pacman -Syu refreshes the databases first; if it keeps happening, the mirror is behind (/etc/pacman.d/mirrorlist)"
    } else if has("No space left on device") || has("You don't have enough free space") || (has("needs") && has("on the / filesystem")) {
        "the disk is full: free space (Clean-up) and try again"
    } else {
        return None;
    })
}

/// The command that refreshes the package metadata (None on Arch, see below).
pub fn refresh_argv(f: Family) -> Option<Vec<&'static str>> {
    match f {
        Family::Debian => Some(vec!["apt-get", "update"]),
        Family::Rhel => Some(vec!["dnf", "-q", "makecache"]),
        _ => None, // Arch: checkupdates syncs a private database copy itself
    }
}

/// Which upgrade: everything an upgrade can install without removing anything, only security
/// fixes, or a full upgrade (apt's dist-upgrade, dnf's distro-sync), which may also remove or
/// downgrade packages to get everything to the release's current versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    All,
    Security,
    Full,
}

/// How long apt waits for another package manager (unattended-upgrades, apt-daily) to let go of
/// the dpkg lock before it gives up: DPkg::Lock::Timeout, apt 1.9.11 and later.
const LOCK_WAIT: &str = "DPkg::Lock::Timeout=300";

/// apt-get's options for an unattended run: wait for the lock; keep a changed configuration
/// file, and take the package's where it wasn't changed (dpkg --force-confdef --force-confold,
/// so dpkg never stops at a conffile prompt it can't ask).
const APT_OPTS: [&str; 7] = ["-y", "-o", LOCK_WAIT, "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"];

/// The commands of an upgrade, in order. Each starts from fresh metadata: apt-get update first
/// (an upgrade from stale lists asks the mirror for versions it has replaced: 404), dnf's
/// --refresh, yum's expire-cache, pacman's -Sy (the keyring first, as the Arch wiki advises
/// after a long gap). None where the distribution has no such upgrade.
pub fn upgrade_steps(f: Family, kind: Kind) -> Option<Vec<Vec<String>>> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
    let apt = |cmd: &[&str]| {
        let mut v = vec!["apt-get"];
        v.extend(APT_OPTS);
        v.extend(cmd);
        s(&v)
    };
    let rpm = rpm_manager();
    Some(match (f, kind) {
        (Family::Debian, Kind::All) => vec![s(&["apt-get", "update"]), apt(&["--with-new-pkgs", "upgrade"])],
        (Family::Debian, Kind::Full) => vec![s(&["apt-get", "update"]), apt(&["dist-upgrade"])],
        (Family::Debian, Kind::Security) if which("unattended-upgrade") => vec![s(&["apt-get", "update"]), s(&["unattended-upgrade", "-v"])],
        (Family::Rhel, _) if rpm == "yum" => {
            let cmd: &[&str] = match kind {
                Kind::All => &["update"],
                Kind::Security => &["--security", "update"],
                Kind::Full => &["distro-sync"],
            };
            vec![s(&["yum", "clean", "expire-cache"]), s(&[&["yum", "-y"][..], cmd].concat())]
        }
        (Family::Rhel, Kind::All) => vec![s(&["dnf", "-y", "--refresh", "upgrade"])],
        (Family::Rhel, Kind::Security) => vec![s(&["dnf", "-y", "--refresh", "upgrade", "--security"])],
        (Family::Rhel, Kind::Full) => vec![s(&["dnf", "-y", "--refresh", "distro-sync"])],
        (Family::Arch, Kind::All | Kind::Full) => vec![s(&["pacman", "-Sy", "--needed", "--noconfirm", "archlinux-keyring"]), s(&["pacman", "-Su", "--noconfirm"])],
        _ => return None,
    })
}

/// dpkg's journal holds an install that was cut short: apt refuses to run until `dpkg
/// --configure -a` finishes it (apt-pkg/deb/debsystem.cc looks for numbered files in
/// /var/lib/dpkg/updates).
pub fn dpkg_interrupted() -> bool {
    std::fs::read_dir("/var/lib/dpkg/updates").map(|d| d.flatten().any(|e| e.file_name().to_str().is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())))).unwrap_or(false)
}

/// The plan that finishes an interrupted install: dpkg configures what was unpacked (keeping
/// changed configuration files), then apt fixes what is still broken.
pub fn repair_plan() -> crate::engine::Plan {
    use crate::engine::{Plan, Step};
    let mut fix = vec!["apt-get"];
    fix.extend(APT_OPTS);
    fix.extend(["-f", "install"]);
    Plan::new("Repair an interrupted package install", "packages")
        .step(Step::run(&["dpkg", "--force-confdef", "--force-confold", "--configure", "-a"]))
        .step(Step::run(&fix))
        .note("dpkg --configure -a finishes configuring the packages that were unpacked; apt-get -f install then fixes broken dependencies. Neither can be rolled back")
}

/// What `apt-get update` said: how many sources refreshed (Hit, Get) and the ones that didn't,
/// each with why, from its Err lines and the W:/E: lines that name the same place.
#[derive(Debug, Default, PartialEq)]
pub struct AptRefresh {
    pub refreshed: usize,
    pub failed: Vec<(String, String)>,
}

pub fn parse_apt_update(out: &str) -> AptRefresh {
    let lines: Vec<&str> = out.lines().collect();
    // "Hit:1 https://deb.debian.org/debian bookworm InRelease": a source is its URL and suite
    let entry = |l: &str| -> Option<(String, String)> {
        let (tag, rest) = l.split_once(':')?;
        if !matches!(tag, "Hit" | "Get" | "Ign" | "Err") {
            return None;
        }
        let w: Vec<&str> = rest.trim_start_matches(|c: char| c.is_ascii_digit()).split_whitespace().take(2).collect();
        (w.len() == 2).then(|| (tag.to_string(), w.join(" ")))
    };
    // The number is the file's, and the last line about a file is what became of it: from a source
    // without a Release file apt asks for Packages.xz, .bz2 and so on, and apt 3 says Err:3 for each
    // that isn't there before Get:3 for the one that is. (A bad signature is Get:1, then Err:1.)
    let item = |l: &str| l.split_whitespace().next().and_then(|w| w.split_once(':')).map(|(_, n)| n.to_string()).unwrap_or_default();
    let recovered = |i: usize, src: &str| {
        let last = lines[i + 1..].iter().rev().find_map(|l| entry(l).filter(|(_, s)| s == src && item(l) == item(lines[i])));
        last.is_some_and(|(t, _)| t == "Hit" || t == "Get")
    };
    let mut ok: Vec<String> = Vec::new();
    let mut err: Vec<(String, Option<String>)> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        match entry(l) {
            Some((t, src)) if t == "Hit" || t == "Get" => ok.push(src),
            // the line under Err says why, indented
            Some((t, src)) if t == "Err" && !err.iter().any(|(e, _)| *e == src) && !recovered(i, &src) => err.push((src, lines.get(i + 1).filter(|n| n.starts_with(' ')).map(|n| n.trim().to_string()))),
            _ => {}
        }
    }
    let failed: Vec<(String, String)> = err
        .iter()
        .map(|(src, under)| {
            let (url, suite) = src.split_once(' ').unwrap_or((src.as_str(), ""));
            let fetch = format!("{url}/dists/{suite}/");
            // apt's own W:/E: line about this source, when there is one
            let said = lines.iter().find(|x| (x.starts_with("E: ") || x.starts_with("W: ")) && (x.contains(src.as_str()) || x.contains(&fetch))).map(|x| &x[3..]);
            let first = |t: &str| t.split("  ").next().unwrap_or(t).trim().to_string();
            let why = match said {
                Some(t) if t.contains("NO_PUBKEY") => format!("its signing key isn't here: NO_PUBKEY {}", t.split("NO_PUBKEY").nth(1).unwrap_or("").split_whitespace().next().unwrap_or("")),
                Some(t) if t.contains("EXPKEYSIG") || t.contains("expired") => "its signing key has expired".into(),
                Some(t) if t.contains("is not signed") => "it isn't signed with a key apt trusts".into(),
                Some(t) if t.contains("does not have a Release file") => "that release isn't there".into(),
                // apt refuses a repository that had a Release file and lost it (a downgrade could
                // hide behind that): its vendor moved it, or dropped this release
                Some(t) if t.contains("no longer has a Release file") => "it no longer has a Release file at that address: moved or dropped".into(),
                Some(t) if t.starts_with("Failed to fetch") => t.split("  ").nth(1).map(|r| r.trim().to_string()).unwrap_or_else(|| first(t)),
                _ => under.as_deref().map(first).unwrap_or_else(|| "it couldn't be fetched".into()),
            };
            (sanitize(src), sanitize(&why))
        })
        .collect();
    let refreshed = ok.iter().filter(|s| !err.iter().any(|(e, _)| e == *s)).collect::<std::collections::BTreeSet<_>>().len();
    AptRefresh { refreshed, failed }
}

/// dnf's and yum's option that leaves out a repository whose metadata can't be downloaded,
/// rather than stopping (dnf.conf(5) skip_if_unavailable), for one run.
pub const SKIP_UNAVAILABLE: &str = "--setopt=skip_if_unavailable=True";

/// Where a vendor moved a repository that its old address no longer serves: what to do, for
/// a source whose refresh failed. Plex moved from downloads.plex.tv/repo/deb to repo.plex.tv
/// with Plex Media Server 1.43.0 (support.plex.tv article 235974187), signed by a new key.
pub fn moved_repo(src: &str) -> Option<&'static str> {
    if src.contains("downloads.plex.tv/repo/deb") || src.contains("downloads.plex.tv/repo/rpm") {
        return Some("Plex moved its repository to https://repo.plex.tv (Plex Media Server 1.43.0), signed by a new key: add Plex Media Server from Packages > Sources (ctrlpanel pkg repo on plex), and turn the old downloads.plex.tv source off");
    }
    None
}

/// The repositories dnf or yum couldn't download metadata for: "Failed to download metadata
/// for repo 'NAME'" (dnf 4), "Failed to download metadata (...) for repository \"NAME\""
/// (dnf5), "Cannot retrieve repository metadata (repomd.xml) for repository: NAME" (yum).
pub fn unavailable_repos(out: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for l in out.lines() {
        let name = if let Some(r) = l.split("for repo '").nth(1) {
            r.split('\'').next()
        } else if let Some(r) = l.split("for repository \"").nth(1) {
            r.split('"').next()
        } else if let Some(r) = l.split("for repository: ").nth(1) {
            r.split_whitespace().next().map(|x| x.trim_end_matches('.'))
        } else if let Some(r) = l.strip_prefix("Errors during downloading metadata for repository '") {
            r.split('\'').next()
        } else if let Some((name, _)) = l.split_once("???% |") {
            // dnf5's progress line for a repository it couldn't load (where skip_if_unavailable is
            // on, Fedora's default, it goes on without it): " broken   ???% |   0.0   B/s | ..."
            Some(name.trim())
        } else {
            None
        };
        if let Some(n) = name.map(sanitize).filter(|n| !n.is_empty())
            && !v.contains(&n)
        {
            v.push(n);
        }
    }
    v
}

/// The plan for an upgrade, without a preview: its steps and the standing notes. `n` is how many
/// updates are pending, if known.
pub fn upgrade_plan(f: Family, kind: Kind, n: Option<usize>) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    let Some(steps) = upgrade_steps(f, kind) else {
        return Err(match kind {
            Kind::Security if f == Family::Debian => "security-only upgrades need unattended-upgrades (ctrlpanel pkg install unattended-upgrades)".into(),
            Kind::Security => "Arch has full upgrades only: partial upgrades aren't supported there".into(),
            _ => "no supported package manager".into(),
        });
    };
    let count = n.map(|n| format!(" ({n})")).unwrap_or_default();
    let title = match kind {
        Kind::All => format!("Upgrade all packages{count}"),
        Kind::Security => format!("Install security updates{count}"),
        Kind::Full => format!("Full upgrade{count}: may remove or replace packages"),
    };
    let mut p = Plan::new(title, "packages");
    if f == Family::Debian && dpkg_interrupted() {
        p.steps.push(Step::run(&["dpkg", "--force-confdef", "--force-confold", "--configure", "-a"]));
        p.notes.push("an earlier install was cut short: dpkg --configure -a finishes it first".into());
    }
    for a in steps {
        p.steps.push(Step::Run { argv: a, undo: None });
    }
    p.notes.push(match f {
        Family::Debian => "the package lists are refreshed first, so apt asks the mirror for the versions it has now; changed configuration files are kept".into(),
        Family::Rhel => "the metadata is refreshed first (--refresh)".into(),
        _ => "the package databases are refreshed first (-Sy), with the keyring before the rest".into(),
    });
    p.notes.push("package upgrades aren't rolled back; services may restart, and a new kernel needs a reboot".into());
    Ok(p)
}

/// When the package metadata was last refreshed (seconds since 1970): the newest apt Release
/// file, or dnf's newest repomd.xml (dnf 4 and dnf5 caches). None where it isn't known (Arch:
/// checkupdates keeps its own copy).
pub fn lists_refreshed(f: Family) -> Option<u64> {
    let newest = |dir: &str, pick: &dyn Fn(&str) -> bool, depth: usize| -> Option<u64> {
        fn walk(d: &std::path::Path, pick: &dyn Fn(&str) -> bool, depth: usize, best: &mut Option<u64>) {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let p = e.path();
                let Ok(m) = e.metadata() else { continue };
                if m.is_dir() && depth > 0 {
                    walk(&p, pick, depth - 1, best);
                } else if m.is_file() && p.file_name().and_then(|n| n.to_str()).is_some_and(pick) {
                    let t = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
                    *best = (*best).max(t);
                }
            }
        }
        let mut best = None;
        walk(std::path::Path::new(dir), pick, depth, &mut best);
        best
    };
    match f {
        Family::Debian => newest("/var/lib/apt/lists", &|n| n.ends_with("InRelease") || n.ends_with("_Release"), 0),
        Family::Rhel => newest("/var/cache/dnf", &|n| n == "repomd.xml", 3).max(newest("/var/cache/libdnf5", &|n| n == "repomd.xml", 3)).max(newest("/var/cache/yum", &|n| n == "repomd.xml", 4)),
        _ => None,
    }
}

/// An upgrade preview's answer when there is nothing to do: not a failure.
pub fn nothing_to_do(e: &str) -> bool {
    e.starts_with("everything is up to date") || e.starts_with("no security updates are pending") || e.starts_with("nothing to install now")
}

/// The plan for an upgrade with what it will do, worked out first (on a background thread):
/// what is upgraded, installed and removed, and what stays behind and why. `refresh` refreshes
/// apt's lists first, as root (a dry run reads the cached ones); dnf asks with --refresh.
/// Err when there is nothing to do ([`nothing_to_do`]) or it can't be worked out.
pub fn upgrade_preview(f: Family, kind: Kind, refresh: bool) -> Result<crate::engine::Plan, String> {
    let mut p = upgrade_plan(f, kind, None)?;
    let root = crate::util::is_root();
    match f {
        Family::Debian => {
            if root && refresh {
                wait_for_apt(std::time::Duration::from_secs(300))?;
                let r = run_timeout(&["apt-get", "update"], std::time::Duration::from_secs(600));
                let all = format!("{}\n{}", r.out, r.err);
                let u = parse_apt_update(&all);
                // apt-get update exits 0 when no source could be fetched at all ("Some index
                // files failed to download. They have been ignored"), and 100 when one source
                // is unsigned or has no such release, however many others refreshed
                if u.refreshed == 0 && (!u.failed.is_empty() || !r.ok()) {
                    let why = u.failed.first().map(|(src, why)| format!("{src}: {why}")).or_else(|| all.lines().find(|l| l.starts_with("E: ")).map(sanitize)).unwrap_or_else(|| r.reason());
                    return Err(match failure_hint(&all) {
                        Some(h) => format!("no package list could be refreshed ({why}); without them nothing can be said about what is out of date ({h})"),
                        None => format!("no package list could be refreshed ({why}); without them nothing can be said about what is out of date: check the network and any proxy (Network), and the sources (Packages > Sources)"),
                    });
                }
                if !u.failed.is_empty() {
                    // the lists that did refresh are what the upgrade uses: refreshing again in the
                    // plan would stop it on the same source (apt-get update exits 100)
                    p.steps.retain(|s| !matches!(s, crate::engine::Step::Run { argv, .. } if argv.len() == 2 && argv[0] == "apt-get" && argv[1] == "update"));
                    p.notes.insert(0, format!(
                        "{} of the package sources didn't refresh, so nothing from {} is upgraded now: {}. Packages > Sources turns a source off; a missing key is added from its vendor",
                        u.failed.len(),
                        if u.failed.len() == 1 { "it" } else { "them" },
                        u.failed.iter().map(|(src, why)| format!("{src} ({why})")).collect::<Vec<_>>().join("; ")
                    ));
                    if let Some(m) = u.failed.iter().find_map(|(src, _)| moved_repo(src)) {
                        p.notes.insert(1, m.to_string());
                    }
                }
            }
            // security only: unattended-upgrade picks them; count what the security pocket offers
            if kind == Kind::Security {
                let n = parse_apt_upgradable(&run(&["apt", "list", "--upgradable"]).out).iter().filter(|u| u.security).count();
                if n == 0 {
                    return Err("no security updates are pending".into());
                }
                p.title = format!("{} ({n} packages)", p.title);
                return Ok(p);
            }
            // --with-new-pkgs belongs to upgrade: apt-get refuses it with dist-upgrade, which
            // installs new packages anyway
            let argv: &[&str] = if kind == Kind::Full { &["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"] } else { &["apt-get", "-s", "-o", "Debug::NoLocking=1", "--with-new-pkgs", "upgrade"] };
            let cmd = argv[argv.len() - 1];
            let o = run_timeout(argv, std::time::Duration::from_secs(120));
            if !o.ok() {
                return Err(format!("apt-get -s {cmd}: {}", o.reason()));
            }
            let mut sim = parse_apt_sim(&o.out);
            split_phased(&mut sim);
            let holds: Vec<String> = run(&["apt-mark", "showhold"]).out.lines().map(sanitize).collect();
            let unheld = unheld_kept(&sim, &holds);
            let why = if unheld.is_empty() { None } else { kept_why(&unheld) };
            let notes = apt_notes(&sim, &holds, kind, why.as_ref());
            if sim.upgrade.len() + sim.new.len() + sim.remove.len() == 0 {
                let why = notes.iter().skip(1).cloned().collect::<Vec<_>>().join("; ");
                return Err(if why.is_empty() { "everything is up to date".into() } else { format!("nothing to install now: {why}") });
            }
            let at = p.notes.len().saturating_sub(2);
            for (i, n) in notes.into_iter().enumerate() {
                p.notes.insert(at + i, n);
            }
            p.title = format!("{} ({} packages)", p.title, sim.upgrade.len() + sim.new.len());
        }
        Family::Rhel => {
            let rpm = rpm_manager();
            let cmd: &[&str] = match kind {
                Kind::All => &["upgrade"],
                Kind::Security => &["upgrade", "--security"],
                Kind::Full => &["distro-sync"],
            };
            let mut argv = vec![rpm, "--assumeno"];
            if rpm == "dnf" && refresh {
                argv.push("--refresh");
            }
            argv.extend(cmd);
            let mut o = run_timeout(&argv, std::time::Duration::from_secs(600));
            let mut t = parse_dnf_summary(&format!("{}\n{}", o.out, o.err));
            // a repository whose metadata can't be downloaded stops dnf altogether
            // (skip_if_unavailable is off by default on EL 8 and later and on Fedora): asked again
            // with it on for this run, the rest upgrade and the preview names what was left out
            let mut left_out: Vec<String> = Vec::new();
            if t.is_empty() {
                let all = format!("{}\n{}", o.err, o.out);
                let bad = unavailable_repos(&all);
                if !bad.is_empty() {
                    let mut again = argv.clone();
                    again.insert(1, SKIP_UNAVAILABLE);
                    let o2 = run_timeout(&again, std::time::Duration::from_secs(600));
                    let all2 = format!("{}\n{}", o2.err, o2.out);
                    let t2 = parse_dnf_summary(&all2);
                    if !t2.is_empty() || all2.contains("Nothing to do") || all2.contains("No packages marked for update") {
                        (o, t, left_out) = (o2, t2, bad);
                        for st in p.steps.iter_mut() {
                            if let crate::engine::Step::Run { argv, .. } = st
                                && matches!(argv.first().map(String::as_str), Some("dnf" | "yum"))
                            {
                                argv.insert(1, SKIP_UNAVAILABLE.to_string());
                            }
                        }
                    }
                }
            }
            // dnf5 with skip_if_unavailable on (Fedora's default) leaves them out by itself
            let forced = !left_out.is_empty();
            if left_out.is_empty() {
                left_out = unavailable_repos(&format!("{}\n{}", o.err, o.out));
            }
            let skipped = if left_out.is_empty() { String::new() } else { format!(" (left out, their metadata couldn't be downloaded: {})", left_out.join(", ")) };
            if t.is_empty() {
                let all = format!("{}\n{}", o.err, o.out);
                if all.contains("Nothing to do") || all.contains("No packages marked for update") {
                    return Err(format!("everything is up to date{skipped}"));
                }
                // dnf 4 runs even its dry run only as root ("This command has to be run with
                // superuser privileges"); Fedora's dnf 5 answered a normal user in the audit
                if all.contains("has to be run with superuser privileges") {
                    return Err(format!("{rpm} works out an upgrade only as root here (run ctrlpanel with sudo)"));
                }
                let why = all.lines().find(|l| l.starts_with("Error: ") || l.starts_with("error: ") || l.contains("Cannot find a valid baseurl") || l.starts_with("Could not retrieve mirrorlist")).map(sanitize).unwrap_or_else(|| o.reason());
                return Err(match failure_hint(&all) {
                    Some(h) => format!("{rpm} couldn't work out the upgrade: {why} ({h})"),
                    None => format!("{rpm} couldn't work out the upgrade: {why}"),
                });
            }
            let n: usize = t.iter().filter(|(k, _)| matches!(k.as_str(), "upgrade" | "install" | "downgrade" | "reinstall")).map(|(_, n)| n).sum();
            p.title = format!("{} ({n} packages)", p.title);
            if !left_out.is_empty() {
                p.notes.insert(0, format!("{} repositor{} couldn't be reached and {} left out of this upgrade{}: {}. Packages > Sources turns a repository off", left_out.len(), if left_out.len() == 1 { "y" } else { "ies" }, if left_out.len() == 1 { "is" } else { "are" }, if forced { format!(" ({SKIP_UNAVAILABLE})") } else { String::new() }, left_out.join(", ")));
            }
            let at = p.notes.len().saturating_sub(2);
            p.notes.insert(at, format!("{} will {}", rpm, t.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", ")));
            if let Some(r) = t.iter().find(|(k, _)| k == "remove" || k == "downgrade") {
                p.notes.insert(at, format!("this {}s {} packages: read the list with `{rpm} --assumeno {}` first", r.0, r.1, cmd.join(" ")));
            }
        }
        _ => {
            let o = run_timeout(&["checkupdates"], std::time::Duration::from_secs(180));
            if o.code == 2 {
                return Err("everything is up to date".into());
            }
            if o.ok() {
                let n = o.out.lines().filter(|l| !l.trim().is_empty()).count();
                p.title = format!("{} ({n} packages)", p.title);
            } else {
                // checkupdates needs fakeroot, which pacman-contrib only suggests
                let why = if o.reason().contains("fakeroot") { "it needs fakeroot (pacman -S fakeroot)".to_string() } else { o.reason() };
                let at = p.notes.len().saturating_sub(2);
                p.notes.insert(at, format!("checkupdates couldn't count the updates: {why}"));
            }
        }
    }
    Ok(p)
}

/// Why apt keeps back packages no hold keeps: what installing them by name would remove, which of
/// those were installed by hand, and whether apt's 3.0 solver is in charge (Ubuntu 26.04's
/// default, APT::Solver "3.0"): it won't remove a package installed by hand to upgrade another,
/// even in a dist-upgrade, where the classic solver does.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct KeptWhy {
    pub removes: Vec<String>,
    pub manual: Vec<String>,
    pub solver3: bool,
}

/// The kept-back packages no hold explains.
fn unheld_kept(sim: &AptSim, holds: &[String]) -> Vec<String> {
    sim.kept_back.iter().filter(|k| !holds.iter().any(|h| h.split(':').next() == k.split(':').next())).cloned().collect()
}

/// A dry run of installing the kept-back packages by name: None when apt refuses that too (a
/// conflict it can't resolve).
fn kept_why(kept: &[String]) -> Option<KeptWhy> {
    let mut argv = vec!["apt-get", "-s", "-o", "Debug::NoLocking=1", "install", "--"];
    argv.extend(kept.iter().take(12).map(String::as_str).filter(|n| !n.starts_with('-')));
    let o = run_timeout(&argv, std::time::Duration::from_secs(120));
    if !o.ok() {
        return None;
    }
    let by_name = parse_apt_sim(&o.out);
    let manual = run(&["apt-mark", "showmanual"]).out.lines().map(sanitize).filter(|m| by_name.remove.contains(m)).collect();
    let solver3 = run(&["apt-config", "dump", "APT::Solver"]).out.lines().any(|l| l.trim() == "APT::Solver \"3.0\";");
    Some(KeptWhy { removes: by_name.remove, manual, solver3 })
}

/// What an apt simulation means for the person confirming: what is installed and removed, and
/// why anything stays behind (`why`: see [`KeptWhy`]).
pub fn apt_notes(sim: &AptSim, holds: &[String], kind: Kind, why: Option<&KeptWhy>) -> Vec<String> {
    let list = |v: &[String]| {
        let mut s = v.iter().take(12).cloned().collect::<Vec<_>>().join(", ");
        if v.len() > 12 {
            s.push_str(&format!(" and {} more", v.len() - 12));
        }
        s
    };
    let mut n = Vec::new();
    if kind != Kind::Security {
        n.push(format!("upgrades {} packages{}", sim.upgrade.len(), if sim.new.is_empty() { String::new() } else { format!(", installs {} new: {}", sim.new.len(), list(&sim.new.iter().map(|(a, _)| a.clone()).collect::<Vec<_>>())) }));
    }
    if !sim.remove.is_empty() {
        n.push(format!("REMOVES {} packages: {}", sim.remove.len(), list(&sim.remove)));
    }
    if !sim.phased.is_empty() {
        n.push(format!("deferred by Ubuntu's phased rollout, so they install in a few days: {}", list(&sim.phased)));
    }
    let held: Vec<String> = sim.kept_back.iter().filter(|k| holds.iter().any(|h| h.split(':').next() == k.split(':').next())).cloned().collect();
    if !holds.is_empty() {
        n.push(format!("held (Packages > Installed: h releases): {}", list(holds)));
    }
    let other: Vec<String> = sim.kept_back.iter().filter(|k| !held.contains(k)).cloned().collect();
    // installed by hand, under the 3.0 solver: not even a full upgrade removes them
    let by_hand = why.filter(|w| w.solver3 && !w.manual.is_empty()).map(|_| ", installed by hand, which apt's 3.0 solver won't remove to upgrade another package".to_string());
    let by_name = "`ctrlpanel pkg install NAME` installs one by name, after a preview of what it removes";
    if !other.is_empty() {
        n.push(if kind == Kind::Full {
            match why {
                Some(w) if !w.removes.is_empty() => format!("kept back even by a full upgrade: installing them removes {}{}; {by_name}: {}", list(&w.removes), by_hand.unwrap_or_default(), list(&other)),
                Some(_) => format!("kept back even by a full upgrade, though installing them by name works ({by_name}): {}", list(&other)),
                None => format!("kept back even by a full upgrade (a conflict apt can't resolve): {}", list(&other)),
            }
        } else if let (Some(w), Some(h)) = (why, &by_hand) {
            format!("kept back: they need {} removed{h}, not even in a full upgrade; {by_name}: {}", list(&w.removes), list(&other))
        } else {
            if holds.is_empty() {
                format!("kept back: they need a package removed or replaced; a full upgrade (D) can install them: {}", list(&other))
            } else {
                format!("kept back by a hold, or because they need a package removed (a full upgrade (D) installs those): {}", list(&other))
            }
        });
    }
    n
}

/// Wait while another package manager runs (apt-daily, unattended-upgrades, an apt in another
/// shell): `apt-get update` takes the lists lock without waiting, and fails if it is taken.
pub fn wait_for_apt(limit: std::time::Duration) -> Result<(), String> {
    let busy = || -> Option<String> {
        std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
            let pid = e.file_name().to_str()?.parse::<u32>().ok()?;
            if pid == std::process::id() {
                return None;
            }
            let comm = crate::sys::proc::text(format!("/proc/{pid}/comm")).ok()?;
            let comm = comm.trim();
            matches!(comm, "apt" | "apt-get" | "aptitude" | "dpkg" | "unattended-upgr" | "apt.systemd.dai").then(|| format!("{comm} (pid {pid})"))
        })
    };
    let until = std::time::Instant::now() + limit;
    while let Some(who) = busy() {
        if std::time::Instant::now() >= until {
            return Err(format!("{who} is still running after {} minutes: try again when it has finished", limit.as_secs() / 60));
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    Ok(())
}

/// dnf's and yum's transaction summary: (what, how many). dnf 4 and yum: "Install   4 Packages",
/// "Upgrade  18 Packages", "Remove", "Downgrade", "Reinstall"; dnf5: " Upgrading:  2 packages",
/// "Installing:", "Removing:", "Downgrading:", "Replacing:" (old versions of upgraded ones).
pub fn parse_dnf_summary(out: &str) -> Vec<(String, usize)> {
    let mut v: Vec<(String, usize)> = Vec::new();
    let mut on = false;
    for l in out.lines() {
        if l.starts_with("Transaction Summary") {
            on = true;
            continue;
        }
        if !on {
            continue;
        }
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 2 || !(w[w.len() - 1].starts_with("Package") || w[w.len() - 1].starts_with("package")) {
            continue;
        }
        let Ok(n) = w[w.len() - 2].parse::<usize>() else { continue };
        let k = match w[0].trim_end_matches(':').to_ascii_lowercase().as_str() {
            "install" | "installing" => "install",
            "upgrade" | "upgrading" => "upgrade",
            "remove" | "removing" => "remove",
            "downgrade" | "downgrading" => "downgrade",
            "reinstall" | "reinstalling" => "reinstall",
            _ => continue,
        };
        v.push((k.into(), n));
    }
    v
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
    /// install, upgrade, remove or purge (dnf: Installed, Upgrade, Erase... lower-cased).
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

/// The changes in dnf's log (see [`dnf_changes`]), with their times cut to the minute.
pub fn parse_dnf_log(text: &str) -> Vec<Change> {
    dnf_changes(text).into_iter().map(|(_, c)| c).collect()
}

/// The changes in the log of dnf 4 (dnf.rpm.log) or dnf 5 (dnf5.log), each with the log's own time stamp.
///
/// dnf 4 writes "2026-12-06T10:00:01+0000 SUBDEBUG Installed: nginx-1:1.24.0-1.el9.x86_64", with the words of
/// FILE_ACTIONS in dnf/transaction.py: Upgrade, Downgrade and Reinstall name the package that comes,
/// Upgraded, Downgraded and Reinstalled the one that goes for it, which is no change of its own.
///
/// dnf 5 writes what rpm calls back (libdnf5/rpm/transaction.cpp): `2026-12-06T10:00:01+0000 [77] INFO RPM
/// callback install start "nginx-1:1.24.0-1.fc44.x86_64" total 278884`, and `uninstall start` for one that
/// goes. Only together do they say which it was: a package of the same name that came in the same
/// transaction took the place of the one that goes, each of one (glibc is there for two architectures).
pub fn dnf_changes(text: &str) -> Vec<(&str, Change)> {
    let mut out: Vec<(&str, Change)> = Vec::new();
    // where dnf 5's current transaction begins in `out`
    let mut begun = 0;
    // name-[epoch:]version-release.arch: the name is what is left before the last two hyphens
    let change = |t: &str, action: &str, nevra: &str| {
        let mut parts = nevra.trim().rsplitn(3, '-');
        let (rel, ver, name) = (parts.next()?, parts.next()?, parts.next()?);
        let version = format!("{}-{}", ver.strip_prefix("0:").unwrap_or(ver), rel.rsplit_once('.').map_or(rel, |(r, _)| r));
        Some(Change { time: t.replacen('T', " ", 1).get(..16).unwrap_or(t).to_string(), action: action.into(), name: sanitize(name), version: sanitize(&version) })
    };
    for l in text.lines() {
        if let Some((head, rest)) = l.split_once(" RPM callback ") {
            let t = head.split(' ').next().unwrap_or("");
            let nevra = rest.split('"').nth(1).unwrap_or("");
            if rest.starts_with("transaction start") {
                begun = out.len();
            } else if rest.starts_with("install start") {
                out.extend(change(t, "installed", nevra).map(|c| (t, c)));
            } else if rest.starts_with("uninstall start")
                && let Some(old) = change(t, "removed", nevra)
            {
                match out[begun..].iter_mut().find(|(_, c)| c.name == old.name && c.action == "installed") {
                    Some((_, new)) => {
                        new.action = match by_version(&new.version, &old.version) {
                            Ordering::Less => "downgraded",
                            Ordering::Equal => "reinstalled",
                            Ordering::Greater => "upgraded",
                        }
                        .into();
                    }
                    None => out.push((t, old)),
                }
            }
        } else if let Some((head, rest)) = l.split_once(": ") {
            let mut h = head.split_whitespace();
            let (Some(t), Some(_), Some(action)) = (h.next(), h.next(), h.next()) else { continue };
            let action = action.to_ascii_lowercase();
            if matches!(action.as_str(), "installed" | "upgrade" | "downgrade" | "reinstall" | "erase" | "obsoleted") {
                out.extend(change(t, &action, rest).map(|c| (t, c)));
            }
        }
    }
    out
}

/// Which of two versions (`[epoch:]version-release`) of one rpm package is the newer, as rpm tells it
/// (rpmvercmp): digits compare as numbers and are newer than letters, and a tilde is older than the end.
fn by_version(a: &str, b: &str) -> Ordering {
    // each run of digits or letters: (what it is, how many digits, the text)
    let runs = |s: &str| {
        let mut v: Vec<(u8, usize, String)> = Vec::new();
        for c in s.chars() {
            let kind = match c {
                '~' => 0,
                c if c.is_ascii_digit() => 3,
                c if c.is_ascii_alphabetic() => 2,
                _ => 4,
            };
            match v.last_mut() {
                Some(l) if l.0 == kind && kind > 0 => l.2.push(c),
                _ => v.push((kind, 0, c.to_string())),
            }
        }
        v.retain(|r| r.0 != 4);
        for r in v.iter_mut().filter(|r| r.0 == 3) {
            r.2 = r.2.trim_start_matches('0').to_string();
            r.1 = r.2.len();
        }
        // the end
        v.push((1, 0, String::new()));
        v
    };
    let of = |s: &str| (if s.contains(':') { s.to_string() } else { format!("0:{s}") }).split([':', '-']).map(runs).collect::<Vec<_>>();
    of(a).cmp(&of(b))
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
    /// The audit takes the answer Packages had from apt, once, and never one from before a change
    /// to the packages, the lists or the sources, whether the panel made it or not.
    #[test]
    fn apts_answer_is_shared_until_something_changes() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-aptlist-{}", std::process::id())));
        let write = |p: &str, t: &str| {
            let p = root.p(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            // as dpkg and apt write: a new file renamed over the old one
            std::fs::write(p.with_extension("new"), t).unwrap();
            std::fs::rename(p.with_extension("new"), &p).unwrap();
        };
        write("/var/lib/dpkg/status", "Package: a\n");
        write("/var/lib/apt/lists/x_InRelease", "Origin: x\n");
        write("/etc/apt/sources.list.d/x.list", "deb x\n");
        let kept = Mutex::new(None);
        let ask = |code: i32, out: &str| apt_ask(&kept, &root, || Output { code, out: out.into(), err: String::new() }).out;
        let take = || apt_kept(&kept, &root).map(|o| o.out);
        assert_eq!(take(), None, "nothing asked yet");
        assert_eq!(ask(0, "one"), "one");
        assert_eq!((take().as_deref(), take()), (Some("one"), None), "taken once: the next audit asks again");
        for (what, path) in [("a package changed", "/var/lib/dpkg/status"), ("the lists were refreshed", "/var/lib/apt/lists/x_InRelease"), ("a source was edited", "/etc/apt/sources.list.d/x.list"), ("a pin was added", "/etc/apt/preferences.d/p")] {
            ask(0, "old");
            // the same length and content: it is the file that was replaced
            write(path, &std::fs::read_to_string(root.p(path)).unwrap_or_default());
            assert_eq!(take(), None, "{what}");
        }
        // changed while apt was running
        apt_ask(&kept, &root, || {
            write("/var/lib/dpkg/status", "Package: b\n");
            Output::default()
        });
        assert_eq!(take(), None);
        ask(100, "E: broken");
        assert_eq!(take(), None, "a failure is asked again");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// The repositories dnf couldn't reach (AlmaLinux 9's dnf 4, Fedora's dnf5, EL 7's yum).
    #[test]
    fn unavailable_repositories() {
        let dnf4 = "Errors during downloading metadata for repository 'broken':\n  - Curl error (6): Couldn't resolve host name\nError: Failed to download metadata for repo 'broken': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\n";
        assert_eq!(unavailable_repos(dnf4), ["broken"]);
        assert_eq!(unavailable_repos("Failed to download metadata (repomd.xml) for repository \"vendor-x\"\n"), ["vendor-x"]);
        assert_eq!(unavailable_repos("One of the configured repositories failed (Unknown),\nCannot retrieve repository metadata (repomd.xml) for repository: epel. Please verify its path and try again\n"), ["epel"]);
        assert!(unavailable_repos("Last metadata expiration check: 0:01:02 ago.\nNothing to do.\n").is_empty());
        // dnf5 (Fedora 44, skip_if_unavailable on): only its progress line names it
        let dnf5 = "Updating and loading repositories:\n>>> Curl error (56): Failure when receiving data from the peer for https://repo.example.invalid/f44/repodata/repomd.xml\n>>> Usable URL not found\n broken                                 ???% |   0.0   B/s |   0.0   B |  00m00s\n Fedora 44 - x86_64 - Updates           100% |   7.9 MiB/s |  13.6 MiB |  00m02s\nRepositories loaded.\n";
        assert_eq!(unavailable_repos(dnf5), ["broken"]);
    }

    /// apt-get update's own words (apt 2.6, Debian 12): one source unsigned, one release
    /// missing, one host unreachable, and none reachable at all.
    #[test]
    fn apt_update_source_moved_away() {
        // Plex's old address after its move (repo.plex.tv): the lists had its Release file before
        let plex = "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nHit:2 http://archive.ubuntu.com/ubuntu noble-updates InRelease\nIgn:3 https://downloads.plex.tv/repo/deb public InRelease\nErr:4 https://downloads.plex.tv/repo/deb public Release\n  404  Not Found [IP: 192.0.2.20 443]\nReading package lists...\nE: The repository 'https://downloads.plex.tv/repo/deb public Release' no longer has a Release file.\nN: Updating from such a repository can't be done securely, and is therefore disabled by default.\n";
        let u = parse_apt_update(plex);
        assert_eq!(u.refreshed, 2);
        assert_eq!(u.failed, vec![("https://downloads.plex.tv/repo/deb public".to_string(), "it no longer has a Release file at that address: moved or dropped".to_string())]);
        assert!(moved_repo(&u.failed[0].0).is_some_and(|m| m.contains("repo.plex.tv")));
        assert!(moved_repo("https://download.docker.com/linux/ubuntu noble").is_none());
    }

    #[test]
    fn apt_update_sources() {
        let unsigned = "Hit:1 https://deb.debian.org/debian bookworm InRelease\nHit:2 https://deb.debian.org/debian bookworm-updates InRelease\nHit:3 https://deb.debian.org/debian-security bookworm-security InRelease\nGet:4 https://download.docker.com/linux/debian bookworm InRelease [46.6 kB]\nErr:4 https://download.docker.com/linux/debian bookworm InRelease\n  The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 7EA0A9C3F273FCD8\nReading package lists...\nW: GPG error: https://download.docker.com/linux/debian bookworm InRelease: The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 7EA0A9C3F273FCD8\nE: The repository 'https://download.docker.com/linux/debian bookworm InRelease' is not signed.\n";
        assert_eq!(parse_apt_update(unsigned), AptRefresh { refreshed: 3, failed: vec![("https://download.docker.com/linux/debian bookworm".into(), "its signing key isn't here: NO_PUBKEY 7EA0A9C3F273FCD8".into())] });
        let missing = "Ign:1 https://deb.debian.org/debian bookworm-nonexistent InRelease\nHit:2 https://deb.debian.org/debian bookworm InRelease\nHit:3 https://deb.debian.org/debian bookworm-updates InRelease\nHit:4 https://deb.debian.org/debian-security bookworm-security InRelease\nErr:5 https://deb.debian.org/debian bookworm-nonexistent Release\n  404  Not Found [IP: 192.0.2.10 443]\nReading package lists...\nE: The repository 'https://deb.debian.org/debian bookworm-nonexistent Release' does not have a Release file.\n";
        assert_eq!(parse_apt_update(missing), AptRefresh { refreshed: 3, failed: vec![("https://deb.debian.org/debian bookworm-nonexistent".into(), "that release isn't there".into())] });
        let unreachable = "Ign:1 https://repo.example.invalid/debian bookworm InRelease\nHit:2 https://deb.debian.org/debian bookworm InRelease\nErr:1 https://repo.example.invalid/debian bookworm InRelease\n  Invalid response from proxy: HTTP/1.1 502 Bad Gateway  Content-Type: text/plain  Connection: close     [IP: 192.0.2.10 3128]\nReading package lists...\nW: Failed to fetch https://repo.example.invalid/debian/dists/bookworm/InRelease  Invalid response from proxy: HTTP/1.1 502 Bad Gateway  Content-Type: text/plain\nW: Some index files failed to download. They have been ignored, or old ones used instead.\n";
        assert_eq!(parse_apt_update(unreachable), AptRefresh { refreshed: 1, failed: vec![("https://repo.example.invalid/debian bookworm".into(), "Invalid response from proxy: HTTP/1.1 502 Bad Gateway".into())] });
        // apt 3.0.4 (Debian 13), a source without a Release file whose list isn't compressed: each form
        // it asks for first is an error, and then it has the list
        let flat = "Ign:1 http://127.0.0.1:8088 ./ InRelease\nIgn:2 http://127.0.0.1:8088 ./ Release\nErr:3 http://127.0.0.1:8088 ./ Packages\n  404  File not found [IP: 127.0.0.1 8088]\nErr:3 http://127.0.0.1:8088 ./ Packages\n  404  File not found [IP: 127.0.0.1 8088]\nGet:3 http://127.0.0.1:8088 ./ Packages [118 B]\nErr:4 https://deb.debian.org/debian trixie InRelease\n  Unable to connect to 192.0.2.10:3128:\nReading package lists...\nW: Failed to fetch https://deb.debian.org/debian/dists/trixie/InRelease  Unable to connect to 192.0.2.10:3128:\n";
        assert_eq!(parse_apt_update(flat), AptRefresh { refreshed: 1, failed: vec![("https://deb.debian.org/debian trixie".into(), "Unable to connect to 192.0.2.10:3128:".into())] });
        assert_eq!(parse_apt_update(&flat.replace("Get:3 http://127.0.0.1:8088 ./ Packages [118 B]\n", "")).refreshed, 0, "none of its forms is there");
        // nothing reachable: apt-get update still exits 0
        let none = "Ign:1 https://deb.debian.org/debian bookworm InRelease\nErr:1 https://deb.debian.org/debian bookworm InRelease\n  Could not connect to 192.0.2.10:3128 (192.0.2.10). - connect (111: Connection refused)\nErr:2 https://deb.debian.org/debian bookworm-updates InRelease\n  Unable to connect to 192.0.2.10:3128:\nReading package lists...\nW: Failed to fetch https://deb.debian.org/debian/dists/bookworm/InRelease  Could not connect to 192.0.2.10:3128 (192.0.2.10). - connect (111: Connection refused)\nW: Failed to fetch https://deb.debian.org/debian/dists/bookworm-updates/InRelease  Unable to connect to 192.0.2.10:3128:\nW: Some index files failed to download. They have been ignored, or old ones used instead.\n";
        let r = parse_apt_update(none);
        assert_eq!(r.refreshed, 0);
        assert_eq!(r.failed[0].1, "Could not connect to 192.0.2.10:3128 (192.0.2.10). - connect (111: Connection refused)");
        assert_eq!(r.failed.len(), 2);
        // all well
        assert_eq!(parse_apt_update("Hit:1 https://deb.debian.org/debian bookworm InRelease\nGet:2 https://deb.debian.org/debian-security bookworm-security InRelease [48.0 kB]\nReading package lists...\n"), AptRefresh { refreshed: 2, failed: vec![] });
    }

    use super::*;

    fn fx(n: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/packages").join(n)).unwrap()
    }

    /// apt-get -s output from the labs: Ubuntu 24.04 with a phased systemd update, Ubuntu 22.04
    /// with gcc-12-base held, Debian 13.
    #[test]
    fn apt_simulations() {
        let s = parse_apt_sim(&fx("apt-sim-phased.txt"));
        assert_eq!(s.upgrade.len(), 7);
        assert_eq!(s.phased, ["libsystemd-shared", "libsystemd0", "libudev1", "systemd", "systemd-dev", "systemd-sysv"]);
        assert!(s.kept_back.is_empty() && s.remove.is_empty() && s.new.is_empty());
        assert_eq!(s.upgrade.iter().find(|u| u.0 == "tar").map(|u| (u.1.as_str(), u.2.as_str())), Some(("1.35+dfsg-3ubuntu0.4", "1.35+dfsg-3ubuntu0.5")));
        let h = parse_apt_sim(&fx("apt-sim-held.txt"));
        assert_eq!((h.upgrade.len(), h.kept_back.clone()), (14, vec!["gcc-12-base".to_string(), "libgcc-s1".into(), "libstdc++6".into()]));
        assert_eq!(parse_apt_sim(&fx("apt-sim-trixie.txt")).upgrade.len(), 3);
        // new packages and removals, as dist-upgrade prints them
        let d = parse_apt_sim("The following packages will be REMOVED:\n  lab-old\nThe following NEW packages will be installed:\n  lab-new\nRemv lab-old [1.0]\nInst lab-new (1.0 127.0.0.1 [all])\nInst lab-pkg [1.0] (2.0 127.0.0.1 [all])\nConf lab-new (1.0 127.0.0.1 [all])\n");
        assert_eq!((d.remove, d.new, d.upgrade.len()), (vec!["lab-old".to_string()], vec![("lab-new".to_string(), "1.0".to_string())], 1));
        // the statuses shown in Updates
        let mut ups: Vec<Update> = ["gcc-12-base", "libgcc-s1", "tar"].iter().map(|n| Update { name: n.to_string(), ..Update::default() }).collect();
        mark_apt_status(&mut ups, &h, &["gcc-12-base".to_string()]);
        assert_eq!(ups.iter().map(|u| u.status.as_str()).collect::<Vec<_>>(), ["held", "kept back (a hold)", ""]);
        let notes = apt_notes(&h, &["gcc-12-base".to_string()], Kind::All, None);
        assert!(notes[0].starts_with("upgrades 14 packages") && notes.iter().any(|n| n.starts_with("held")) && notes.iter().any(|n| n.contains("libgcc-s1") && n.contains("full upgrade (D)")));
        assert!(apt_notes(&s, &[], Kind::All, None).iter().any(|n| n.contains("phased rollout") && n.contains("systemd")));
    }

    /// lab-pkg 2.0 Breaks lab-old, installed by hand: apt's 3.0 solver (Ubuntu 26.04) keeps it
    /// back even in a dist-upgrade, the classic one removes lab-old. Installing it by name works
    /// with both.
    #[test]
    fn kept_back_by_the_3_0_solver() {
        let sim = AptSim { upgrade: vec![("lab-conf".into(), "1.0".into(), "2.0".into())], kept_back: vec!["lab-pkg".into()], ..Default::default() };
        let w = KeptWhy { removes: vec!["lab-old".into()], manual: vec!["lab-old".into()], solver3: true };
        let full = apt_notes(&sim, &[], Kind::Full, Some(&w)).join("\n");
        assert!(full.contains("kept back even by a full upgrade: installing them removes lab-old, installed by hand, which apt's 3.0 solver won't remove"), "{full}");
        assert!(full.contains("ctrlpanel pkg install NAME") && full.ends_with(": lab-pkg"), "{full}");
        let all = apt_notes(&sim, &[], Kind::All, Some(&w)).join("\n");
        assert!(all.contains("kept back: they need lab-old removed, installed by hand") && all.contains("not even in a full upgrade"), "{all}");
        // the classic solver: an upgrade's note sends to the full upgrade, as before
        let classic = KeptWhy { solver3: false, ..w.clone() };
        assert!(apt_notes(&sim, &[], Kind::All, Some(&classic)).join("\n").contains("a full upgrade (D) can install them: lab-pkg"));
        // by name works without removing anything; and a conflict apt can't resolve
        assert!(apt_notes(&sim, &[], Kind::Full, Some(&KeptWhy::default())).join("\n").contains("though installing them by name works"));
        assert!(apt_notes(&sim, &[], Kind::Full, None).join("\n").contains("a conflict apt can't resolve): lab-pkg"));
        // older apt: phasing shows in the candidate's record
        assert_eq!(parse_phased("Package: lab-phase\nVersion: 2.0\nPhased-Update-Percentage: 0\n\nPackage: tar\nVersion: 1\n\nPackage: x\nPhased-Update-Percentage: 100\n"), ["lab-phase"]);
    }

    /// dnf 4 (AlmaLinux 8) and dnf5 (Fedora 44) transaction summaries from --assumeno.
    #[test]
    fn dnf_summaries() {
        assert_eq!(parse_dnf_summary(&fx("dnf4-assumeno-upgrade.txt")), [("install".to_string(), 4), ("upgrade".into(), 18)]);
        assert_eq!(parse_dnf_summary(&fx("dnf5-assumeno-upgrade.txt")), [("upgrade".to_string(), 2)]);
        assert_eq!(parse_dnf_summary("Transaction Summary\n====\nRemove  1 Package\nDowngrade  2 Packages\n"), [("remove".to_string(), 1), ("downgrade".into(), 2)]);
        assert!(parse_dnf_summary("Nothing to do.\n").is_empty());
    }

    /// The failure a server hit (an upgrade from stale lists), and the other common ones.
    #[test]
    fn failure_hints() {
        let field = "E: Failed to fetch http://security.ubuntu.com/ubuntu/pool/main/j/jq/libjq1_1.6-2.1ubuntu3.2_amd64.deb  404  Not Found [IP: 185.125.190.83 80]";
        assert!(failure_hint(field).is_some_and(|h| h.contains("out of date")));
        assert!(failure_hint("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 812 (unattended-upgr)").is_some_and(|h| h.contains("unattended-upgrades")));
        assert!(failure_hint("E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.").is_some_and(|h| h.contains("pkg repair")));
        assert!(failure_hint("Could not retrieve mirrorlist http://mirrorlist.centos.org/?release=7&arch=x86_64&repo=os error was\n14: curl#6 - \"Could not resolve host: mirrorlist.centos.org; Unknown error\"").is_some_and(|h| h.contains("vault")), "end of life before DNS");
        assert!(failure_hint("error: failed retrieving file 'glibc-2.40-1-x86_64.pkg.tar.zst' from mirror : The requested URL returned error: 404").is_some_and(|h| h.contains("mirror")));
        assert!(failure_hint("E: Unable to locate package nope").is_none());
    }

    /// Every upgrade starts from fresh metadata; a full upgrade is dist-upgrade or distro-sync.
    #[test]
    fn upgrade_commands() {
        let deb = upgrade_steps(Family::Debian, Kind::All).unwrap();
        assert_eq!(deb[0], ["apt-get", "update"]);
        assert!(deb[1].ends_with(&["--with-new-pkgs".to_string(), "upgrade".into()]) && deb[1].contains(&"Dpkg::Options::=--force-confdef".to_string()) && deb[1].contains(&"DPkg::Lock::Timeout=300".to_string()));
        assert_eq!(upgrade_steps(Family::Debian, Kind::Full).unwrap()[1].last().map(String::as_str), Some("dist-upgrade"));
        if rpm_manager() == "dnf" {
            assert_eq!(upgrade_steps(Family::Rhel, Kind::All).unwrap(), [["dnf", "-y", "--refresh", "upgrade"]]);
            assert_eq!(upgrade_steps(Family::Rhel, Kind::Full).unwrap()[0].last().map(String::as_str), Some("distro-sync"));
        }
        let arch = upgrade_steps(Family::Arch, Kind::All).unwrap();
        assert!(arch[0].contains(&"archlinux-keyring".to_string()) && arch[1] == ["pacman", "-Su", "--noconfirm"]);
        assert!(upgrade_steps(Family::Arch, Kind::Security).is_none());
        assert!(upgrade_plan(Family::Arch, Kind::Security, None).unwrap_err().contains("full upgrades only"));
        assert!(nothing_to_do("everything is up to date") && !nothing_to_do("apt-get -s upgrade: E: x"));
    }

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
        let v = parse_installed(Family::Debian, "ii \tbash\t5.2\nrc \told\t1.0\nii \tlibc6:amd64\t2.39\nhi \ttelnetd\t0.17\niU \thalf\t1\nhc \tgone\t1\n");
        let want = [("bash", "5.2"), ("libc6:amd64", "2.39"), ("telnetd", "0.17")];
        assert_eq!(v, want.map(|(n, w)| (n.to_string(), w.to_string())), "one on hold is installed; one removed or half unpacked isn't");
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
        // an upgrade as AlmaLinux 9 logs it: what goes for the new package is no change of its own
        let r = parse_dnf_log("2026-12-23T18:24:58+0000 SUBDEBUG Upgrade: gnupg2-2.3.3-6.el9_9.x86_64\n2026-12-23T18:25:00+0000 SUBDEBUG Upgraded: gnupg2-2.3.3-5.el9_7.x86_64\n2026-12-23T18:26:00+0000 SUBDEBUG Downgrade: openssl-1:3.0.7-27.el9.x86_64\n2026-12-23T18:26:01+0000 SUBDEBUG Downgraded: openssl-1:3.0.7-28.el9_4.x86_64\n2026-12-23T18:27:00+0000 SUBDEBUG Reinstall: bash-5.1.8-9.el9.x86_64\n2026-12-23T18:27:01+0000 SUBDEBUG Reinstalled: bash-5.1.8-9.el9.x86_64\n");
        let v: Vec<String> = r.iter().map(|c| format!("{} {} {}", c.action, c.name, c.version)).collect();
        assert_eq!(v, ["upgrade gnupg2 2.3.3-6.el9_9", "downgrade openssl 1:3.0.7-27.el9", "reinstall bash 5.1.8-9.el9"]);
        // dnf 5 on Fedora 44: what goes counts only where nothing of its name came in the same transaction
        let start = "2026-12-23T05:48:09+0000 [77] INFO RPM callback transaction start, total 3\n";
        let up = "2026-12-23T05:48:10+0000 [77] INFO RPM callback install start \"libgcc-0:16.2.1-3.fc44.x86_64\" total 278884\n2026-12-23T05:48:10+0000 [77] INFO RPM callback install stop \"libgcc-0:16.2.1-3.fc44.x86_64\" amount 278884 total 278884\n2026-12-23T05:48:11+0000 [77] INFO RPM callback uninstall start \"libgcc-0:16.2.1-2.fc44.x86_64\" total 3\n2026-12-23T05:48:18+0000 [77] INFO RPM callback uninstall start \"systemd-standalone-tmpfiles-0:259.10-1.fc44.x86_64\" total 3\n";
        let down = "2026-12-24T05:48:10+0000 [80] INFO RPM callback install start \"nginx-2:1.9-1.fc44.x86_64\" total 1\n2026-12-24T05:48:11+0000 [80] INFO RPM callback uninstall start \"nginx-2:1.10-1.fc44.x86_64\" total 1\n";
        let gone = "2026-12-24T05:49:11+0000 [81] INFO RPM callback uninstall start \"nginx-2:1.9-1.fc44.x86_64\" total 1\n";
        let v: Vec<String> = parse_dnf_log(&format!("{start}{up}{start}{down}{start}{gone}")).iter().map(|c| format!("{} {} {}", c.action, c.name, c.version)).collect();
        assert_eq!(v, ["upgraded libgcc 16.2.1-3.fc44", "removed systemd-standalone-tmpfiles 259.10-1.fc44", "downgraded nginx 2:1.9-1.fc44", "removed nginx 2:1.9-1.fc44"]);
        for (a, b) in [("1.10-1", "1.9-9"), ("1.0-1", "1.0~rc1-1"), ("1.0.1-1", "1.0-5"), ("1:0.1-1", "9.9-1"), ("5.1.8-9.el9", "5.1.8-6.el9_1"), ("1.0a-1", "1.0-1"), ("1.01-2", "1.1-1")] {
            assert!(by_version(a, b).is_gt() && by_version(b, a).is_lt() && by_version(a, a).is_eq(), "{a} {b}");
        }
        for t in ["RPM callback ", " RPM callback install start", " RPM callback uninstall start \"\"", "a b install: ", "x: y", "t l Installed: a-b"] {
            assert!(parse_dnf_log(t).is_empty(), "{t}");
        }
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
