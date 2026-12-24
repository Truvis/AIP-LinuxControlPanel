// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The repositories each distribution ships, on by default or not, with what each is for, and
//! the third-party ones people commonly add, so they can be turned on and off (or added and
//! removed) by name rather than by editing files. Each entry cites where its facts come from.

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::sys::repos::{self, Repo};
use crate::sys::repovendor as v;

/// The release, from /etc/os-release.
#[derive(Clone, Debug)]
pub struct Env {
    /// ID ("debian", "ubuntu", "almalinux").
    pub id: String,
    /// ID_LIKE's words.
    pub like: Vec<String>,
    /// VERSION_ID ("24.04", "9.4"; empty on rolling releases).
    pub version: String,
    /// Its major number ("9").
    pub major: String,
    /// VERSION_CODENAME, or UBUNTU_CODENAME on Ubuntu's derivatives (Mint, Pop!_OS).
    pub codename: String,
    /// The family.
    pub family: Family,
    /// The architecture as the package manager names it: dpkg's (amd64, arm64) on Debian and
    /// Ubuntu, the kernel's (x86_64, aarch64) elsewhere.
    pub arch: String,
    /// The release series chosen for an entry that has several (MariaDB 11.4, Kubernetes 1.36);
    /// empty for its default.
    pub series: String,
}

/// This system's release, read through `ctx`.
pub fn env(ctx: &Ctx) -> Env {
    let text = ctx.file("/etc/os-release").or_else(|| ctx.file("/usr/lib/os-release")).unwrap_or_default();
    // these go into repository files written as root: only the characters such names use, so a
    // value can't carry a second line (a field like `Trusted: yes`) into one
    let clean = |v: &str| v.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect::<String>();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).map(|v| clean(v.trim().trim_matches('"'))).unwrap_or_default();
    let like: Vec<String> = text.lines().find_map(|l| l.strip_prefix("ID_LIKE=")).unwrap_or("").trim_matches('"').split_whitespace().map(clean).collect();
    let ubuntu_like = like.iter().any(|l| l == "ubuntu");
    let codename = if ubuntu_like && !get("UBUNTU_CODENAME").is_empty() { get("UBUNTU_CODENAME") } else { get("VERSION_CODENAME") };
    let arch = clean(if ctx.family == Family::Debian { ctx.cmd(&["dpkg", "--print-architecture"]).out.trim().to_string() } else { ctx.cmd(&["uname", "-m"]).out.trim().to_string() }.as_str());
    Env { id: get("ID"), version: get("VERSION_ID"), major: get("VERSION_ID").split('.').next().unwrap_or("").to_string(), codename, family: ctx.family, like, arch, series: String::new() }
}

/// Where a catalog entry comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The distribution's own, on after a default install.
    Default,
    /// The distribution's own, off (or not set up) by default.
    Optional,
    /// Someone else's.
    ThirdParty,
}

/// How an entry is turned on and off.
#[derive(Clone, Copy, Debug)]
pub enum Ctl {
    /// A component of the apt archive, in every archive entry.
    AptComponent(&'static str),
    /// A pocket of the apt archive (`<codename>-<suffix>`): next to the release's own suite, or
    /// in an entry of its own at `uri` (Debian's security archive).
    AptPocket { suffix: &'static str, uri: Option<&'static str> },
    /// Source packages (deb-src) for the apt archive's entries.
    AptSource,
    /// A repository id in /etc/yum.repos.d.
    Dnf(&'static str),
    /// A RHEL repository id, which subscription-manager manages ({m}: the major version,
    /// {arch}: the architecture).
    SubMan(&'static str),
    /// A section of /etc/pacman.conf: the Include line it gets when added, the sections it must
    /// be above, and the sections that must be on with it.
    Pacman { section: &'static str, include: &'static str, before: &'static [&'static str], needs: &'static [&'static str] },
    /// Shown, not changed by ctrlpanel (the reason is in `warn`).
    Info,
    /// An end-of-life CentOS (7, Stream 8) pointed at vault.centos.org, where its mirrors'
    /// content moved: the dead mirrorlist lines are commented out and a baseurl on the vault
    /// put in their place, each changed line keeping the original in a comment above it.
    Vault,
    /// A third-party repository.
    Third(&'static Third),
}

/// A third-party repository and how it is set up.
#[derive(Debug)]
pub struct Third {
    /// What every entry of it has in its URL, to recognise it however it was set up: text, `*`
    /// for any run of characters, `|` between alternatives ("packages.microsoft.com/*/prod").
    pub base: &'static str,
    /// Catalog entries turned on first, which it needs (EPEL needs CRB).
    pub first: &'static [&'static str],
    /// Catalog entries it can't be on with (two vendors' builds of the same packages).
    pub instead: &'static [&'static str],
    /// How it is added.
    pub how: How,
}

/// A third-party repository with nothing it can't be on with.
const fn third(base: &'static str, first: &'static [&'static str], how: How) -> Third {
    Third { base, first, instead: &[], how }
}

/// Whether `uri` matches a `Third::base` pattern.
pub fn base_match(uri: &str, pattern: &str) -> bool {
    pattern.split('|').any(|alt| {
        let mut rest = uri;
        alt.split('*').all(|part| match rest.find(part) {
            Some(i) => {
                rest = &rest[i + part.len()..];
                true
            }
            None => false,
        })
    })
}

/// How a third-party repository is added.
#[derive(Debug)]
pub enum How {
    /// A package in the distribution's own signed repositories that sets it up (epel-release on
    /// AlmaLinux and Rocky).
    Package { pkg: &'static str },
    /// The vendor's keys, fetched when the change is previewed and refused unless every primary
    /// key in them is one of `fingerprints`, then its repository files. `published`: the vendor
    /// publishes those fingerprints (at the entry's source); otherwise ctrlpanel recorded them from
    /// the key the vendor's own site served over HTTPS, checked to sign the repository's
    /// metadata, which is what the vendor's instructions trust anyway, and the pin keeps a later
    /// substitution out. `setup` gives the keys and files for a release, or None where the vendor
    /// doesn't support it.
    Keyed { fingerprints: &'static [&'static str], published: bool, setup: fn(&Env) -> Option<Setup> },
}

/// What a keyed third-party repository writes on one release.
#[derive(Default)]
pub struct Setup {
    /// Each key: where it is downloaded from, and the file it is written to.
    pub keys: Vec<(String, &'static str)>,
    /// The repository files (path, content); the first is how ctrlpanel knows it set it up.
    /// apt pinning files (/etc/apt/preferences.d) the vendor's instructions add go here too.
    pub files: Vec<(&'static str, String)>,
    /// dnf modules turned off first on RHEL 8's family, whose module streams would otherwise
    /// hide the vendor's packages of the same name (`dnf module disable`; reset on removal).
    pub modules: Vec<&'static str>,
}

/// One repository the catalog knows.
#[derive(Debug)]
pub struct Known {
    /// Its id for the command line ("contrib", "crb", "multilib", "docker").
    pub id: &'static str,
    /// Its name.
    pub name: &'static str,
    /// The os-release IDs it is for ("ubuntu" also covers ID_LIKE=ubuntu).
    pub distros: &'static [&'static str],
    /// Its origin.
    pub origin: Origin,
    /// Major versions where it is on by default though `origin` says optional (CRB on AlmaLinux 10).
    pub default_in: &'static [&'static str],
    /// The system needs it: it can be turned back on, not off.
    pub required: bool,
    /// Whether it is for this release at all (PowerTools: AlmaLinux and Rocky 8 only).
    pub only: fn(&Env) -> bool,
    /// The release series one can choose, the default first (MariaDB's 11.8, 11.4...); empty
    /// where the repository has one. Every one is signed with the same key.
    pub series: &'static [&'static str],
    /// What it holds, in a sentence.
    pub about: &'static str,
    /// What to know before turning it on (or why ctrlpanel doesn't); empty when nothing.
    pub warn: &'static str,
    /// How it is turned on and off.
    pub ctl: Ctl,
    /// Where these facts come from.
    pub source: &'static str,
}

/// An entry's state here.
#[derive(Clone, Debug, PartialEq)]
pub enum State {
    /// On.
    On,
    /// Off, or not set up: it can be turned on.
    Off,
    /// In some entries and not others (a component), with which.
    Partly(String),
    /// It can't be turned on here, and why.
    Unavailable(String),
    /// Shown only.
    Shown,
}

impl State {
    /// The word the list shows.
    pub fn word(&self) -> &'static str {
        match self {
            State::On => "on",
            State::Off => "off",
            State::Partly(_) => "partly",
            State::Unavailable(_) => "n/a",
            State::Shown => "info",
        }
    }
}

impl Known {
    /// Its origin on this release.
    pub fn origin_on(&self, e: &Env) -> Origin {
        if self.origin == Origin::Optional && self.default_in.contains(&e.major.as_str()) { Origin::Default } else { self.origin }
    }
}

/// Whether entry `k` is for this release.
pub fn applies(k: &Known, e: &Env) -> bool {
    (k.distros.contains(&e.id.as_str()) || (k.distros.contains(&"ubuntu") && e.like.iter().any(|l| l == "ubuntu"))) && (k.only)(e)
}

/// Every release.
fn always(_: &Env) -> bool {
    true
}

/// Releases of major version 8 (PowerTools is CRB's name there).
fn el8(e: &Env) -> bool {
    e.major == "8"
}

/// Releases after 8.
fn after_el8(e: &Env) -> bool {
    e.major != "8"
}

/// Release 7 (CentOS 7).
fn el7(e: &Env) -> bool {
    e.major == "7"
}

/// Releases 9 and later.
fn el9_up(e: &Env) -> bool {
    e.major.parse::<u32>().is_ok_and(|m| m >= 9)
}

/// Releases 8 and later (EPEL and the vendors' el8+ trees).
fn el8_up(e: &Env) -> bool {
    e.major.parse::<u32>().is_ok_and(|m| m >= 8)
}

/// Release 9 only (EPEL Next: there is none for 10).
fn el9(e: &Env) -> bool {
    e.major == "9"
}

/// The end-of-life CentOS releases: 7 and Stream 8.
fn centos_eol(e: &Env) -> bool {
    e.id == "centos" && matches!(e.major.as_str(), "7" | "8")
}

/// Where the content of CentOS 7 and CentOS Stream 8 went when they reached their end of life:
/// vault.centos.org keeps the last tree (7.9.2009, 8-stream; each path checked to answer).
pub fn vault_base(major: &str) -> Option<&'static str> {
    match major {
        "7" => Some("https://vault.centos.org/7.9.2009/"),
        "8" => Some("https://vault.centos.org/8-stream/"),
        _ => None,
    }
}

/// The marker above a line the vault change replaced, holding the original.
const WAS: &str = "#ctrlpanel-was: ";

/// A CentOS 7 or Stream 8 .repo file pointed at the vault: a mirrorlist on mirrorlist.centos.org
/// is commented out, a baseurl (or the commented one the file offers) on mirror.centos.org is
/// moved to the vault, and a section with only a mirrorlist gets the vault path its `repo=`
/// names. Each changed or added line follows a `#ctrlpanel-was:` line with what was there, so
/// `unvault` puts the file back. Returns the text and how many sections changed.
pub fn vault_rewrite(text: &str, major: &str) -> (String, usize) {
    let Some(vault) = vault_base(major) else { return (text.to_string(), 0) };
    let mirror = |u: &str| -> Option<String> {
        let rest = u.strip_prefix("http://mirror.centos.org/").or_else(|| u.strip_prefix("https://mirror.centos.org/"))?;
        // 7: centos/$releasever/os/$basearch/; 8: $contentdir/$stream/BaseOS/$basearch/os/; any
        // other tree (CentOS 7's kernels in altarch/7/kernel/) keeps its path on the vault
        match rest.strip_prefix("centos/$releasever/").or_else(|| rest.strip_prefix("$contentdir/$stream/")).or_else(|| rest.strip_prefix("centos/$stream/")) {
            Some(r) => Some(format!("{vault}{r}")),
            None => Some(format!("https://vault.centos.org/{rest}")),
        }
    };
    // the vault path a mirrorlist's repo= stands for, when the section has no baseurl to move
    let from_list = |u: &str| -> Option<String> {
        let repo = u.split(['?', '&']).find_map(|p| p.strip_prefix("repo="))?;
        Some(match (major, repo) {
            ("7", r) => format!("{vault}{r}/$basearch/"),
            ("8", "extras-extras-common") => format!("{vault}extras/$basearch/extras-common/"),
            ("8", r) => format!("{vault}{r}/$basearch/os/"),
            _ => return None,
        })
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut changed = 0;
    let mut i = 0;
    while i < lines.len() {
        // a section: its lines up to the next header
        let start = i;
        i += 1;
        while i < lines.len() && !lines[i].trim_start().starts_with('[') {
            i += 1;
        }
        let sec = &lines[start..i];
        let list = sec.iter().find_map(|l| l.trim().strip_prefix("mirrorlist=").filter(|u| u.contains("mirrorlist.centos.org")));
        let has_base = sec.iter().any(|l| mirror(l.trim().trim_start_matches('#').trim_start().strip_prefix("baseurl=").unwrap_or("")).is_some());
        let mut touched = false;
        for l in sec {
            let t = l.trim();
            if list.is_some() && t.strip_prefix("mirrorlist=").is_some_and(|u| u.contains("mirrorlist.centos.org")) {
                out.push(format!("{WAS}{l}"));
                if !has_base {
                    // the vault path in the mirrorlist's place
                    if let Some(u) = list.and_then(from_list) {
                        out.push(format!("baseurl={u}"));
                    }
                } else {
                    out.push(String::new());
                }
                touched = true;
                continue;
            }
            if let Some(u) = t.trim_start_matches('#').trim_start().strip_prefix("baseurl=").and_then(mirror) {
                out.push(format!("{WAS}{l}"));
                out.push(format!("baseurl={u}"));
                touched = true;
                continue;
            }
            out.push(l.to_string());
        }
        if touched {
            changed += 1;
        }
    }
    // a blank line stood in for a commented mirrorlist: take those out again
    let mut text: String = out.iter().fold(String::new(), |mut acc, l| {
        if !(l.is_empty() && acc.lines().last().is_some_and(|p| p.starts_with(WAS) && p.contains("mirrorlist="))) {
            acc.push_str(l);
            acc.push('\n');
        }
        acc
    });
    if !text.ends_with('\n') {
        text.push('\n');
    }
    (text, changed)
}

/// A file `vault_rewrite` changed, put back: each `#ctrlpanel-was:` line's original returns in
/// place of the line after it (the mirrorlist lines had none after them).
pub fn unvault(text: &str) -> (String, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<&str> = Vec::new();
    let mut n = 0;
    let mut i = 0;
    while i < lines.len() {
        if let Some(orig) = lines[i].strip_prefix(WAS) {
            out.push(orig);
            n += 1;
            // the line it stood for: a baseurl we wrote (a mirrorlist had none)
            if lines.get(i + 1).is_some_and(|l| l.starts_with("baseurl=https://vault.centos.org/")) {
                i += 1;
            }
        } else {
            out.push(lines[i]);
        }
        i += 1;
    }
    (out.join("\n") + "\n", n)
}

/// The .repo files the vault change concerns: those that point at CentOS's mirrors or, once
/// changed, at the vault.
fn vault_files(ctx: &Ctx) -> Vec<(String, String)> {
    let mut names: Vec<String> = ctx.list("/etc/yum.repos.d").into_iter().filter(|n| n.ends_with(".repo")).collect();
    names.sort();
    names
        .into_iter()
        .map(|n| format!("/etc/yum.repos.d/{n}"))
        .filter_map(|p| ctx.file(&p).map(|t| (p, t)))
        .filter(|(_, t)| t.contains("mirrorlist.centos.org") || t.contains("mirror.centos.org") || t.contains(WAS))
        .collect()
}

/// The apt entries the package manager reads, with whether each file is deb822.
fn apt_files(ctx: &Ctx) -> Vec<(String, String, bool)> {
    let mut v = Vec::new();
    if let Some(t) = ctx.file("/etc/apt/sources.list") {
        v.push(("/etc/apt/sources.list".to_string(), t, false));
    }
    let mut names = ctx.list("/etc/apt/sources.list.d");
    names.sort();
    for n in names {
        let path = format!("/etc/apt/sources.list.d/{n}");
        let deb822 = n.ends_with(".sources");
        if (deb822 || n.ends_with(".list"))
            && let Some(t) = ctx.file(&path)
        {
            v.push((path, t, deb822));
        }
    }
    v
}

/// Every apt entry, parsed.
fn apt_entries(ctx: &Ctx) -> Vec<Repo> {
    apt_files(ctx).into_iter().flat_map(|(f, t, d)| if d { repos::parse_deb822(&f, &t) } else { repos::parse_list(&f, &t) }).collect()
}

/// Whether a parsed entry is the archive of release `codename` (not one of `foreign`).
fn is_archive(r: &Repo, codename: &str, foreign: &[String]) -> bool {
    let sv: Vec<&str> = r.suites.split_whitespace().collect();
    let cv: Vec<&str> = r.components.split_whitespace().collect();
    r.kind.split_whitespace().any(|k| k == "deb") && r.uri.split_whitespace().any(|u| archive_in(u, &sv, &cv, codename, foreign))
}

/// `apt_archive`, for a URI that isn't one of `foreign`.
fn archive_in(uri: &str, suites: &[&str], comps: &[&str], codename: &str, foreign: &[String]) -> bool {
    apt_archive(uri, suites, comps, codename) && !foreign.iter().any(|f| f == uri.trim_end_matches('/'))
}

/// The keyrings the distributions' own archives are signed with (Signed-By of debian.sources and
/// ubuntu.sources, and their ports and cloud images).
const ARCHIVE_KEYRINGS: [&str; 5] = ["/usr/share/keyrings/debian-archive-", "/usr/share/keyrings/debian-ports-archive-", "/usr/share/keyrings/ubuntu-archive-", "/usr/share/keyrings/ubuntu-keyring", "/usr/share/keyrings/ubuntu-cloudimage-"];

/// The URIs of apt entries that aren't the distribution's archive, however their address looks
/// (a vendor's https://pkgs.tailscale.com/stable/ubuntu noble main has the archive's shape): those
/// whose Signed-By names a keyring that isn't the distribution's, and those whose signed index,
/// as apt keeps it, has an Origin other than Debian or Ubuntu.
pub fn foreign_uris(ctx: &Ctx) -> Vec<String> {
    use std::io::Read;
    let origin = |path: &str| -> Option<String> {
        let mut head = vec![0u8; 4096];
        let n = std::fs::File::open(ctx.root.p(path)).ok()?.read(&mut head).ok()?;
        String::from_utf8_lossy(&head[..n]).lines().find_map(|l| l.strip_prefix("Origin:")).map(|o| o.trim().to_string())
    };
    let mut out: Vec<String> = Vec::new();
    for r in apt_entries(ctx) {
        let other_key = r.key.split([' ', ',']).any(|t| t.starts_with('/') && !ARCHIVE_KEYRINGS.iter().any(|k| t.starts_with(k)));
        for u in r.uri.split_whitespace() {
            let other_origin = r.suites.split_whitespace().any(|su| {
                let b = apt_list_base(u, su);
                // or the one apt refused, in partial/ (apt 3 no longer reads /etc/apt/trusted.gpg)
                let p = b.replacen("/var/lib/apt/lists/", "/var/lib/apt/lists/partial/", 1);
                [format!("{b}_InRelease"), format!("{b}_Release"), format!("{p}_InRelease"), format!("{p}_Release")].iter().find_map(|f| origin(f)).is_some_and(|o| o != "Debian" && o != "Ubuntu")
            });
            let u = u.trim_end_matches('/').to_string();
            if (other_key || other_origin) && !out.contains(&u) {
                out.push(u);
            }
        }
    }
    out
}

/// Where apt keeps the signed index of a repository it has read: /var/lib/apt/lists/ and the URI
/// without its scheme or credentials, then dists/SUITE (a flat repository's suite is a path),
/// each character apt quotes written %xx, '/' as '_' (apt's URItoFileName). Append "_InRelease",
/// or "_Release" and "_Release.gpg". apt keeps one it refused in lists/partial/.
pub fn apt_list_base(uri: &str, suite: &str) -> String {
    let u = uri.split_once("://").map_or(uri, |x| x.1);
    let (auth, path) = u.split_once('/').map_or((u, ""), |(a, p)| (a, p));
    let auth = auth.rsplit_once('@').map_or(auth, |x| x.1);
    let base = format!("{auth}/{path}");
    let base = base.trim_end_matches('/');
    let full = if suite.ends_with('/') {
        let s = suite.trim_matches('/');
        if s.is_empty() { base.to_string() } else { format!("{base}/{s}") }
    } else {
        format!("{base}/dists/{suite}")
    };
    let mut q = String::new();
    for b in full.bytes() {
        if b <= b' ' || b >= 0x7f || b"\\|{}[]<>\"^~_=!@#$%^&*".contains(&b) {
            q.push_str(&format!("%{b:02x}"));
        } else {
            q.push(if b == b'/' { '_' } else { char::from(b) });
        }
    }
    format!("/var/lib/apt/lists/{q}")
}

/// The dnf repositories, with dnf5's overrides (/etc/dnf/repos.override.d, written by
/// `dnf config-manager setopt`) applied over the .repo files they override.
fn dnf_repos(ctx: &Ctx) -> Vec<Repo> {
    let read = |dir: &str| -> Vec<Repo> {
        let mut names = ctx.list(dir);
        names.sort();
        names.into_iter().filter(|n| n.ends_with(".repo")).flat_map(|n| {
            let path = format!("{dir}/{n}");
            repos::parse_repo(&path, &ctx.file(&path).unwrap_or_default())
        }).collect()
    };
    let mut base = read("/etc/yum.repos.d");
    let mut overrides = read("/usr/share/dnf5/repos.override.d");
    overrides.extend(read("/etc/dnf/repos.override.d"));
    for o in overrides {
        // an override section names only what it sets; read whether it sets enabled
        let text = ctx.file(&o.file).unwrap_or_default();
        if override_sets_enabled(&text, &o.at) {
            for b in base.iter_mut().filter(|b| b.at == o.at) {
                b.enabled = o.enabled;
                b.file = o.file.clone();
            }
        }
    }
    base
}

/// Whether section `id` of an override file sets `enabled`.
fn override_sets_enabled(text: &str, id: &str) -> bool {
    let mut sec = String::new();
    for l in text.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            sec = s.to_string();
        } else if sec == id && l.split_once('=').is_some_and(|(k, _)| k.trim() == "enabled") {
            return true;
        }
    }
    false
}

/// The state of entry `k` here.
pub fn state(ctx: &Ctx, e: &Env, k: &Known) -> State {
    match k.ctl {
        Ctl::Info => State::Shown,
        Ctl::Vault => {
            let files = vault_files(ctx);
            if files.is_empty() {
                State::Unavailable("no CentOS .repo file points at mirror.centos.org or the vault".into())
            } else if files.iter().all(|(_, t)| !t.lines().any(|l| l.trim_start().starts_with("mirrorlist=") && l.contains("mirrorlist.centos.org"))) && files.iter().any(|(_, t)| t.contains(WAS)) {
                State::On
            } else {
                State::Off
            }
        }
        Ctl::AptComponent(c) => {
            // by suite: on for a suite when any of its entries has it (a component can have a line of its own)
            let foreign = foreign_uris(ctx);
            let arch: Vec<Repo> = apt_entries(ctx).into_iter().filter(|r| r.enabled && is_archive(r, &e.codename, &foreign)).collect();
            let mut suites: Vec<(String, bool)> = Vec::new();
            for r in &arch {
                let has = r.components.split_whitespace().any(|x| x == c);
                for s in r.suites.split_whitespace() {
                    match suites.iter_mut().find(|(x, _)| x == s) {
                        Some(x) => x.1 |= has,
                        None => suites.push((s.to_string(), has)),
                    }
                }
            }
            let with: Vec<&str> = suites.iter().filter(|x| x.1).map(|x| x.0.as_str()).collect();
            match (with.len(), suites.len()) {
                (_, 0) => State::Unavailable("no entry for the distribution's archive in the apt sources".into()),
                (0, _) => State::Off,
                (w, n) if w == n => State::On,
                _ => State::Partly(format!("only in {}", with.join(", "))),
            }
        }
        Ctl::AptSource => {
            let all = apt_entries(ctx);
            let foreign = foreign_uris(ctx);
            if !all.iter().any(|r| r.enabled && is_archive(r, &e.codename, &foreign)) {
                return State::Unavailable("no entry for the distribution's archive in the apt sources".into());
            }
            let src = |r: &Repo| r.enabled && r.kind.split_whitespace().any(|k| k == "deb-src") && r.uri.split_whitespace().any(|u| archive_in(u, &r.suites.split_whitespace().collect::<Vec<_>>(), &r.components.split_whitespace().collect::<Vec<_>>(), &e.codename, &foreign));
            if all.iter().any(src) { State::On } else { State::Off }
        }
        Ctl::AptPocket { suffix, .. } => {
            let suite = format!("{}-{suffix}", e.codename);
            let foreign = foreign_uris(ctx);
            if apt_entries(ctx).iter().any(|r| r.enabled && is_archive(r, &e.codename, &foreign) && r.suites.split_whitespace().any(|s| s == suite)) { State::On } else { State::Off }
        }
        Ctl::Dnf(id) => match dnf_repos(ctx).into_iter().find(|r| r.at == id) {
            Some(r) if r.enabled => State::On,
            Some(_) => State::Off,
            None => State::Unavailable("its .repo file isn't installed here".into()),
        },
        Ctl::SubMan(t) => match dnf_repos(ctx).into_iter().find(|r| r.at == subman_id(t, e)) {
            Some(r) if r.enabled => State::On,
            Some(_) => State::Off,
            None => State::Unavailable("not in this system's subscription (subscription-manager repos --list)".into()),
        },
        Ctl::Pacman { section, .. } => match ctx.file("/etc/pacman.conf").and_then(|t| pacman_state(&t, section)) {
            Some(true) => State::On,
            _ => State::Off,
        },
        Ctl::Third(t) => {
            let here = match e.family {
                Family::Rhel => dnf_repos(ctx).iter().any(|r| r.enabled && base_match(&r.uri, t.base)),
                Family::Arch => ctx.file("/etc/pacman.conf").is_some_and(|c| c.lines().any(|l| !l.trim_start().starts_with('#') && base_match(l, t.base))),
                _ => apt_entries(ctx).iter().any(|r| r.enabled && base_match(&r.uri, t.base)),
            };
            let pkg = matches!(t.how, How::Package { pkg } if ctx.installed().contains(pkg));
            if here || pkg {
                State::On
            } else if let How::Keyed { setup, .. } = t.how
                && (if k.series.is_empty() { setup(e).is_none() } else { series_offered(e, k).is_empty() })
            {
                State::Unavailable(format!("not offered for {} {}", e.id, if e.codename.is_empty() { &e.major } else { &e.codename }))
            } else {
                State::Off
            }
        }
    }
}

/// A subscription-manager repository id for this release.
fn subman_id(t: &str, e: &Env) -> String {
    t.replace("{m}", &e.major).replace("{arch}", &e.arch)
}

/// The catalog entries for this release, with their states and their origin here.
pub fn catalog(ctx: &Ctx) -> Vec<(&'static Known, State, Origin)> {
    let e = env(ctx);
    KNOWN.iter().filter(|k| applies(k, &e)).map(|k| (k, state(ctx, &e, k), k.origin_on(&e))).collect()
}

/// The entry with this id for this release.
pub fn find(ctx: &Ctx, id: &str) -> Option<&'static Known> {
    let e = env(ctx);
    KNOWN.iter().find(|k| k.id == id && applies(k, &e))
}

/// A file's permission bits, or 0644 for a new one.
fn mode_of(ctx: &Ctx, path: &str) -> u32 {
    ctx.root.stat(path).map_or(0o644, |m| m.mode & 0o7777)
}

/// Download `url` over HTTPS (curl, else wget), at most 1 MiB: a vendor's signing key.
pub fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let run = |argv: &[&str]| std::process::Command::new(argv[0]).args(&argv[1..]).output();
    let o = match run(&["curl", "-q", "-fsSL", "--proto", "=https", "--max-time", "30", "--max-filesize", "1048576", url]) {
        Ok(o) => o,
        Err(_) => run(&["wget", "-q", "-O", "-", "--https-only", "--timeout=30", url]).map_err(|_| "neither curl nor wget is installed, so the signing key can't be downloaded".to_string())?,
    };
    if !o.status.success() {
        // the first line: curl explains a certificate it doesn't trust in five
        let said = crate::util::Output { code: 1, out: String::new(), err: String::from_utf8_lossy(&o.stderr).into_owned() };
        return Err(format!("couldn't download {url}: {}", said.reason()));
    }
    Ok(o.stdout)
}

/// The plan that turns catalog entry `id` on or off (adds or removes a third-party one).
/// `fetch` downloads a vendor's key (the tests pass their own).
pub fn set_plan(ctx: &Ctx, id: &str, on: bool, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Plan, String> {
    set_series_plan(ctx, id, on, None, fetch)
}

/// `set_plan`, turning an entry with release series on with `series` (None: the default, or
/// the first offered here). For an entry ctrlpanel set up with another series, the plan that
/// moves it to `series`.
pub fn set_series_plan(ctx: &Ctx, id: &str, on: bool, series: Option<&str>, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Plan, String> {
    let e = env(ctx);
    let k = find(ctx, id).ok_or_else(|| format!("{id} isn't in the repository catalog for {} (ctrlpanel pkg repos lists it)", if e.id.is_empty() { "this system" } else { &e.id }))?;
    let st = state(ctx, &e, k);
    let offered = series_offered(&e, k);
    let chosen: Option<&'static str> = match series {
        None => None,
        Some(_) if !on => return Err(format!("a release series is chosen when {} is turned on", k.name)),
        Some(_) if k.series.is_empty() => return Err(format!("{} has no release series to choose", k.name)),
        Some(s) => match k.series.iter().find(|x| **x == s) {
            None => return Err(format!("{}: {} isn't one of its release series ({})", k.name, crate::util::sanitize(s), k.series.join(", "))),
            Some(x) if offered.is_empty() => return Err(format!("{} {x} isn't offered for this release", k.name)),
            Some(x) if !offered.contains(x) => return Err(format!("{} {x} isn't offered for this release (here: {})", k.name, offered.join(", "))),
            Some(x) => Some(*x),
        },
    };
    if let (State::On, Some(to)) = (&st, chosen) {
        return switch_plan(ctx, &e, k, to, fetch);
    }
    match (&st, on) {
        (State::Shown, _) => {
            let w = k.warn_for(e.family);
            return Err(format!("{}: {}", k.name, if w.is_empty() { "ctrlpanel only shows it" } else { &w }));
        }
        (State::On, true) => return Err(format!("{} is already on", k.name)),
        (State::Off, false) => return Err(format!("{} is already off", k.name)),
        (_, false) if k.required => return Err(format!("{} is needed by the system: ctrlpanel won't turn it off", k.name)),
        (State::Unavailable(why), true) => return Err(format!("{}: {why}", k.name)),
        _ => {}
    }
    let third = matches!(k.ctl, Ctl::Third(_));
    let verb = match (on, third) {
        (true, true) => "Add",
        (false, true) => "Remove",
        (true, false) => "Turn on",
        (false, false) => "Turn off",
    };
    // on: the series chosen, or the first offered here; off: the one set up here
    let e = if !on {
        here_env(ctx, &e, k)
    } else {
        with_series(&e, chosen.or_else(|| offered.first().copied()).unwrap_or(""))
    };
    let title = if e.series.is_empty() { k.name.to_string() } else { format!("{} {}", k.name, e.series) };
    let mut plan = Plan::new(format!("{verb} {title}"), "packages");
    match k.ctl {
        Ctl::Info => unreachable!("handled above"),
        Ctl::Vault => {
            for (path, text) in vault_files(ctx) {
                let (new, n) = if on { vault_rewrite(&text, &e.major) } else { unvault(&text) };
                if n > 0 {
                    plan.steps.push(Step::Write { mode: mode_of(ctx, &path), path, content: new });
                }
            }
            if plan.steps.is_empty() {
                return Err("no CentOS .repo file to change".into());
            }
            if on {
                // the vault answers before the change is kept (CentOS 7 has yum, Stream 8 dnf)
                let pm = if e.major == "7" { "yum" } else { "dnf" };
                plan.steps.push(Step::check(&[pm, "-q", "makecache"]));
                plan.notes.push(format!("{} reached its end of life: the vault keeps its last packages, and no update or security fix comes any more. Move to a maintained release (CentOS Stream 9 or 10, RHEL, AlmaLinux, Rocky Linux)", if e.major == "7" { "CentOS 7 (June 30, 2024)" } else { "CentOS Stream 8 (May 31, 2024)" }));
            }
        }
        Ctl::AptComponent(c) => {
            let foreign = foreign_uris(ctx);
            for (path, text, deb822) in apt_files(ctx) {
                let (new, n) = apt_edit_skip(&text, deb822, AptPart::Component(c), on, &e.codename, &foreign);
                if n > 0 {
                    plan.steps.push(Step::Write { mode: mode_of(ctx, &path), path, content: new });
                }
            }
            if plan.steps.is_empty() {
                return Err(format!("no archive entry to {} {c} in", if on { "add" } else { "take" }));
            }
        }
        Ctl::AptPocket { suffix, uri } => apt_pocket(ctx, &e, &mut plan, &format!("{}-{suffix}", e.codename), uri, on)?,
        Ctl::AptSource => {
            let foreign = foreign_uris(ctx);
            for (path, text, deb822) in apt_files(ctx) {
                let (new, n) = apt_src_edit_skip(&text, deb822, on, &e.codename, &foreign);
                if n > 0 {
                    plan.steps.push(Step::Write { mode: mode_of(ctx, &path), path, content: new });
                }
            }
            if plan.steps.is_empty() {
                return Err("no archive entry to change".into());
            }
            plan.notes.push("apt reads it at its next refresh (Packages › refresh); then `apt source PKG` and `apt build-dep PKG` work".into());
        }
        Ctl::SubMan(t) => {
            let id = subman_id(t, &e);
            let (a, b) = (format!("--enable={id}"), format!("--disable={id}"));
            let (fwd, undo) = if on { (&a, &b) } else { (&b, &a) };
            plan.steps.push(Step::run_undo(&["subscription-manager", "repos", fwd], &["subscription-manager", "repos", undo]));
            plan.notes.push("RHEL's repositories belong to subscription-manager, which rewrites /etc/yum.repos.d/redhat.repo".into());
        }
        Ctl::Dnf(id) => {
            let r = dnf_repos(ctx).into_iter().find(|r| r.at == id).ok_or("its .repo file isn't installed here")?;
            let text = ctx.file(&r.file).unwrap_or_default();
            plan.steps.push(Step::Write { path: r.file.clone(), content: repos::toggled(&text, &r, on)?, mode: mode_of(ctx, &r.file) });
            if r.file.starts_with("/etc/dnf/repos.override.d/") {
                plan.notes.push(format!("set in {} (dnf config-manager's override of the .repo file)", r.file));
            }
            plan.notes.push("dnf reads it at its next run (Packages › refresh)".into());
        }
        Ctl::Pacman { section, .. } => {
            let mut text = ctx.file("/etc/pacman.conf").ok_or("there is no /etc/pacman.conf")?;
            let pac = |s: &str| KNOWN.iter().find_map(|k| match k.ctl {
                Ctl::Pacman { section, include, before, needs } if section == s && applies(k, &e) => Some((include, before, needs)),
                _ => None,
            });
            // on: what it needs first, then it; off: what needs it first, then it
            let mut order: Vec<&str> = Vec::new();
            if on {
                order.extend(pac(section).map(|(_, _, n)| n.to_vec()).unwrap_or_default());
                order.push(section);
            } else {
                order.extend(KNOWN.iter().filter_map(|k| match k.ctl {
                    Ctl::Pacman { section: s, needs, .. } if needs.contains(&section) && applies(k, &e) => Some(s),
                    _ => None,
                }));
                order.push(section);
            }
            let mut changed = Vec::new();
            for s in order {
                if pacman_state(&text, s) == Some(true) && on || pacman_state(&text, s) != Some(true) && !on {
                    continue;
                }
                let (include, before, _) = pac(s).unwrap_or(("/etc/pacman.d/mirrorlist", &[], &[]));
                text = pacman_set(&text, s, on, include, before)?;
                changed.push(format!("[{s}]"));
            }
            if changed.len() > 1 {
                plan.notes.push(format!("turns {} {} together", changed.join(", "), if on { "on" } else { "off" }));
            }
            plan.steps.push(Step::Write { path: "/etc/pacman.conf".into(), content: text, mode: mode_of(ctx, "/etc/pacman.conf") });
            plan.notes.push("upgrade the whole system to use it (pacman -Syu: Arch doesn't support partial upgrades)".into());
        }
        Ctl::Third(t) => third_plan(ctx, &e, k, t, on, &mut plan, fetch)?,
    }
    let warn = k.warn_for(e.family);
    if on && !warn.is_empty() {
        plan.notes.push(warn);
    }
    if on && offered.len() > 1 {
        plan.notes.push(format!("release series {} (also offered here: {}; ctrlpanel pkg repo on {} SERIES)", e.series, offered.iter().filter(|s| **s != e.series).copied().collect::<Vec<_>>().join(", "), k.id));
    }
    Ok(plan)
}

/// `e` with release series `s` chosen (empty: the default).
pub fn with_series(e: &Env, s: &str) -> Env {
    Env { series: s.to_string(), ..e.clone() }
}

/// The release series of entry `k` offered for this release, the default first; empty for an
/// entry without series.
pub fn series_offered(e: &Env, k: &Known) -> Vec<&'static str> {
    let Ctl::Third(t) = k.ctl else { return Vec::new() };
    let How::Keyed { setup, .. } = t.how else { return Vec::new() };
    k.series.iter().copied().filter(|s| setup(&with_series(e, s)).is_some()).collect()
}

/// The release series of entry `k` that ctrlpanel set up here: the one whose repository file is
/// here as ctrlpanel writes it or, edited since, the one it shares the most lines with (None
/// on a tie). None for an entry without series, or one ctrlpanel didn't set up.
pub fn series_here(ctx: &Ctx, e: &Env, k: &Known) -> Option<&'static str> {
    let Ctl::Third(t) = k.ctl else { return None };
    let How::Keyed { setup, .. } = t.how else { return None };
    let (mut best, mut top) = (None, 0);
    for s in k.series {
        let Some((path, want)) = setup(&with_series(e, s)).and_then(|x| x.files.into_iter().next()) else { continue };
        let Some(have) = ctx.file(path) else { continue };
        if have == want {
            return Some(*s);
        }
        let lines: Vec<&str> = have.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        let n = want.lines().map(str::trim).filter(|l| lines.contains(l)).count();
        if n > top {
            (best, top) = (Some(*s), n);
        } else if n == top {
            best = None;
        }
    }
    best
}

/// `e` with the release series of entry `k` set up here (the default where none is).
fn here_env(ctx: &Ctx, e: &Env, k: &Known) -> Env {
    with_series(e, series_here(ctx, e, k).unwrap_or(""))
}

/// Whether the key file here, `a`, and the vendor's, `b`, hold the same keys (fingerprints,
/// subkeys) lasting as long, however their files are laid out (a keyserver may serve a key with
/// other armor or certifications). Not when `a` holds anything besides public keys: apt or gpg
/// may read a key from what isn't one here, so it is written again.
fn same_key(a: &[u8], b: &[u8]) -> bool {
    if crate::sys::pgp::transferable(a).is_err() {
        return false;
    }
    let certs = |d: &[u8]| crate::sys::pgp::certificates(d).ok().map(|cs| cs.into_iter().map(|c| (c.fpr, c.subkeys)).collect::<Vec<_>>());
    certs(a).is_some() && certs(a) == certs(b) && crate::sys::pgp::expiries(a).ok() == crate::sys::pgp::expiries(b).ok()
}

/// The plan that moves keyed entry `k`, set up by ctrlpanel with another release series, to
/// series `to`: its repository files rewritten for `to` (a file only the old series has is
/// removed), and its keys fetched from `to`'s addresses, checked against the same pins, and
/// written where they differ.
fn switch_plan(ctx: &Ctx, e: &Env, k: &Known, to: &'static str, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Plan, String> {
    let Ctl::Third(t) = k.ctl else { return Err(format!("{} has no release series to choose", k.name)) };
    let How::Keyed { fingerprints, setup, .. } = t.how else { return Err(format!("{} has no release series to choose", k.name)) };
    let from = series_here(ctx, e, k).ok_or_else(|| {
        if k.series.iter().any(|s| setup(&with_series(e, s)).is_some_and(|x| x.files.first().is_some_and(|(f, _)| ctx.exists(f)))) {
            format!("{}'s repository file was changed since ctrlpanel wrote it, so which series it is isn't clear: remove {} and add it again", k.name, k.id)
        } else {
            format!("{} was set up outside ctrlpanel: turn its entry off in Sources, then add it here", k.name)
        }
    })?;
    if from == to {
        return Err(format!("{} {to} is already on", k.name));
    }
    let old = setup(&with_series(e, from)).ok_or_else(|| format!("{} {from} isn't offered for this release", k.name))?;
    let new = setup(&with_series(e, to)).ok_or_else(|| format!("{} {to} isn't offered for this release", k.name))?;
    let mut plan = Plan::new(format!("Switch {} from {from} to {to}", k.name), "packages");
    for (url, path) in &new.keys {
        let key = fetch(url)?;
        let key = crate::sys::pgp::check_pinned(&key, fingerprints).map_err(|why| format!("refused the signing key from {url}: {why}"))?.armored;
        if !same_key(ctx.file(path).unwrap_or_default().as_bytes(), key.as_bytes()) {
            plan.steps.push(Step::Write { path: path.to_string(), content: key, mode: 0o644 });
            plan.notes.push(format!("{path}: the key from {url} differs from the one here, and is written"));
        }
    }
    let removing: Vec<&str> = old.files.iter().map(|(f, _)| *f).filter(|f| !new.files.iter().any(|(p, _)| p == f)).collect();
    for (path, content) in new.files {
        if ctx.file(path).as_deref() != Some(content.as_str()) {
            plan.steps.push(Step::Write { path: path.to_string(), content, mode: 0o644 });
        }
    }
    for path in &removing {
        if ctx.exists(path) {
            plan.steps.push(Step::Remove { path: path.to_string() });
        }
    }
    for (_, key) in &old.keys {
        if !new.keys.iter().any(|(_, p)| p == key) && ctx.exists(key) && key_user(ctx, key, &removing).is_none() {
            plan.steps.push(Step::Remove { path: key.to_string() });
        }
    }
    plan.notes.push(format!("{} reads it at its next refresh (Packages › refresh)", if e.family == Family::Rhel { "dnf" } else { "apt" }));
    plan.notes.push(format!("packages already installed from {from} stay as they are: an upgrade moves them to a newer series; going back to an older one isn't an upgrade (see the vendor's notes on downgrading)"));
    Ok(plan)
}

/// Turn a pocket of the apt archive on or off. On: an entry of it that is there but off
/// (commented out, `Enabled: no`) is turned back on; where there is none, the suite is added next
/// to the release's own, or (`uri`) an entry of its own is added after the release's. Off: the
/// suite leaves the stanzas that list it with others, and its own entries are turned off
/// (commented out, `Enabled: no`); nothing is deleted.
fn apt_pocket(ctx: &Ctx, e: &Env, plan: &mut Plan, suite: &str, uri: Option<&str>, on: bool) -> Result<(), String> {
    let files = apt_files(ctx);
    let foreign = foreign_uris(ctx);
    let only = |r: &Repo| r.suites.split_whitespace().eq([suite]);
    let ours = |r: &Repo| r.uri.split_whitespace().any(|u| archive_in(u, &[suite], &r.components.split_whitespace().collect::<Vec<_>>(), &e.codename, &foreign));
    let mut news: Vec<(String, String, String, bool)> = files.iter().map(|(p, t, d)| (p.clone(), t.clone(), t.clone(), *d)).collect();
    for (path, _, new, deb822) in news.iter_mut() {
        let entries = if *deb822 { repos::parse_deb822(path, new) } else { repos::parse_list(path, new) };
        if on {
            for r in entries.iter().filter(|r| only(r) && !r.enabled && ours(r)) {
                *new = repos::toggled(new, r, true)?;
            }
        } else {
            *new = apt_edit_skip(new, *deb822, AptPart::Suite(suite), false, &e.codename, &foreign).0;
            if *deb822 {
                for r in repos::parse_deb822(path, new).iter().filter(|r| only(r) && r.enabled && ours(r)) {
                    *new = repos::toggled(new, r, false)?;
                }
            }
        }
    }
    let reenabled = news.iter().any(|(_, old, new, _)| old != new);
    if on && !reenabled {
        match uri {
            None => {
                for (_, _, new, deb822) in news.iter_mut() {
                    *new = apt_edit_skip(new, *deb822, AptPart::Suite(suite), true, &e.codename, &foreign).0;
                }
            }
            Some(u) => {
                // an entry of its own, after the release's: its types, components and key
                let base = news.iter().position(|(path, _, text, deb822)| {
                    let entries = if *deb822 { repos::parse_deb822(path, text) } else { repos::parse_list(path, text) };
                    entries.iter().any(|r| r.enabled && is_archive(r, &e.codename, &foreign) && r.suites.split_whitespace().any(|s| s == e.codename))
                });
                let i = base.ok_or_else(|| format!("there's no entry for {} itself to model {suite} on", e.codename))?;
                let (path, _, text, deb822) = &news[i];
                let entries = if *deb822 { repos::parse_deb822(path, text) } else { repos::parse_list(path, text) };
                let r = entries.into_iter().find(|r| r.enabled && is_archive(r, &e.codename, &foreign) && r.suites.split_whitespace().any(|s| s == e.codename)).expect("found above");
                // ports.ubuntu.com carries every pocket of the architectures it serves, security included
                let u = r.uri.split_whitespace().find(|x| x.contains("/ubuntu-ports")).unwrap_or(u);
                let sep = if text.ends_with('\n') || text.is_empty() { "" } else { "\n" };
                let content = if *deb822 {
                    let signed = if r.key.starts_with('/') { format!("Signed-By: {}\n", r.key) } else { String::new() };
                    let types: Vec<&str> = r.kind.split_whitespace().filter(|t| *t == "deb").collect();
                    format!("{text}{sep}\nTypes: {}\nURIs: {u}\nSuites: {suite}\nComponents: {}\n{signed}", types.join(" "), r.components)
                } else {
                    let opts = if r.key.starts_with('/') { format!("[signed-by={}] ", r.key) } else { String::new() };
                    format!("{text}{sep}deb {opts}{u} {suite} {}\n", r.components)
                };
                news[i].2 = content;
            }
        }
    }
    for (path, old, new, _) in news {
        if new != old {
            plan.steps.push(Step::Write { mode: mode_of(ctx, &path), path, content: new });
        }
    }
    if plan.steps.is_empty() {
        return Err(if on { format!("there's no entry for {} itself to add {suite} next to", e.codename) } else { format!("no entry carries {suite}") });
    }
    plan.notes.push("apt reads it at its next refresh (Packages › refresh)".into());
    Ok(())
}

/// Add or remove a third-party repository.
fn third_plan(ctx: &Ctx, e: &Env, k: &Known, t: &Third, on: bool, plan: &mut Plan, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<(), String> {
    if on {
        for id in t.instead {
            if let Some(o) = find(ctx, id)
                && matches!(state(ctx, e, o), State::On)
            {
                return Err(format!("{} is set up, and {} can't be on with it (both have the same packages): remove it first", o.name, k.name));
            }
        }
        for id in t.first {
            if let Some(f) = find(ctx, id)
                && !matches!(state(ctx, e, f), State::On)
            {
                let p = set_plan(ctx, id, true, fetch)?;
                plan.steps.extend(p.steps);
                plan.notes.push(format!("turns on {} first: {} needs it", f.name, k.name));
            }
        }
    }
    match &t.how {
        How::Package { pkg } if on => {
            // a prerequisite's package (epel-release before EPEL Next's) goes in the same
            // transaction, as EPEL's instructions have it (dnf install epel-release
            // epel-next-release): resolved before the prerequisite's repository is on, both come
            // from the distribution. Installed after it, dnf would take the newer build from
            // EPEL itself and import EPEL's key, which a rollback can't take back.
            let joined = match plan.steps.last_mut() {
                Some(Step::Run { argv, undo: Some(u) }) if argv.len() > 3 && argv[..3] == ["dnf", "-y", "install"] && u.len() > 3 && u[..3] == ["dnf", "-y", "remove"] => {
                    argv.push(pkg.to_string());
                    u.push(pkg.to_string());
                    true
                }
                _ => false,
            };
            if !joined {
                plan.steps.push(Step::run_undo(&["dnf", "-y", "install", pkg], &["dnf", "-y", "remove", pkg]));
            }
        }
        How::Package { pkg } => {
            // a rollback puts back the build that was removed (its name-version-release.arch),
            // not whatever is newest by then: with EPEL on, that would be EPEL's own build of
            // epel-next-release, and installing it imports EPEL's key
            let q = ctx.cmd(&["rpm", "-q", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", pkg]);
            let back = q.out.trim().to_string();
            let back = if q.ok() && back.starts_with(pkg) && !back.contains(char::is_whitespace) { back } else { pkg.to_string() };
            plan.steps.push(Step::run_undo(&["dnf", "-y", "remove", pkg], &["dnf", "-y", "install", &back]));
            // the keys rpm imported from the key files the package brought (EPEL's, once a
            // package from EPEL was installed) leave rpm's trust with it
            // dnf removes what requires it too (epel-next-release requires epel-release on
            // CentOS Stream 9): their files go in the same transaction
            let mut pkgs = vec![pkg.to_string()];
            pkgs.extend(ctx.cmd(&["rpm", "-q", "--whatrequires", pkg, "--qf", "%{NAME}\n"]).out.lines().map(str::trim).filter(|l| !l.is_empty() && !l.contains(' ')).map(String::from));
            let mut owned: Vec<String> = Vec::new();
            for p in &pkgs {
                owned.extend(ctx.cmd(&["rpm", "-ql", p]).out.lines().map(str::trim).filter(|l| l.starts_with('/')).map(String::from));
            }
            let keys: Vec<&str> = owned.iter().map(String::as_str).filter(|f| f.starts_with("/etc/pki/rpm-gpg/")).collect();
            let except: Vec<&str> = owned.iter().map(String::as_str).filter(|f| f.ends_with(".repo") || f.starts_with("/etc/pki/rpm-gpg/")).collect();
            rpm_trust_out(ctx, e, k.name, &keys, &except, plan);
            plan.notes.push("packages already installed from it stay installed".into());
        }
        How::Keyed { fingerprints, published, setup } => {
            let s = setup(e).ok_or_else(|| format!("{} isn't offered for {} {}", k.name, e.id, if e.codename.is_empty() { &e.version } else { &e.codename }))?;
            // RHEL 8's module streams hide packages of the same name from other repositories
            let modules: Vec<&str> = if e.family == Family::Rhel && e.major == "8" { s.modules.clone() } else { Vec::new() };
            if on {
                let mut seen = Vec::new();
                for (url, path) in &s.keys {
                    let key = fetch(url)?;
                    let got = crate::sys::pgp::check_pinned(&key, fingerprints).map_err(|why| format!("refused the signing key from {url}: {why}"))?;
                    seen.extend(got.fingerprints.iter().map(|f| crate::sys::pgp::spaced(f)));
                    if let Some(when) = key_expiry(got.armored.as_bytes()) {
                        plan.notes.push(format!("the key from {url} expires {}", day(when)));
                    }
                    plan.steps.push(Step::Write { path: path.to_string(), content: got.armored, mode: 0o644 });
                }
                for m in &modules {
                    plan.steps.push(Step::run_undo(&["dnf", "-y", "-q", "module", "disable", m], &["dnf", "-y", "-q", "module", "reset", m]));
                    plan.notes.push(format!("turns off the distribution's {m} module first, whose packages would hide the vendor's"));
                }
                for (path, content) in s.files {
                    plan.steps.push(Step::Write { path: path.to_string(), content, mode: 0o644 });
                }
                plan.notes.push(if *published {
                    format!("signing key {} checked against the fingerprint published at {}", seen.join(", "), k.source)
                } else {
                    format!("signing key {} checked against the fingerprint ctrlpanel recorded from the vendor's own key (the vendor doesn't publish it)", seen.join(", "))
                });
                plan.notes.push(format!("{} reads it at its next refresh (Packages › refresh)", if e.family == Family::Rhel { "dnf" } else { "apt" }));
            } else {
                if !s.files.first().is_some_and(|(f, _)| ctx.exists(f)) {
                    return Err(format!("{} was set up outside ctrlpanel: turn its entry off in Sources", k.name));
                }
                let removing: Vec<&str> = s.files.iter().map(|(f, _)| *f).collect();
                for path in &removing {
                    if ctx.exists(path) {
                        plan.steps.push(Step::Remove { path: path.to_string() });
                    }
                }
                for (_, key) in &s.keys {
                    if !ctx.exists(key) {
                        continue;
                    }
                    // another repository's entry trusting the same key file keeps it
                    match key_user(ctx, key, &removing) {
                        Some(other) => plan.notes.push(format!("keeps {key}: {other} uses it too")),
                        None => plan.steps.push(Step::Remove { path: key.to_string() }),
                    }
                }
                for m in &modules {
                    plan.steps.push(Step::run_undo(&["dnf", "-y", "-q", "module", "reset", m], &["dnf", "-y", "-q", "module", "disable", m]));
                    plan.notes.push(format!("resets the distribution's {m} module, turned off when it was added"));
                }
                // rpm trusts the keys dnf imported from it for every package: out too, unless
                // another repository names them
                if e.family == Family::Rhel {
                    let keys: Vec<&str> = s.keys.iter().map(|(_, p)| *p).collect();
                    let mut except: Vec<&str> = removing.clone();
                    except.extend(keys.iter().copied());
                    rpm_trust_out(ctx, e, k.name, &keys, &except, plan);
                }
                plan.notes.push("packages already installed from it stay installed".into());
            }
        }
    }
    Ok(())
}

/// Steps, put first in `plan`, that take out of rpm's trust the keys it imported from key files
/// `keys` (rpm trusts an imported key for every package), unless a repository file other than
/// `except` names them. First, so that a rollback has put the key file back (the files written
/// again, or the package installed again) before it imports the key.
fn rpm_trust_out(ctx: &Ctx, e: &Env, name: &str, keys: &[&str], except: &[&str], plan: &mut Plan) {
    if keys.is_empty() {
        return;
    }
    let vars = |x: &str| x.replace("$releasever_major", &e.major).replace("$releasever", &e.major).replace("$basearch", &e.arch).replace("$arch", &e.arch);
    let Some(others) = crate::security::extra::rpm_named(ctx, &vars, except) else { return };
    let major = crate::security::extra::rpm_major(ctx);
    let mut first = Vec::new();
    for rk in crate::security::extra::rpm_keys(ctx) {
        let fprs: Vec<String> = crate::sys::pgp::certificates(rk.armored.as_bytes()).unwrap_or_default().into_iter().map(|c| c.fpr).collect();
        let from = keys.iter().find(|p| ctx.root.read(p).ok().and_then(|b| crate::sys::pgp::certificates(&b).ok()).is_some_and(|cs| cs.iter().any(|c| fprs.contains(&c.fpr))));
        if let Some(path) = from
            && !fprs.iter().any(|f| others.contains(f))
        {
            let del: Vec<&str> = if major >= 6 { vec!["rpmkeys", "--delete", &rk.version] } else { vec!["rpm", "-e", &rk.nvr] };
            first.push(Step::run_undo(&del, &["rpmkeys", "--import", path]));
            plan.notes.push(format!("takes {} ({}) out of rpm's trust too: rpm imported it for {name}, and no other repository names it", rk.nvr, rk.summary));
        }
    }
    plan.steps.splice(0..0, first);
}

/// A repository file other than `except` that names key file `key` (Signed-By=, signed-by=,
/// gpgkey=file://), if any.
fn key_user(ctx: &Ctx, key: &str, except: &[&str]) -> Option<String> {
    let mut files: Vec<(String, String)> = apt_files(ctx).into_iter().map(|(p, t, _)| (p, t)).collect();
    for dir in ["/etc/yum.repos.d", "/etc/zypp/repos.d"] {
        for n in ctx.list(dir) {
            let p = format!("{dir}/{n}");
            if let Some(t) = ctx.file(&p) {
                files.push((p, t));
            }
        }
    }
    files.into_iter().find(|(p, t)| !except.contains(&p.as_str()) && t.lines().any(|l| !l.trim_start().starts_with('#') && l.split(|c: char| c.is_whitespace() || c == '=' || c == ',' || c == ']').any(|w| w == key || w.strip_prefix("file://") == Some(key)))).map(|(p, _)| p)
}

/// When a key file's primary key expires (the earliest, if it holds several that do).
fn key_expiry(key: &[u8]) -> Option<u64> {
    crate::sys::pgp::expiries(key).ok()?.into_iter().filter_map(|(_, x)| x).min()
}

/// A time (seconds since 1970) as a UTC date (2026-12-29).
pub fn day(secs: u64) -> String {
    let (y, m, d, ..) = crate::util::civil(secs);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The keys a keyed third-party entry set up by ctrlpanel has here: each key file with when its
/// key expires (None: never), for entries that are on and whose file ctrlpanel wrote.
pub fn keys_here(ctx: &Ctx, e: &Env, k: &Known) -> Vec<(String, Option<u64>)> {
    let Ctl::Third(t) = k.ctl else { return Vec::new() };
    let How::Keyed { setup, .. } = t.how else { return Vec::new() };
    let Some(s) = setup(&here_env(ctx, e, k)) else { return Vec::new() };
    if !s.files.first().is_some_and(|(f, _)| ctx.exists(f)) {
        return Vec::new();
    }
    s.keys.iter().filter_map(|(_, path)| ctx.file(path).map(|text| (path.to_string(), key_expiry(text.as_bytes())))).collect()
}

/// The keyed third-party entries ctrlpanel set up here, with the repository files it wrote for
/// each (the first is how it knows), so findings about those files can name `pkg repo refresh`.
pub fn managed(ctx: &Ctx) -> Vec<(&'static str, Vec<&'static str>)> {
    let e = env(ctx);
    KNOWN
        .iter()
        .filter(|k| applies(k, &e))
        .filter_map(|k| {
            let Ctl::Third(t) = k.ctl else { return None };
            let How::Keyed { setup, .. } = t.how else { return None };
            let s = setup(&here_env(ctx, &e, k))?;
            s.files.first().is_some_and(|(f, _)| ctx.exists(f)).then(|| (k.id, s.files.iter().map(|(f, _)| *f).collect()))
        })
        .collect()
}

/// The plan that fetches a keyed third-party entry's keys again, checks them against the same
/// pins, and writes those that changed: a vendor that extends its key's life (Kubernetes,
/// MySQL, Grafana) publishes a new self-signature, and apt and dnf refuse the repository once
/// the stored copy's date passes.
pub fn refresh_plan(ctx: &Ctx, id: &str, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Plan, String> {
    let e = env(ctx);
    let k = find(ctx, id).ok_or_else(|| format!("{id} isn't in the repository catalog here (ctrlpanel pkg repos lists it)"))?;
    let Ctl::Third(t) = k.ctl else { return Err(format!("{} is the distribution's own: its keys come with the distribution", k.name)) };
    let How::Keyed { fingerprints, setup, .. } = t.how else { return Err(format!("{}'s key comes with its package", k.name)) };
    let s = setup(&here_env(ctx, &e, k)).ok_or_else(|| format!("{} isn't offered for this release", k.name))?;
    if !s.files.first().is_some_and(|(f, _)| ctx.exists(f)) {
        return Err(format!("{} wasn't set up by ctrlpanel here, so there's no key of ctrlpanel's to refresh", k.name));
    }
    let mut plan = Plan::new(format!("Refresh {}'s signing key", k.name), "packages");
    for (url, path) in &s.keys {
        let key = fetch(url)?;
        let new = crate::sys::pgp::check_pinned(&key, fingerprints).map_err(|why| format!("refused the signing key from {url}: {why}"))?.armored;
        let old = ctx.file(path).unwrap_or_default();
        let when = |b: &[u8]| key_expiry(b).map_or("never expires".to_string(), |x| format!("expires {}", day(x)));
        if same_key(old.as_bytes(), new.as_bytes()) {
            plan.notes.push(format!("{path}: the vendor serves the same key ({})", when(new.as_bytes())));
            continue;
        }
        plan.notes.push(format!("{path}: was {}, now {}", if old.is_empty() { "missing".to_string() } else { when(old.as_bytes()) }, when(new.as_bytes())));
        plan.steps.push(Step::Write { path: path.to_string(), content: new, mode: 0o644 });
    }
    if plan.steps.is_empty() {
        return Err(format!("{}: the vendor serves the same key{} as the one here", k.name, if s.keys.len() > 1 { "s" } else { "" }));
    }
    plan.notes.push("checked against the same pinned fingerprints as when it was added".into());
    Ok(plan)
}

/// `text` with source packages (deb-src) turned on or off for the archive of `codename`, and how
/// many entries changed. deb822: deb-src in the Types of each archive stanza. One-line: the
/// archive's deb-src lines commented out, or back in; where there are none, a deb-src twin added
/// after each deb line.
/// (The entries of `foreign` are left out: see `foreign_uris`.)
pub fn apt_src_edit_skip(text: &str, deb822: bool, on: bool, codename: &str, foreign: &[String]) -> (String, usize) {
    let end = if text.ends_with('\n') || text.is_empty() { "\n" } else { "" };
    let mut n = 0;
    let mut out: Vec<String> = Vec::new();
    if deb822 {
        let entries = repos::parse_deb822("", text);
        let mut stanza = 0usize;
        let mut in_stanza = false;
        for l in text.lines() {
            if l.trim().is_empty() {
                if in_stanza {
                    stanza += 1;
                }
                in_stanza = false;
                out.push(l.to_string());
                continue;
            }
            if !l.starts_with('#') {
                in_stanza = true;
            }
            let r = entries.get(stanza);
            let archive = r.is_some_and(|r| r.enabled && r.uri.split_whitespace().any(|u| archive_in(u, &r.suites.split_whitespace().collect::<Vec<_>>(), &r.components.split_whitespace().collect::<Vec<_>>(), codename, foreign)));
            match l.split_once(':') {
                Some((k, v)) if in_stanza && archive && k.trim().eq_ignore_ascii_case("Types") => {
                    let mut t: Vec<&str> = v.split_whitespace().collect();
                    let has = t.contains(&"deb-src");
                    if on && !has {
                        t.push("deb-src");
                    } else if !on && has && t.len() > 1 {
                        t.retain(|x| *x != "deb-src");
                    } else {
                        out.push(l.to_string());
                        continue;
                    }
                    out.push(format!("{}: {}", k.trim(), t.join(" ")));
                    n += 1;
                }
                _ => out.push(l.to_string()),
            }
        }
        return (out.join("\n") + end, n);
    }
    let parsed = repos::parse_list("", text);
    let at = |i: usize| parsed.iter().find(|r| r.at == i.to_string());
    let archive = |r: &Repo| archive_in(&r.uri, &r.suites.split_whitespace().collect::<Vec<_>>(), &r.components.split_whitespace().collect::<Vec<_>>(), codename, foreign);
    let have_src = parsed.iter().any(|r| r.kind == "deb-src" && archive(r));
    for (i, l) in text.lines().enumerate() {
        match at(i) {
            Some(r) if r.kind == "deb-src" && archive(r) && r.enabled != on => {
                out.push(if on { l.trim_start().trim_start_matches('#').trim_start().to_string() } else { format!("# {}", l.trim_start()) });
                n += 1;
            }
            Some(r) if on && !have_src && r.kind == "deb" && r.enabled && archive(r) => {
                out.push(l.to_string());
                out.push(l.trim_start().replacen("deb", "deb-src", 1));
                n += 1;
            }
            _ => out.push(l.to_string()),
        }
    }
    (out.join("\n") + end, n)
}

/// A catalog entry, optional by default; `Known { required: true, ..k(..) }` and the like for more.
#[allow(clippy::too_many_arguments)]
impl Known {
    /// What to read first, here: its clauses ("; " between them) for this package family. A
    /// clause that starts "rpm: " is about the RHEL family's repository only (dnf's unsigned
    /// metadata, EPEL, the EL 8 module), one that starts "apt: " about Debian's (apt's pinning,
    /// apt-mark hold); each is left out on the other families.
    pub fn warn_for(&self, family: Family) -> String {
        self.warn
            .split("; ")
            .filter_map(|c| match (c.strip_prefix("rpm: "), c.strip_prefix("apt: ")) {
                (Some(r), _) => (family == Family::Rhel).then_some(r),
                (_, Some(a)) => (family == Family::Debian).then_some(a),
                _ => Some(c),
            })
            .filter(|c| !c.is_empty())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[allow(clippy::too_many_arguments)]
const fn k(id: &'static str, name: &'static str, distros: &'static [&'static str], origin: Origin, about: &'static str, warn: &'static str, ctl: Ctl, source: &'static str) -> Known {
    Known { id, name, distros, origin, default_in: &[], required: false, only: always, series: &[], about, warn, ctl, source }
}

const EL: &[&str] = &["almalinux", "rocky"];
const DEB_AREAS: &str = "https://www.debian.org/doc/debian-policy/ch-archive.html#archive-areas";
const UBU_ARCHIVE: &str = "https://documentation.ubuntu.com/project/how-ubuntu-is-made/concepts/package-archive/";
const FEDORA_REPOS: &str = "https://docs.fedoraproject.org/en-US/quick-docs/fedora-repositories/";
const FEDORA_3RD: &str = "https://docs.fedoraproject.org/en-US/workstation-working-group/third-party-repos/";
const ALMA_REPOS: &str = "https://wiki.almalinux.org/repos/AlmaLinux.html";
const ROCKY_REPOS: &str = "https://docs.rockylinux.org/10/teams/rel_eng/repo/";
const CENTOS_REPOS: &str = "https://gitlab.com/redhat/centos-stream/rpms/centos-stream-repos";
const RHEL_REPOS: &str = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/package_manifest/repositories";

/// Every repository the catalog knows, for every release.
pub static KNOWN: &[Known] = &[
    // ---- Debian: https://www.debian.org/doc/debian-policy/ch-archive.html#archive-areas and
    // https://wiki.debian.org/SourcesList
    Known { required: true, ..k("main", "main", &["debian"], Origin::Default, "Free software (DFSG) that needs nothing outside main: the distribution itself", "", Ctl::AptComponent("main"), DEB_AREAS) },
    k("contrib", "contrib", &["debian"], Origin::Optional, "Free software that needs something outside main (often non-free) to build or run", "", Ctl::AptComponent("contrib"), DEB_AREAS),
    k("non-free", "non-free", &["debian"], Origin::Optional, "Software that isn't free (DFSG), or is held back by patents or law", "", Ctl::AptComponent("non-free"), DEB_AREAS),
    k("non-free-firmware", "non-free-firmware", &["debian"], Origin::Default, "Firmware for hardware (Wi-Fi, graphics) and CPU microcode, split from non-free in Debian 12; the installer adds it when the hardware needs it", "", Ctl::AptComponent("non-free-firmware"), "https://www.debian.org/releases/bookworm/amd64/release-notes/ch-whats-new.en.html"),
    k("updates", "-updates", &["debian"], Origin::Default, "Urgent fixes (time zones, virus scanners, regressions) before the next point release", "", Ctl::AptPocket { suffix: "updates", uri: None }, "https://wiki.debian.org/StableUpdates"),
    k("security", "-security", &["debian"], Origin::Default, "Security updates, from the security archive", "with it off, security updates stop", Ctl::AptPocket { suffix: "security", uri: Some("http://security.debian.org/debian-security") }, "https://wiki.debian.org/SourcesList"),
    k("backports", "-backports", &["debian"], Origin::Optional, "Newer versions from testing rebuilt for stable, supported on a best-effort basis", "installed only when asked for (apt install -t CODENAME-backports PKG): its packages have priority 100", Ctl::AptPocket { suffix: "backports", uri: None }, "https://backports.debian.org/Instructions/"),
    k("proposed-updates", "-proposed-updates", &["debian"], Origin::Optional, "Candidates for the next point release, not yet part of stable", "priority 500 like stable, so everything in it is upgraded to; take it out before a release upgrade", Ctl::AptPocket { suffix: "proposed-updates", uri: None }, "https://wiki.debian.org/StableProposedUpdates"),
    k("deb-src", "source packages (deb-src)", &["debian"], Origin::Default, "The archive's source packages, for apt source and apt build-dep; the installer turns them on", "", Ctl::AptSource, "https://manpages.debian.org/trixie/apt/sources.list.5.en.html"),
    k("debug", "debug symbols", &["debian"], Origin::Optional, "Automatic -dbgsym packages, from https://deb.debian.org/debian-debug (CODENAME-debug)", "ctrlpanel doesn't set it up: add the entry by hand (https://wiki.debian.org/HowToGetABacktrace)", Ctl::Info, "https://wiki.debian.org/SourcesList"),
    // ---- Ubuntu: https://documentation.ubuntu.com/project/how-ubuntu-is-made/concepts/package-archive/
    Known { required: true, ..k("main", "main", &["ubuntu"], Origin::Default, "Free software that Canonical supports", "", Ctl::AptComponent("main"), UBU_ARCHIVE) },
    k("restricted", "restricted", &["ubuntu"], Origin::Default, "Software that isn't free but that Canonical supports, mostly drivers", "", Ctl::AptComponent("restricted"), UBU_ARCHIVE),
    k("universe", "universe", &["ubuntu"], Origin::Default, "Free software the community maintains; Canonical's security fixes for it come with Ubuntu Pro (esm-apps)", "", Ctl::AptComponent("universe"), UBU_ARCHIVE),
    k("multiverse", "multiverse", &["ubuntu"], Origin::Default, "Software that isn't free, maintained by the community and unsupported", "", Ctl::AptComponent("multiverse"), UBU_ARCHIVE),
    k("updates", "-updates", &["ubuntu"], Origin::Default, "Fixes released after the release (stable release updates)", "", Ctl::AptPocket { suffix: "updates", uri: None }, UBU_ARCHIVE),
    k("security", "-security", &["ubuntu"], Origin::Default, "Security updates", "with it off, security updates stop", Ctl::AptPocket { suffix: "security", uri: Some("http://security.ubuntu.com/ubuntu/") }, UBU_ARCHIVE),
    k("backports", "-backports", &["ubuntu"], Origin::Default, "Software newer than the release shipped with, not supported by the security team", "installed only when asked for (apt install -t SERIES-backports PKG): priority 100", Ctl::AptPocket { suffix: "backports", uri: None }, UBU_ARCHIVE),
    k("proposed", "-proposed", &["ubuntu"], Origin::Optional, "Updates being tested before they reach -updates", "for testing updates: from 23.04 installed only when asked for (priority 100), but on 22.04 everything in it is upgraded to (priority 500)", Ctl::AptPocket { suffix: "proposed", uri: None }, "https://documentation.ubuntu.com/release-notes/24.04/"),
    k("deb-src", "source packages (deb-src)", &["ubuntu"], Origin::Optional, "The archive's source packages, for apt source and apt build-dep", "", Ctl::AptSource, "https://manpages.ubuntu.com/manpages/noble/en/man5/sources.list.5.html"),
    k("esm", "Ubuntu Pro (esm-infra, esm-apps)", &["ubuntu"], Origin::Optional, "Expanded security maintenance: main past five years (esm-infra), universe for ten (esm-apps)", "the pro client manages them: pro attach, then pro enable|disable esm-infra / esm-apps", Ctl::Info, "https://documentation.ubuntu.com/security/security-updates/esm/"),
    k("ddebs", "debug symbols (ddebs)", &["ubuntu"], Origin::Optional, "Automatic -dbgsym packages from ddebs.ubuntu.com; debuginfod makes them unnecessary from 22.04", "ctrlpanel doesn't set it up (https://documentation.ubuntu.com/server/how-to/debugging/debug-symbol-packages/)", Ctl::Info, "https://documentation.ubuntu.com/server/how-to/debugging/debug-symbol-packages/"),
    k("partner", "Canonical Partner", &["ubuntu"], Origin::Optional, "archive.canonical.com partner: empty since 20.10 and gone from the default sources", "deprecated: there's nothing in it to turn on", Ctl::Info, "https://bugs.launchpad.net/bugs/1959343"),
    // ---- Fedora: the fedora-repos package's files (https://src.fedoraproject.org/rpms/fedora-repos)
    Known { required: true, ..k("fedora", "fedora", &["fedora"], Origin::Default, "The release's packages as they were at release", "", Ctl::Dnf("fedora"), FEDORA_REPOS) },
    Known { required: true, ..k("updates", "updates", &["fedora"], Origin::Default, "Stable updates that passed testing in Bodhi", "", Ctl::Dnf("updates"), FEDORA_REPOS) },
    k("updates-testing", "updates-testing", &["fedora"], Origin::Optional, "Update candidates being tested in Bodhi (karma +3 moves one to updates, -3 withdraws it)", "for testing updates and giving feedback; not for systems that must stay stable", Ctl::Dnf("updates-testing"), "https://fedoraproject.org/wiki/QA:Updates_Testing"),
    k("fedora-cisco-openh264", "fedora-cisco-openh264", &["fedora"], Origin::Default, "Cisco's OpenH264 builds (H.264 for WebRTC in Firefox and GStreamer)", "", Ctl::Dnf("fedora-cisco-openh264"), "https://docs.fedoraproject.org/en-US/quick-docs/installing-plugins-for-playing-movies-and-music/"),
    k("updates-archive", "updates-archive", &["fedora"], Origin::Optional, "Every past stable update, for systems that layer packages on OSTree (installed with fedora-repos-archive)", "", Ctl::Dnf("updates-archive"), FEDORA_REPOS),
    k("google-chrome", "google-chrome (Fedora's third-party set)", &["fedora"], Origin::ThirdParty, "Google Chrome, from Google; Fedora ships the definition turned off (fedora-workstation-repositories)", "", Ctl::Dnf("google-chrome"), FEDORA_3RD),
    k("pycharm", "PyCharm COPR (Fedora's third-party set)", &["fedora"], Origin::ThirdParty, "PyCharm, from a COPR; shipped turned off by fedora-workstation-repositories", "", Ctl::Dnf("copr:copr.fedorainfracloud.org:phracek:PyCharm"), FEDORA_3RD),
    k("nvidia-driver", "rpmfusion-nonfree-nvidia-driver (Fedora's third-party set)", &["fedora"], Origin::ThirdParty, "The NVIDIA driver from RPM Fusion nonfree; shipped turned off by fedora-workstation-repositories", "", Ctl::Dnf("rpmfusion-nonfree-nvidia-driver"), FEDORA_3RD),
    k("steam", "rpmfusion-nonfree-steam (Fedora's third-party set)", &["fedora"], Origin::ThirdParty, "Steam from RPM Fusion nonfree; shipped turned off by fedora-workstation-repositories", "", Ctl::Dnf("rpmfusion-nonfree-steam"), FEDORA_3RD),
    // ---- AlmaLinux and Rocky Linux: the almalinux-repos and rocky-repos packages
    Known { required: true, ..k("baseos", "BaseOS", EL, Origin::Default, "The core operating system", "", Ctl::Dnf("baseos"), ALMA_REPOS) },
    Known { required: true, ..k("appstream", "AppStream", EL, Origin::Default, "Applications, language runtimes and databases", "", Ctl::Dnf("appstream"), ALMA_REPOS) },
    k("extras", "Extras", EL, Origin::Default, "Packages that aren't in RHEL, mostly release packages for EPEL, ELRepo and the SIGs", "", Ctl::Dnf("extras"), ALMA_REPOS),
    Known { default_in: &["10"], only: after_el8, ..k("crb", "CRB (CodeReady Linux Builder)", &["almalinux"], Origin::Optional, "Libraries and tools for building software; many EPEL packages need it. On by default in AlmaLinux 10", "", Ctl::Dnf("crb"), ALMA_REPOS) },
    Known { only: after_el8, ..k("crb", "CRB (CodeReady Linux Builder)", &["rocky"], Origin::Optional, "Libraries and tools for building software; many EPEL packages need it", "", Ctl::Dnf("crb"), ROCKY_REPOS) },
    Known { only: el8, ..k("powertools", "PowerTools", EL, Origin::Optional, "Libraries and tools for building software (CRB's name in the 8 releases); many EPEL packages need it", "", Ctl::Dnf("powertools"), ALMA_REPOS) },
    k("highavailability", "HighAvailability", EL, Origin::Optional, "Cluster failover (pacemaker, corosync)", "", Ctl::Dnf("highavailability"), ALMA_REPOS),
    k("resilientstorage", "ResilientStorage", EL, Origin::Optional, "Shared and clustered storage (GFS2); gone in the 10 releases", "", Ctl::Dnf("resilientstorage"), ALMA_REPOS),
    k("rt", "RT", EL, Origin::Optional, "The real-time kernel (x86-64)", "", Ctl::Dnf("rt"), ALMA_REPOS),
    k("nfv", "NFV", EL, Origin::Optional, "Real-time for network functions virtualisation (x86-64)", "", Ctl::Dnf("nfv"), ALMA_REPOS),
    k("sap", "SAP", EL, Origin::Optional, "Components for SAP NetWeaver", "", Ctl::Dnf("sap"), ALMA_REPOS),
    k("saphana", "SAP HANA", EL, Origin::Optional, "Components for SAP HANA and S/4HANA", "", Ctl::Dnf("saphana"), ALMA_REPOS),
    k("plus", "Plus", EL, Origin::Optional, "Patched replacements of core packages (a .plus suffix) and extra builds", "replaces packages from BaseOS and AppStream with changed versions", Ctl::Dnf("plus"), ROCKY_REPOS),
    k("security", "Security", &["rocky"], Origin::Optional, "Urgent security fixes ahead of the upstream ones, replaced by the official updates", "", Ctl::Dnf("security"), ROCKY_REPOS),
    k("devel", "Devel", &["rocky"], Origin::Optional, "The build root and i686 packages, unsupported", "Rocky: \"DO NOT LEAVE ENABLED\": turn it off again when done", Ctl::Dnf("devel"), ROCKY_REPOS),
    // ---- CentOS Stream 9 and 10 (centos.repo, centos-addons.repo) and Stream 8 (a file per
    // repository), as the centos-stream-repos package installs them, read on each release's
    // image; CentOS 7's CentOS-Base.repo. 7 and Stream 8 are past their end of life: their
    // mirrors are gone and the vault entry points them at vault.centos.org.
    Known { required: true, only: el8_up, ..k("baseos", "BaseOS", &["centos"], Origin::Default, "The core operating system", "", Ctl::Dnf("baseos"), CENTOS_REPOS) },
    Known { required: true, only: el8_up, ..k("appstream", "AppStream", &["centos"], Origin::Default, "Applications, language runtimes and databases", "", Ctl::Dnf("appstream"), CENTOS_REPOS) },
    Known { only: el9_up, ..k("crb", "CRB (CodeReady Linux Builder)", &["centos"], Origin::Optional, "Libraries and tools for building software; many EPEL packages need it", "", Ctl::Dnf("crb"), CENTOS_REPOS) },
    Known { only: el8, ..k("powertools", "PowerTools", &["centos"], Origin::Optional, "Libraries and tools for building software (CRB's name in Stream 8); many EPEL packages need it", "", Ctl::Dnf("powertools"), CENTOS_REPOS) },
    Known { only: el8_up, ..k("extras-common", "Extras (common)", &["centos"], Origin::Default, "The CentOS SIGs' release packages (centos-release-ceph-*, -gluster*, -nfv-*, -kmods, -hyperscale, -openstack...) and epel-release", "", Ctl::Dnf("extras-common"), CENTOS_REPOS) },
    Known { only: el8, ..k("extras", "Extras", &["centos"], Origin::Default, "Stream 8's extras repository", "", Ctl::Dnf("extras"), CENTOS_REPOS) },
    Known { only: el9_up, ..k("highavailability", "HighAvailability", &["centos"], Origin::Optional, "Cluster failover (pacemaker, corosync)", "", Ctl::Dnf("highavailability"), CENTOS_REPOS) },
    Known { only: el8, ..k("ha", "HighAvailability", &["centos"], Origin::Optional, "Cluster failover (pacemaker, corosync)", "", Ctl::Dnf("ha"), CENTOS_REPOS) },
    Known { only: el8_up, ..k("nfv", "NFV", &["centos"], Origin::Optional, "Real-time for network functions virtualisation", "", Ctl::Dnf("nfv"), CENTOS_REPOS) },
    Known { only: el8_up, ..k("rt", "RT", &["centos"], Origin::Optional, "The real-time kernel", "", Ctl::Dnf("rt"), CENTOS_REPOS) },
    Known { only: el8_up, ..k("resilientstorage", "ResilientStorage", &["centos"], Origin::Optional, "Shared and clustered storage (GFS2)", "", Ctl::Dnf("resilientstorage"), CENTOS_REPOS) },
    Known { required: true, only: el7, ..k("base", "Base", &["centos"], Origin::Default, "CentOS 7's packages as released (7.9.2009)", "", Ctl::Dnf("base"), CENTOS_REPOS) },
    Known { only: el7, ..k("updates", "Updates", &["centos"], Origin::Default, "CentOS 7's updates, the last of them from June 2024", "", Ctl::Dnf("updates"), CENTOS_REPOS) },
    Known { only: el7, ..k("extras", "Extras", &["centos"], Origin::Default, "Additional packages for CentOS 7", "", Ctl::Dnf("extras"), CENTOS_REPOS) },
    Known { only: el7, ..k("centosplus", "CentOSPlus", &["centos"], Origin::Optional, "Replacements of base packages with extra features", "replaces packages from base and updates", Ctl::Dnf("centosplus"), CENTOS_REPOS) },
    Known { only: centos_eol, ..k("vault", "vault.centos.org (end of life)", &["centos"], Origin::Optional, "Points the repositories at vault.centos.org, where the content of CentOS 7 and Stream 8 moved at their end of life: dnf and yum work again (no updates come any more)", "", Ctl::Vault, "https://vault.centos.org/") },
    Known { only: el8_up, ..k("epel", "EPEL (Extra Packages for Enterprise Linux)", &["centos"], Origin::ThirdParty, "Fedora-built extra packages for RHEL's family, which never replace its own; from epel-release in extras-common", "needs CRB (PowerTools on Stream 8), which is turned on with it", Ctl::Third(&third("repo=epel-|/epel/", &["crb", "powertools"], How::Package { pkg: "epel-release" })), "https://docs.fedoraproject.org/en-US/epel/getting-started/") },
    Known { only: el9, ..k("epel-next", "EPEL Next", &["centos"], Origin::ThirdParty, "EPEL packages rebuilt against CentOS Stream 9 where Stream is ahead of RHEL; from epel-next-release (there is none for Stream 10)", "", Ctl::Third(&third("repo=epel-next-", &["epel"], How::Package { pkg: "epel-next-release" })), "https://docs.fedoraproject.org/en-US/epel/epel-about-next/") },
    // ---- RHEL: subscription-manager owns the repositories (redhat.repo is rewritten)
    Known { required: true, ..k("baseos", "BaseOS", &["rhel"], Origin::Default, "The core operating system", "", Ctl::SubMan("rhel-{m}-for-{arch}-baseos-rpms"), RHEL_REPOS) },
    Known { required: true, ..k("appstream", "AppStream", &["rhel"], Origin::Default, "Applications, language runtimes and databases", "", Ctl::SubMan("rhel-{m}-for-{arch}-appstream-rpms"), RHEL_REPOS) },
    k("crb", "CodeReady Linux Builder", &["rhel"], Origin::Optional, "Developer libraries and tools, unsupported; EPEL needs it", "", Ctl::SubMan("codeready-builder-for-rhel-{m}-{arch}-rpms"), "https://docs.fedoraproject.org/en-US/epel/getting-started/"),
    k("highavailability", "High Availability", &["rhel"], Origin::Optional, "The High Availability add-on (a subscription of its own)", "", Ctl::SubMan("rhel-{m}-for-{arch}-highavailability-rpms"), "https://access.redhat.com/solutions/45930"),
    k("resilientstorage", "Resilient Storage", &["rhel"], Origin::Optional, "The Resilient Storage add-on (RHEL 9; discontinued in RHEL 10)", "", Ctl::SubMan("rhel-{m}-for-{arch}-resilientstorage-rpms"), "https://access.redhat.com/solutions/45930"),
    k("rt", "Real Time", &["rhel"], Origin::Optional, "RHEL for Real Time", "", Ctl::SubMan("rhel-{m}-for-{arch}-rt-rpms"), "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux_for_real_time/9/html-single/installing_rhel_9_for_real_time/index"),
    // ---- Third party, RPM
    k("epel", "EPEL (Extra Packages for Enterprise Linux)", EL, Origin::ThirdParty, "Fedora-built extra packages for RHEL's family, which never replace its own; from the distribution's epel-release package", "needs CRB (PowerTools on the 8 releases), which is turned on with it", Ctl::Third(&third("repo=epel-|/epel/|epel.repo.almalinux.org|epel.mirrors.almalinux.org", &["crb", "powertools"], How::Package { pkg: "epel-release" })), "https://docs.fedoraproject.org/en-US/epel/getting-started/"),
    k("epel", "EPEL (Extra Packages for Enterprise Linux)", &["rhel"], Origin::ThirdParty, "Fedora-built extra packages for RHEL, which never replace its own", "needs CodeReady Linux Builder, which is turned on with it", Ctl::Third(&third("repo=epel-|/epel/", &["crb"], How::Keyed { fingerprints: &["94E2 79EB 8D8F 25B2 1810 ADF1 21EA 45AB 2F86 D6A1", "FF8A D134 4597 106E CE81 3B91 8A38 72BF 3228 467C", "7D8D 15CB FC4E 6268 8591 FB26 33D9 8517 E37E D158"], published: true, setup: v::epel_rhel })), "https://fedoraproject.org/security/"),
    k("rpmfusion-free", "RPM Fusion free", &["fedora"], Origin::ThirdParty, "Free software Fedora can't ship (patent-encumbered codecs and the like)", "", Ctl::Third(&third("rpmfusion.org/metalink?repo=free", &[], How::Keyed { fingerprints: &["E9A4 91A3 DE24 7814 E7E0 67EA E06F 8ECD D651 FF2E"], published: true, setup: v::rpmfusion_free })), "https://rpmfusion.org/keys"),
    k("rpmfusion-nonfree", "RPM Fusion nonfree", &["fedora"], Origin::ThirdParty, "Redistributable software that isn't free (drivers, firmware, Steam)", "", Ctl::Third(&third("rpmfusion.org/metalink?repo=nonfree", &[], How::Keyed { fingerprints: &["79BD B88F 9BBF 7391 0FD4 095B 6A2A F961 9484 3C65"], published: true, setup: v::rpmfusion_nonfree })), "https://rpmfusion.org/keys"),
    k("rpmfusion-free", "RPM Fusion free", &["almalinux", "rocky", "rhel", "centos"], Origin::ThirdParty, "Free software RHEL's family can't ship (patent-encumbered codecs and the like)", "needs EPEL, which is set up with it", Ctl::Third(&third("rpmfusion.org/metalink?repo=free", &["epel"], How::Keyed { fingerprints: &["8379 35CD 19E1 23AA 7F8A 8E69 979F 0C69 158B 3811", "EDC0 0FE7 418C 9DF7 EF49 91A4 7403 EA33 2964 58F3", "5FC4 AE73 FC2B 08B9 DFE7 EB99 0C84 89D8 DB85 DDD7"], published: true, setup: v::rpmfusion_free })), "https://rpmfusion.org/keys"),
    k("rpmfusion-nonfree", "RPM Fusion nonfree", &["almalinux", "rocky", "rhel", "centos"], Origin::ThirdParty, "Redistributable software that isn't free (drivers, firmware)", "needs EPEL, which is set up with it", Ctl::Third(&third("rpmfusion.org/metalink?repo=nonfree", &["epel"], How::Keyed { fingerprints: &["CF9F D59F 61D6 6121 46CD AC8E 14B6 792D BDDA 8475", "BB24 128A 4BB3 C335 2C0B 75A2 E417 4E6B AAB2 12EA", "06DE E60A C32C 1F08 1BD5 47DB F447 105D 1BC7 B804"], published: true, setup: v::rpmfusion_nonfree })), "https://rpmfusion.org/keys"),
    k("elrepo", "ELRepo", &["almalinux", "rocky", "rhel", "centos"], Origin::ThirdParty, "Hardware drivers as kernel modules (storage, network, graphics) and newer kernels (kernel-lt, kernel-ml)", "", Ctl::Third(&third("elrepo.org", &[], How::Keyed { fingerprints: &["B8A7 5587 4DA2 40C9 DAC4 E715 5160 0989 EAA3 1D4A", "96C0 104F 6315 4731 1E0B B1AE 309B C305 BAAD AE52"], published: true, setup: v::elrepo })), "https://elrepo.org/wiki/doku.php?id=key"),
    k("docker", "Docker CE", &["fedora", "rhel", "centos"], Origin::ThirdParty, "Docker Engine, its CLI, containerd and the buildx and compose plugins", "", Ctl::Third(&third("download.docker.com", &[], How::Keyed { fingerprints: &["060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35"], published: true, setup: v::docker_rpm })), "https://docs.docker.com/engine/install/fedora/"),
    k("microsoft", "Microsoft packages", &["debian", "ubuntu", "fedora", "rhel", "almalinux", "rocky"], Origin::ThirdParty, "Microsoft's packages: .NET, PowerShell, SQL Server tools, Defender for Endpoint and more", "", Ctl::Third(&third("packages.microsoft.com/*/prod", &[], How::Keyed { fingerprints: &["BC52 8686 B50D 79E3 39D3 721C EB3E 94AD BE12 29CF", "AA86 F75E 427A 19DD 3334 6403 EE4D 7792 F748 182B"], published: true, setup: v::microsoft })), "https://learn.microsoft.com/en-us/linux/packages"),
    k("hashicorp", "HashiCorp", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Terraform, Vault, Consul, Nomad, Packer and HashiCorp's other tools", "", Ctl::Third(&third("releases.hashicorp.com", &[], How::Keyed { fingerprints: &["D55C 0D1A C78A 8D81 26CB 631C FC9C A96A CA02 6560"], published: true, setup: v::hashicorp })), "https://www.hashicorp.com/trust/security"),
    // ---- Third party, apt
    k("chrome", "Google Chrome", &["debian", "ubuntu"], Origin::ThirdParty, "Google Chrome (64-bit x86); Chrome's package keeps this entry up to date once installed", "", Ctl::Third(&third("dl.google.com/linux/chrome", &[], How::Keyed { fingerprints: &["EB4C 1BFD 4F04 2F6D DDCC EC91 7721 F63B D38B 4796"], published: true, setup: v::chrome })), "https://www.google.com/linuxrepositories/"),
    k("pgdg", "PostgreSQL (PGDG)", &["debian", "ubuntu"], Origin::ThirdParty, "Every supported PostgreSQL version and its extensions, from the PostgreSQL project", "", Ctl::Third(&third("apt.postgresql.org", &[], How::Keyed { fingerprints: &["B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8"], published: true, setup: v::pgdg })), "https://www.postgresql.org/download/linux/debian/"),
    k("docker", "Docker CE", &["debian", "ubuntu"], Origin::ThirdParty, "Docker Engine, its CLI, containerd and the buildx and compose plugins", "replaces the distribution's docker.io, containerd and runc (Docker's guide removes them first)", Ctl::Third(&third("download.docker.com", &[], How::Keyed { fingerprints: &["9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C 0EBF CD88"], published: false, setup: v::docker_apt })), "https://docs.docker.com/engine/install/debian/"),
    // ---- Third party, more vendors (each fingerprint re-checked against the vendor's served key on 2026-12-10)
    k("nodejs-24", "Node.js 24 LTS (NodeSource)", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Node.js 24 and npm, built by NodeSource", "replaces the distribution's nodejs and npm; apt: pinned to priority 600 so apt takes it over the distribution's; one NodeSource version at a time", Ctl::Third(&Third { base: "nodesource.com/*_24.x", first: &[], instead: &["nodejs-26"], how: How::Keyed { fingerprints: &["6F71 F525 2828 41EE DAF8 51B4 2F59 B5F9 9B1B E0B4", "242B 8138 31AF 0956 2B6C 46F7 6B88 DA4E 3AF2 8A14"], published: false, setup: v::nodesource_24 } }), "https://github.com/nodesource/distributions"),
    k("nodejs-26", "Node.js 26 LTS (NodeSource)", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Node.js 26 and npm, built by NodeSource", "replaces the distribution's nodejs and npm; apt: pinned to priority 600 so apt takes it over the distribution's; one NodeSource version at a time", Ctl::Third(&Third { base: "nodesource.com/*_26.x", first: &[], instead: &["nodejs-24"], how: How::Keyed { fingerprints: &["6F71 F525 2828 41EE DAF8 51B4 2F59 B5F9 9B1B E0B4", "242B 8138 31AF 0956 2B6C 46F7 6B88 DA4E 3AF2 8A14"], published: false, setup: v::nodesource_26 } }), "https://github.com/nodesource/distributions"),
    Known { series: &["18", "17", "16", "15", "14"], ..k("pgdg", "PostgreSQL (PGDG)", &["fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "PostgreSQL (postgresqlNN-server: 18, 17, 16, 15 or 14) and its extensions, from the PostgreSQL project", "on the 8 releases the distribution's postgresql module is turned off first (and reset when it is removed)", Ctl::Third(&Third { base: "download.postgresql.org/pub/repos/yum", first: &[], instead: &[], how: How::Keyed { fingerprints: &["D4BF 08AE 67A0 B4C7 A1DB CCD2 40BC A2B4 08B4 0D20", "B031 F89F C983 E982 6290 6B6E 177B 343B B973 8825"], published: false, setup: v::pgdg_rpm } }), "https://www.postgresql.org/download/linux/redhat/") },
    Known { series: &["11.8", "11.4", "10.11", "12.3"], ..k("mariadb", "MariaDB", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "MariaDB Community Server and its tools, from MariaDB (series 11.8, 11.4, 10.11 or 12.3)", "replaces the distribution's mariadb and mysql packages; can't be on with MySQL's repository", Ctl::Third(&Third { base: "mariadb.com/repo|mariadb.org", first: &[], instead: &["mysql"], how: How::Keyed { fingerprints: &["177F 4010 FE56 CA33 3630 0305 F165 6F24 C74C D1D8"], published: true, setup: v::mariadb } }), "https://mariadb.com/kb/en/gpg/") },
    Known { series: &["8.4", "9.7"], ..k("mysql", "MySQL", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "MySQL Community Server and MySQL's tools (Shell, Router), from Oracle (the 8.4 or 9.7 long-term series)", "rpm: the dnf repository's metadata isn't signed (each package is); rpm: on the 8 releases the mysql module is turned off first; can't be on with MariaDB's repository", Ctl::Third(&Third { base: "repo.mysql.com", first: &[], instead: &["mariadb"], how: How::Keyed { fingerprints: &["BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C"], published: true, setup: v::mysql } }), "https://dev.mysql.com/doc/refman/8.4/en/checking-gpg-signature.html") },
    k("redis", "Redis", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Redis Open Source, from Redis", "rpm: the dnf repository's metadata isn't signed (each package is); replaces the distribution's redis or valkey-compat-redis", Ctl::Third(&Third { base: "packages.redis.io", first: &[], instead: &[], how: How::Keyed { fingerprints: &["7D18 B311 8601 AE8E 7164 060C 1DAF BC58 6C45 B649", "5DAA 5A7F CE74 50B9 03D3 2E37 2943 3865 E939 2AB4"], published: true, setup: v::redis } }), "https://redis.io/docs/latest/operate/oss_and_stack/install/install-stack/"),
    k("mongodb", "MongoDB 9.0", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "MongoDB Community Server 9.0 and its tools, from MongoDB", "each major version has its own key and repository; MongoDB's licence is the SSPL", Ctl::Third(&Third { base: "repo.mongodb.org", first: &[], instead: &[], how: How::Keyed { fingerprints: &["B3B4 2B6C 39E5 CDDE C0A2 7E3C F366 D55B 602E 502D"], published: false, setup: v::mongodb } }), "https://www.mongodb.com/docs/manual/administration/install-community-linux/"),
    k("nginx", "nginx (nginx.org)", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "nginx's own stable builds, newer than the distribution's, with its modules", "replaces the distribution's nginx; apt: pinned to priority 900 so apt takes it over the distribution's", Ctl::Third(&Third { base: "nginx.org/packages", first: &[], instead: &[], how: How::Keyed { fingerprints: &["573B FD6B 3D8F BC64 1079 A6AB ABF5 BD82 7BD9 BF62", "8540 A6F1 8833 A80E 9C16 53A4 2FD2 1310 B49F 6B46", "9E9B E90E ACBC DE69 FE9B 204C BCDC D8A3 8D88 A2B3"], published: true, setup: v::nginx } }), "https://nginx.org/en/linux_packages.html"),
    k("php", "PHP (Remi's safe repository)", &["rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Current PHP versions (php84, php85 and their extensions) installed beside the distribution's, from Remi Collet", "needs EPEL, which is set up with it", Ctl::Third(&Third { base: "remirepo.net", first: &["epel"], instead: &[], how: How::Keyed { fingerprints: &["6B38 FEA7 231F 87F5 2B9C A9D8 5550 9759 5F11 735A", "B1AB F71E 14C9 D748 97E1 98A8 B195 27F1 478F 8947", "CF1D F005 7CE8 5DFF 5B2F 2A37 C2FD 3B2C 2A09 48E4"], published: true, setup: v::remi } }), "https://rpms.remirepo.net/KEYS.txt"),
    k("php", "PHP (deb.sury.org)", &["debian"], Origin::ThirdParty, "Every supported PHP version and its extensions, built by Ondřej Surý (Debian's PHP maintainer)", "replaces Debian's PHP packages of the same names", Ctl::Third(&Third { base: "packages.sury.org/php", first: &[], instead: &[], how: How::Keyed { fingerprints: &["1505 8500 A023 5D97 F5D1 0063 B188 E2B6 95BD 4743"], published: false, setup: v::sury } }), "https://packages.sury.org/php/README.txt"),
    k("php", "PHP (ondrej/php PPA)", &["ubuntu"], Origin::ThirdParty, "Every supported PHP version and its extensions, built by Ondřej Surý", "a PPA: one person's builds; replaces Ubuntu's PHP packages of the same names", Ctl::Third(&Third { base: "launchpadcontent.net/ondrej/php|launchpad.net/ondrej/php", first: &[], instead: &[], how: How::Keyed { fingerprints: &["B8DC 7E53 9466 56EF BCE4 C1DD 71DA EAAB 4AD4 CAB6"], published: false, setup: v::ondrej } }), "https://launchpad.net/~ondrej/+archive/ubuntu/php"),
    // Plex moved to repo.plex.tv with 1.43.0 and a new key: InRelease there verified good with
    // PlexSign.v2.key (primary 6EFF EB47 ... 0B9C FFDE, signing subkey B406 F089 ... E7AF D573)
    k("plex", "Plex Media Server", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Plex Media Server, from Plex's own repository", "the old downloads.plex.tv/repo address no longer works: turn that source off", Ctl::Third(&third("repo.plex.tv", &[], How::Keyed { fingerprints: &["6EFF EB47 8A65 59D7 5C7C 4FE7 06C5 2179 0B9C FFDE"], published: false, setup: v::plex })), "https://support.plex.tv/articles/235974187-enable-repository-updating-for-supported-linux-server-distributions/"),
    k("grafana", "Grafana", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Grafana (OSS and Enterprise), Loki, Alloy and Grafana's other agents", "", Ctl::Third(&Third { base: "apt.grafana.com|rpm.grafana.com", first: &[], instead: &[], how: How::Keyed { fingerprints: &["B53A E77B ADB6 30A6 8304 6005 963F A277 1045 8545"], published: false, setup: v::grafana } }), "https://grafana.com/docs/grafana/latest/setup-grafana/installation/debian/"),
    Known { series: &["9.x", "8.x"], ..k("elastic", "Elastic", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Elasticsearch, Kibana, Logstash and the Beats (9.x or 8.x), from Elastic", "Elastic ships its .repo turned off, so upgrades happen only when asked: turn it off in Sources after installing for the same", Ctl::Third(&Third { base: "artifacts.elastic.co/packages", first: &[], instead: &[], how: How::Keyed { fingerprints: &["4609 5ACC 8548 582C 1A26 99A9 D27D 666C D88E 42B4"], published: true, setup: v::elastic } }), "https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-with-debian-package") },
    k("zabbix", "Zabbix 7.0 LTS", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Zabbix server, proxy, web front end and agents (7.0 LTS), from Zabbix", "rpm: on RHEL's family EPEL has zabbix packages too: Zabbix's docs add excludepkgs=zabbix* to EPEL's [epel] section", Ctl::Third(&Third { base: "repo.zabbix.com", first: &[], instead: &[], how: How::Keyed { fingerprints: &["4C3D 6F2C C75F 5146 754F C374 D913 219A B533 3005"], published: false, setup: v::zabbix } }), "https://www.zabbix.com/documentation/7.0/en/manual/installation/install_from_packages"),
    k("netdata", "Netdata", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "The Netdata monitoring agent, from Netdata", "rpm: needs EPEL on RHEL's family, which is set up with it", Ctl::Third(&Third { base: "repository.netdata.cloud/repos/stable", first: &["epel"], instead: &[], how: How::Keyed { fingerprints: &["6E15 5DC1 5390 6B73 765A 74A9 9DD4 A74C ECFA 8F4F"], published: true, setup: v::netdata } }), "https://learn.netdata.cloud/docs/netdata-agent/installation/linux/native-linux-distribution-packages"),
    k("wazuh", "Wazuh 4.x", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "The Wazuh agent, manager, indexer and dashboard (4.x), from Wazuh", "Wazuh advises turning it off once the agent is installed, so an upgrade can't move the agent past the manager's version", Ctl::Third(&Third { base: "packages.wazuh.com", first: &[], instead: &[], how: How::Keyed { fingerprints: &["0DCF CA55 47B1 9D2A 6099 5060 96B3 EE5F 2911 1145"], published: false, setup: v::wazuh } }), "https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html"),
    k("falco", "Falco", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Falco, the CNCF runtime security engine (syscall rules), from the Falco project", "rpm: the dnf repository's metadata isn't signed (each package is); its kernel-module driver needs the kernel headers, the modern eBPF one doesn't", Ctl::Third(&Third { base: "download.falco.org", first: &[], instead: &[], how: How::Keyed { fingerprints: &["478B 2FBB C75F 4237 B731 DA43 6510 6822 B35B 1B1F"], published: true, setup: v::falco } }), "https://falco.org/docs/setup/packages/"),
    k("trivy", "Trivy", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Trivy, Aqua Security's scanner for vulnerabilities, misconfigurations and secrets", "rpm: the dnf repository's metadata isn't signed (each package is)", Ctl::Third(&Third { base: "aquasecurity.github.io/trivy-repo|get.trivy.dev", first: &[], instead: &[], how: How::Keyed { fingerprints: &["825A D903 6F7C 850E 6A6F ED49 35B8 ACA4 4FD9 CA9F"], published: false, setup: v::trivy } }), "https://trivy.dev/docs/latest/getting-started/installation/"),
    k("tailscale", "Tailscale", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "The Tailscale client and daemon (WireGuard mesh VPN), from Tailscale", "", Ctl::Third(&Third { base: "pkgs.tailscale.com", first: &[], instead: &[], how: How::Keyed { fingerprints: &["2596 A99E AAB3 3821 893C 0A79 458C A832 957F 5868"], published: false, setup: v::tailscale } }), "https://tailscale.com/kb/1031/install-linux"),
    Known { series: &["1.37", "1.36", "1.35"], ..k("kubernetes", "Kubernetes", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "kubeadm, kubelet, kubectl and cri-tools for one Kubernetes minor version (1.37, 1.36 or 1.35, those the project supports), from the Kubernetes project's pkgs.k8s.io", "one repository per minor version; rpm: dnf installs them only with --disableexcludes=kubernetes; apt: hold them so an upgrade doesn't move them (apt-mark hold kubelet kubeadm kubectl); the project renews its short-lived key: refresh it (ctrlpanel pkg repo refresh kubernetes)", Ctl::Third(&Third { base: "pkgs.k8s.io", first: &[], instead: &[], how: How::Keyed { fingerprints: &["DE15 B144 86CD 377B 9E87 6E1A 2346 54DA 9A29 6436"], published: false, setup: v::kubernetes } }), "https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/install-kubeadm/") },
    k("gitlab-runner", "GitLab Runner", &["debian", "ubuntu", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "GitLab Runner, which runs GitLab CI/CD jobs, from GitLab", "", Ctl::Third(&Third { base: "packages.gitlab.com/runner/gitlab-runner", first: &[], instead: &[], how: How::Keyed { fingerprints: &["F640 3F65 44A3 8863 DAA0 B6E0 3F01 618A 5131 2F3F", "931D A69C FA3A FEBB C97D AA8C 6C57 C29C 6BA7 5A4E"], published: true, setup: v::gitlab_runner } }), "https://docs.gitlab.com/omnibus/update/package_signatures/"),
    k("jenkins", "Jenkins LTS", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "The Jenkins automation server (LTS), from the Jenkins project", "needs Java 21 (openjdk-21-jre, java-21-openjdk), which its package doesn't pull in", Ctl::Third(&Third { base: "pkg.jenkins.io", first: &[], instead: &[], how: How::Keyed { fingerprints: &["5E38 6EAD B55F 0150 4CAE 8BCF 7198 F4B7 14AB FC68"], published: true, setup: v::jenkins } }), "https://pkg.jenkins.io/debian-stable/"),
    // ---- Third party, Arch
    k("chaotic-aur", "Chaotic-AUR", &["arch", "cachyos"], Origin::ThirdParty, "Automatically built, signed packages from the AUR", "only a 64-bit key ID is published (3056513887B78AEB), not the full fingerprint, so ctrlpanel can't check the key: follow https://aur.chaotic.cx/docs", Ctl::Info, "https://aur.chaotic.cx/docs"),

    // ---- Arch Linux: https://wiki.archlinux.org/title/Official_repositories; the shipped
    // pacman.conf: https://gitlab.archlinux.org/archlinux/packaging/packages/pacman/-/blob/main/pacman.conf
    Known {
        id: "core",
        name: "core",
        distros: &["arch", "cachyos"],
        origin: Origin::Default,
        default_in: &[],
        required: true,
        only: always,
        series: &[],
        about: "Packages for booting, networking, building packages, file systems and setup; the base system",
        warn: "",
        ctl: Ctl::Pacman { section: "core", include: "/etc/pacman.d/mirrorlist", before: &["extra-testing", "extra"], needs: &[] },
        source: "https://wiki.archlinux.org/title/Official_repositories#core",
    },
    Known {
        id: "extra",
        name: "extra",
        distros: &["arch", "cachyos"],
        origin: Origin::Default,
        default_in: &[],
        required: true,
        only: always,
        series: &[],
        about: "Everything that isn't in core (holds the former community repository since 2023)",
        warn: "",
        ctl: Ctl::Pacman { section: "extra", include: "/etc/pacman.d/mirrorlist", before: &["multilib-testing", "multilib"], needs: &[] },
        source: "https://wiki.archlinux.org/title/Official_repositories#extra",
    },
    Known {
        id: "multilib",
        name: "multilib",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "32-bit software and libraries for 64-bit systems (Steam, Wine), installed in /usr/lib32",
        warn: "before turning it off, remove the packages installed from it",
        ctl: Ctl::Pacman { section: "multilib", include: "/etc/pacman.d/mirrorlist", before: &[], needs: &[] },
        source: "https://wiki.archlinux.org/title/Official_repositories#multilib",
    },
    Known {
        id: "core-testing",
        name: "core-testing",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Candidates for core, before they move there (pre-release versions)",
        warn: "testing: the system may break after an update; only for experienced users. Turned on and off together with extra-testing",
        ctl: Ctl::Pacman { section: "core-testing", include: "/etc/pacman.d/mirrorlist", before: &["core"], needs: &["extra-testing"] },
        source: "https://wiki.archlinux.org/title/Official_repositories#Testing_repositories",
    },
    Known {
        id: "extra-testing",
        name: "extra-testing",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Candidates for extra, before they move there (pre-release versions)",
        warn: "testing: the system may break after an update; only for experienced users. Turned on and off together with core-testing",
        ctl: Ctl::Pacman { section: "extra-testing", include: "/etc/pacman.d/mirrorlist", before: &["extra"], needs: &["core-testing"] },
        source: "https://wiki.archlinux.org/title/Official_repositories#Testing_repositories",
    },
    Known {
        id: "multilib-testing",
        name: "multilib-testing",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Candidates for multilib, before they move there",
        warn: "testing: the system may break after an update. Needs core-testing and extra-testing, which are turned on with it",
        ctl: Ctl::Pacman { section: "multilib-testing", include: "/etc/pacman.d/mirrorlist", before: &["multilib"], needs: &["core-testing", "extra-testing"] },
        source: "https://wiki.archlinux.org/title/Official_repositories#Testing_repositories",
    },
    Known {
        id: "gnome-unstable",
        name: "gnome-unstable",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "GNOME pre-releases (alpha, beta, release candidates), before they move to extra-testing",
        warn: "unstable: needs core-testing and extra-testing, which are turned on with it; it goes above them",
        ctl: Ctl::Pacman { section: "gnome-unstable", include: "/etc/pacman.d/mirrorlist", before: &["kde-unstable", "core-testing", "core"], needs: &["core-testing", "extra-testing"] },
        source: "https://wiki.archlinux.org/title/Official_repositories#gnome-unstable",
    },
    Known {
        id: "kde-unstable",
        name: "kde-unstable",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "The latest beta or release candidate of KDE Plasma and its applications",
        warn: "unstable: needs core-testing and extra-testing, which are turned on with it; it goes above them",
        ctl: Ctl::Pacman { section: "kde-unstable", include: "/etc/pacman.d/mirrorlist", before: &["gnome-unstable", "core-testing", "core"], needs: &["core-testing", "extra-testing"] },
        source: "https://wiki.archlinux.org/title/Official_repositories#kde-unstable",
    },
    Known {
        id: "staging",
        name: "core-staging, extra-staging",
        distros: &["arch", "cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Packages in the middle of a rebuild, for Arch's developers",
        warn: "the Arch wiki: \"Do not enable the staging repositories for any reason. Your system will unquestionably break.\" ctrlpanel won't",
        ctl: Ctl::Info,
        source: "https://wiki.archlinux.org/title/Official_repositories#Staging_repositories",
    },
    // ---- CachyOS: https://wiki.cachyos.org/features/optimized_repos/
    Known {
        id: "cachyos",
        name: "cachyos",
        distros: &["cachyos"],
        origin: Origin::Default,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "CachyOS's own packages for any x86-64 CPU, including its fork of pacman; above Arch's repositories",
        warn: "CachyOS's tiers are switched with its own tool (cachyos-repo.sh), which reinstalls the packages; ctrlpanel only shows them",
        ctl: Ctl::Info,
        source: "https://wiki.cachyos.org/features/optimized_repos/",
    },
    Known {
        id: "cachyos-v3",
        name: "cachyos-v3, cachyos-core-v3, cachyos-extra-v3",
        distros: &["cachyos"],
        origin: Origin::Default,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Packages rebuilt for x86-64-v3 CPUs (AVX2), set up by the installer when the CPU has it",
        warn: "CachyOS's tiers are switched with its own tool (cachyos-repo.sh), which reinstalls the packages; ctrlpanel only shows them",
        ctl: Ctl::Info,
        source: "https://wiki.cachyos.org/features/optimized_repos/",
    },
    Known {
        id: "cachyos-v4",
        name: "cachyos-v4, cachyos-core-v4, cachyos-extra-v4",
        distros: &["cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Packages rebuilt for x86-64-v4 CPUs (AVX-512); Intel 12th generation and later report v4 but can't run it",
        warn: "CachyOS's tiers are switched with its own tool (cachyos-repo.sh), which reinstalls the packages; ctrlpanel only shows them",
        ctl: Ctl::Info,
        source: "https://wiki.cachyos.org/features/optimized_repos/",
    },
    Known {
        id: "cachyos-znver4",
        name: "cachyos-znver4, cachyos-core-znver4, cachyos-extra-znver4",
        distros: &["cachyos"],
        origin: Origin::Optional,
        default_in: &[],
        required: false,
        only: always,
        series: &[],
        about: "Packages rebuilt for AMD Zen 4 and Zen 5 CPUs, set up by the installer on those",
        warn: "CachyOS's tiers are switched with its own tool (cachyos-repo.sh), which reinstalls the packages; ctrlpanel only shows them",
        ctl: Ctl::Info,
        source: "https://wiki.cachyos.org/features/optimized_repos/",
    },
];

/// A pacman.conf directive a repository section holds (pacman.conf(5), REPOSITORY SECTIONS).
fn pacman_directive(l: &str) -> bool {
    let t = l.trim_start_matches(|c: char| c == '#' || c.is_whitespace());
    ["Include", "Server", "SigLevel", "Usage", "CacheServer"].iter().any(|k| t.strip_prefix(k).is_some_and(|r| r.trim_start().starts_with('=')))
}

/// A section header in pacman.conf, commented out or not: its name.
fn pacman_header(l: &str) -> Option<&str> {
    l.trim_start_matches(|c: char| c == '#' || c.is_whitespace()).trim_end().strip_prefix('[')?.strip_suffix(']')
}

/// Whether section `name` is on (uncommented) in pacman.conf: Some(true), off (commented out):
/// Some(false), or not there at all: None.
pub fn pacman_state(text: &str, name: &str) -> Option<bool> {
    let mut seen = None;
    for l in text.lines() {
        if pacman_header(l) == Some(name) {
            if !l.trim_start().starts_with('#') {
                return Some(true);
            }
            seen = Some(false);
        }
    }
    seen
}

/// pacman.conf with section `name` turned on or off. On uncomments its header and its
/// directives (not other comments); a section that isn't there is added, with `include`, above
/// the first of `before` that is (testing repositories must come before the ones they test).
/// Off comments the header and its directives out.
pub fn pacman_set(text: &str, name: &str, on: bool, include: &str, before: &[&str]) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let state = pacman_state(text, name);
    match (state, on) {
        (Some(true), true) => return Err(format!("[{name}] is already on")),
        (Some(false) | None, false) => return Err(format!("[{name}] is already off")),
        _ => {}
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 3);
    if state.is_none() {
        // add it above the first section it must precede, or at the end
        let at = lines.iter().position(|l| pacman_header(l).is_some_and(|h| before.contains(&h)));
        let block = [format!("[{name}]"), format!("Include = {include}"), String::new()];
        match at {
            Some(i) => {
                out.extend(lines[..i].iter().map(|s| s.to_string()));
                out.extend(block);
                out.extend(lines[i..].iter().map(|s| s.to_string()));
            }
            None => {
                out.extend(lines.iter().map(|s| s.to_string()));
                if out.last().is_some_and(|l| !l.trim().is_empty()) {
                    out.push(String::new());
                }
                out.extend(block.into_iter().take(2));
            }
        }
        return Ok(out.join("\n") + "\n");
    }
    // the header that matters: the uncommented one to turn off, the first commented one to turn on
    let h = lines.iter().position(|l| pacman_header(l) == Some(name) && (l.trim_start().starts_with('#') == on)).ok_or("section not found")?;
    for (i, l) in lines.iter().enumerate() {
        let inside = i > h && lines[h + 1..=i].iter().all(|x| !x.trim().is_empty() && pacman_header(x).is_none());
        let bare = l.trim_start().trim_start_matches('#').trim_start();
        if i == h || (inside && pacman_directive(l)) {
            out.push(if on { bare.to_string() } else if l.trim_start().starts_with('#') { l.to_string() } else { format!("#{l}") });
        } else {
            out.push(l.to_string());
        }
    }
    Ok(out.join("\n") + "\n")
}

/// The pockets a release's archive is split into (Debian and Ubuntu name them `<codename>-…`).
const POCKETS: [&str; 5] = ["updates", "security", "backports", "proposed", "proposed-updates"];

/// The components Debian's and Ubuntu's archives are divided into.
const COMPONENTS: [&str; 7] = ["main", "contrib", "non-free", "non-free-firmware", "restricted", "universe", "multiverse"];

/// Whether an apt entry is the distribution's own archive (any mirror of it) for release
/// `codename`: its URI ends in /debian, /debian-security, /ubuntu or /ubuntu-ports, it isn't a
/// Launchpad PPA (those end in /ubuntu too), every suite is the release or one of its pockets,
/// and every component is one of the archive's. Third-party entries (Docker's /linux/debian
/// with `stable`, their own suites) and Ubuntu Pro's ESM suites don't match.
pub fn apt_archive(uri: &str, suites: &[&str], comps: &[&str], codename: &str) -> bool {
    let u = uri.trim_end_matches('/');
    let host = u.split("://").nth(1).unwrap_or(u).split('/').next().unwrap_or("");
    let last = u.rsplit('/').next().unwrap_or("");
    !codename.is_empty()
        && !suites.is_empty()
        && !comps.is_empty()
        && comps.iter().all(|c| COMPONENTS.contains(c))
        && ["debian", "debian-security", "ubuntu", "ubuntu-ports"].contains(&last)
        && !host.contains("launchpad")
        && suites.iter().all(|s| *s == codename || s.strip_prefix(codename).and_then(|r| r.strip_prefix('-')).is_some_and(|p| POCKETS.contains(&p)))
}

/// What an apt edit changes: a component in every archive entry, or a pocket (suite) next to
/// the release's own suite.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AptPart<'a> {
    /// A component (contrib, universe, ...), in every entry of the archive.
    Component(&'a str),
    /// A suite (bookworm-backports, noble-proposed, ...), in the entries that carry the release itself.
    Suite(&'a str),
}

/// `text`, a deb822 `.sources` file (`deb822` true) or a one-line `.list` file, with `part` added
/// or removed in the entries of release `codename`'s archive, and how many entries changed.
/// deb822: the Components or Suites field of each matching stanza. One-line: components at the
/// end of each matching line; a suite as a copy of the release's line with the suite changed
/// (added after it), or the lines of that suite taken out. Commented-out entries are left alone;
/// a component isn't removed where it is the entry's last.
#[cfg(test)]
pub fn apt_edit(text: &str, deb822: bool, part: AptPart, add: bool, codename: &str) -> (String, usize) {
    apt_edit_skip(text, deb822, part, add, codename, &[])
}

/// `apt_edit`, leaving out the entries of `foreign` (see `foreign_uris`).
pub fn apt_edit_skip(text: &str, deb822: bool, part: AptPart, add: bool, codename: &str, foreign: &[String]) -> (String, usize) {
    let mut out: Vec<String> = Vec::new();
    let mut n = 0;
    if deb822 {
        // stanzas: runs of non-blank lines
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            if lines[i].trim().is_empty() {
                out.push(lines[i].to_string());
                i += 1;
                continue;
            }
            let start = i;
            while i < lines.len() && !lines[i].trim().is_empty() {
                i += 1;
            }
            let st = &lines[start..i];
            let field = |k: &str| st.iter().position(|l| !l.starts_with('#') && l.split_once(':').is_some_and(|(f, _)| f.trim().eq_ignore_ascii_case(k)));
            let value = |j: Option<usize>| j.map(|j| st[j].split_once(':').map_or("", |(_, v)| v.trim()).to_string()).unwrap_or_default();
            let (uris, suites, comps) = (value(field("URIs")), value(field("Suites")), value(field("Components")));
            let sv: Vec<&str> = suites.split_whitespace().collect();
            let cv: Vec<&str> = comps.split_whitespace().collect();
            let enabled = !matches!(value(field("Enabled")).to_ascii_lowercase().as_str(), "no" | "false" | "0");
            // a field continued on the next line (a leading blank) isn't edited
            let continued = |j: usize| st.get(j + 1).is_some_and(|l| l.starts_with([' ', '\t']));
            let target = match part {
                AptPart::Component(_) => field("Components"),
                AptPart::Suite(_) => field("Suites").filter(|_| sv.contains(&codename)),
            };
            let matching = enabled && uris.split_whitespace().any(|u| archive_in(u, &sv, &cv, codename, foreign));
            let mut st: Vec<String> = st.iter().map(|s| s.to_string()).collect();
            if let (true, Some(j)) = (matching, target)
                && !continued(j)
            {
                let (key, val) = st[j].split_once(':').map(|(k, v)| (k.to_string(), v.trim().to_string())).unwrap_or_default();
                let mut words: Vec<String> = val.split_whitespace().map(str::to_string).collect();
                let w = match part {
                    AptPart::Component(w) | AptPart::Suite(w) => w,
                };
                let had = words.iter().any(|x| x == w);
                if add && !had {
                    words.push(w.to_string());
                } else if !add && had && words.len() > 1 {
                    words.retain(|x| x != w);
                }
                let new = format!("{key}: {}", words.join(" "));
                if new != st[j] && (had != add) {
                    st[j] = new;
                    n += 1;
                }
            }
            out.extend(st);
        }
        return (out.join("\n") + if text.ends_with('\n') || text.is_empty() { "\n" } else { "" }, n);
    }
    // one-line: deb [options] uri suite component...
    let parse = |l: &str| -> Option<(String, String, String, Vec<String>)> {
        let t = l.trim();
        let (kind, rest) = t.split_once(char::is_whitespace)?;
        if kind != "deb" && kind != "deb-src" {
            return None;
        }
        let rest = rest.trim();
        let (opts, rest) = if rest.starts_with('[') { rest.split_once(']').map(|(o, r)| (format!("{o}] "), r.trim()))? } else { (String::new(), rest) };
        let w: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
        (w.len() >= 2).then(|| (format!("{kind} {opts}"), w[0].clone(), w[1].clone(), w[2..].to_vec()))
    };
    let lines: Vec<&str> = text.lines().collect();
    for l in &lines {
        let active = !l.trim_start().starts_with('#');
        let p = parse(l).filter(|(_, uri, suite, comps)| active && archive_in(uri, &[suite.as_str()], &comps.iter().map(String::as_str).collect::<Vec<_>>(), codename, foreign));
        match (part, p) {
            (AptPart::Component(w), Some((head, uri, suite, mut comps))) => {
                // components can be spread over several lines of one suite (Ubuntu 22.04's
                // sources.list): added once per suite, to its first line; removed from every line,
                // a line holding only it commented out
                let group = |x: &str| parse(x).filter(|(h, u, s2, _)| !x.trim_start().starts_with('#') && *h == head && *u == uri && *s2 == suite);
                let had = comps.iter().any(|c| c == w);
                let first = lines.iter().position(|x| group(x).is_some()).is_some_and(|i| std::ptr::eq(lines[i], *l));
                let group_has = lines.iter().filter_map(|x| group(x)).any(|(_, _, _, c)| c.iter().any(|c| c == w));
                if add && first && !group_has {
                    comps.push(w.to_string());
                    out.push(format!("{head}{uri} {suite} {}", comps.join(" ")));
                    n += 1;
                } else if !add && had && comps.len() > 1 {
                    comps.retain(|c| c != w);
                    out.push(format!("{head}{uri} {suite} {}", comps.join(" ")));
                    n += 1;
                } else if !add && had {
                    out.push(format!("# {}", l.trim_start()));
                    n += 1;
                } else {
                    out.push(l.to_string());
                }
            }
            (AptPart::Suite(w), Some((head, uri, suite, comps))) => {
                if !add && suite == w {
                    out.push(format!("# {}", l.trim_start()));
                    n += 1;
                    continue;
                }
                out.push(l.to_string());
                // added after the release's own line, unless that suite is there already
                let there = lines.iter().any(|x| parse(x).is_some_and(|(h, u, s, _)| !x.trim_start().starts_with('#') && h == head && u == uri && s == w));
                if add && suite == codename && !there {
                    out.push(format!("{head}{uri} {w} {}", comps.join(" ")));
                    n += 1;
                }
            }
            _ => out.push(l.to_string()),
        }
    }
    (out.join("\n") + if text.ends_with('\n') || text.is_empty() { "\n" } else { "" }, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// dnf's notes (unsigned metadata, EPEL, the EL 8 module) on the RHEL family only.
    #[test]
    fn notes_for_the_family() {
        let k = |id: &str| KNOWN.iter().find(|k| k.id == id).unwrap();
        assert_eq!(k("trivy").warn_for(Family::Debian), "");
        assert_eq!(k("trivy").warn_for(Family::Rhel), "the dnf repository's metadata isn't signed (each package is)");
        assert_eq!(k("falco").warn_for(Family::Debian), "its kernel-module driver needs the kernel headers, the modern eBPF one doesn't");
        assert_eq!(k("mysql").warn_for(Family::Debian), "can't be on with MariaDB's repository");
        assert!(k("mysql").warn_for(Family::Rhel).contains("on the 8 releases the mysql module is turned off first"));
        assert_eq!(k("netdata").warn_for(Family::Debian), "");
        // apt's pinning and holds on Debian and Ubuntu only, dnf's excludes on the RHEL family only
        assert_eq!(k("nodejs-24").warn_for(Family::Rhel), "replaces the distribution's nodejs and npm; one NodeSource version at a time");
        assert!(k("nodejs-24").warn_for(Family::Debian).contains("pinned to priority 600"));
        assert!(!k("nginx").warn_for(Family::Rhel).contains("apt"));
        let kube = |f| k("kubernetes").warn_for(f);
        assert!(kube(Family::Rhel).contains("--disableexcludes") && !kube(Family::Rhel).contains("apt-mark"));
        assert!(kube(Family::Debian).contains("apt-mark hold") && !kube(Family::Debian).contains("dnf"));
        // every entry: no tag left in what is shown, and nothing about dnf off the RHEL family
        for e in KNOWN {
            for f in [Family::Debian, Family::Rhel, Family::Arch] {
                let w = e.warn_for(f);
                assert!(!w.contains("rpm: ") && !w.contains("apt: "), "{}: {w}", e.id);
                assert!(f == Family::Rhel || !w.contains("the dnf repository"), "{}: {w}", e.id);
            }
        }
    }

    /// CentOS 7's CentOS-Base.repo and CentOS-CR.repo, and CentOS Stream 8's BaseOS,
    /// Extras-common and HighAvailability files, as the images ship them.
    const C7_BASE: &str = r#"# CentOS-Base.repo
#
# The mirror system uses the connecting IP address of the client and the
# update status of each mirror to pick mirrors that are updated to and
# geographically close to the client.  You should use this for CentOS updates
# unless you are manually picking other mirrors.
#
# If the mirrorlist= does not work for you, as a fall back you can try the 
# remarked out baseurl= line instead.
#
#

[base]
name=CentOS-$releasever - Base
mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=os&infra=$infra
#baseurl=http://mirror.centos.org/centos/$releasever/os/$basearch/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7

#released updates 
[updates]
name=CentOS-$releasever - Updates
mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=updates&infra=$infra
#baseurl=http://mirror.centos.org/centos/$releasever/updates/$basearch/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7

#additional packages that may be useful
[extras]
name=CentOS-$releasever - Extras
mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=extras&infra=$infra
#baseurl=http://mirror.centos.org/centos/$releasever/extras/$basearch/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7

#additional packages that extend functionality of existing packages
[centosplus]
name=CentOS-$releasever - Plus
mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=centosplus&infra=$infra
#baseurl=http://mirror.centos.org/centos/$releasever/centosplus/$basearch/
gpgcheck=1
enabled=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7

"#;
    const C7_CR: &str = r#"# CentOS-CR.repo
#
# The Continuous Release ( CR )  repository contains rpms that are due in the next
# release for a specific CentOS Version ( eg. next release in CentOS-7 ); these rpms
# are far less tested, with no integration checking or update path testing having
# taken place. They are still built from the upstream sources, but might not map 
# to an exact upstream distro release.
#
# These packages are made available soon after they are built, for people willing 
# to test their environments, provide feedback on content for the next release, and
# for people looking for early-access to next release content.
#
# The CR repo is shipped in a disabled state by default; its important that users 
# understand the implications of turning this on. 
#
# NOTE: We do not use a mirrorlist for the CR repos, to ensure content is available
#       to everyone as soon as possible, and not need to wait for the external
#       mirror network to seed first. However, many local mirrors will carry CR repos
#       and if desired you can use one of these local mirrors by editing the baseurl
#       line in the repo config below.
#

[cr]
name=CentOS-$releasever - cr
baseurl=http://mirror.centos.org/centos/$releasever/cr/$basearch/
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
enabled=0
"#;
    const C8_BASEOS: &str = r#"# CentOS-Stream-BaseOS.repo
#
# The mirrorlist system uses the connecting IP address of the client and the
# update status of each mirror to pick current mirrors that are geographically
# close to the client.  You should use this for CentOS updates unless you are
# manually picking other mirrors.
#
# If the mirrorlist does not work for you, you can try the commented out
# baseurl line instead.

[baseos]
name=CentOS Stream $releasever - BaseOS
mirrorlist=http://mirrorlist.centos.org/?release=$stream&arch=$basearch&repo=BaseOS&infra=$infra
#baseurl=http://mirror.centos.org/$contentdir/$stream/BaseOS/$basearch/os/
gpgcheck=1
enabled=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial
"#;
    const C8_EXTRAS_COMMON: &str = r#"# CentOS-Stream-Extras-common.repo
#
# The mirrorlist system uses the connecting IP address of the client and the
# update status of each mirror to pick current mirrors that are geographically
# close to the client.  You should use this for CentOS updates unless you are
# manually picking other mirrors.
#
# If the mirrorlist does not work for you, you can try the commented out
# baseurl line instead.

[extras-common]
name=CentOS Stream $releasever - Extras common packages
mirrorlist=http://mirrorlist.centos.org/?release=$stream&arch=$basearch&repo=extras-extras-common
#baseurl=http://mirror.centos.org/$contentdir/$stream/extras/$basearch/extras-common/
gpgcheck=1
enabled=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-SIG-Extras

"#;
    const C8_HA: &str = r#"# CentOS-Stream-HighAvailability.repo
#
# The mirrorlist system uses the connecting IP address of the client and the
# update status of each mirror to pick current mirrors that are geographically
# close to the client.  You should use this for CentOS updates unless you are
# manually picking other mirrors.
#
# If the mirrorlist does not work for you, you can try the commented out
# baseurl line instead.

[ha]
name=CentOS Stream $releasever - HighAvailability
mirrorlist=http://mirrorlist.centos.org/?release=$stream&arch=$basearch&repo=HighAvailability&infra=$infra
#baseurl=http://mirror.centos.org/$contentdir/$stream/HighAvailability/$basearch/os/
gpgcheck=1
enabled=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial
"#;

    /// The vault rewrite: mirrorlists commented out, the offered baseurl moved to the vault (or,
    /// without one, the path repo= names), every change undone exactly by unvault.
    #[test]
    fn centos_vault() {
        let (t, n) = vault_rewrite(C7_BASE, "7");
        assert_eq!(n, 4, "base, updates, extras, centosplus");
        assert!(t.contains("baseurl=https://vault.centos.org/7.9.2009/os/$basearch/") && t.contains("baseurl=https://vault.centos.org/7.9.2009/updates/$basearch/"), "{t}");
        assert!(!t.lines().any(|l| l.starts_with("mirrorlist=")), "no live mirrorlist is left");
        assert!(t.contains("#ctrlpanel-was: mirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=os&infra=$infra"));
        assert_eq!(unvault(&t).0, C7_BASE, "unvault puts the file back as it was");
        // CR has an active baseurl on the old mirror
        let (t, n) = vault_rewrite(C7_CR, "7");
        assert_eq!(n, 1);
        assert!(t.contains("baseurl=https://vault.centos.org/7.9.2009/cr/$basearch/"), "{t}");
        assert_eq!(unvault(&t).0, C7_CR);
        let (t, _) = vault_rewrite(C8_BASEOS, "8");
        assert!(t.contains("baseurl=https://vault.centos.org/8-stream/BaseOS/$basearch/os/"), "{t}");
        assert_eq!(unvault(&t).0, C8_BASEOS);
        // extras-common has only a mirrorlist: its repo= gives the path
        let (t, n) = vault_rewrite(C8_EXTRAS_COMMON, "8");
        assert_eq!(n, 1);
        assert!(t.contains("baseurl=https://vault.centos.org/8-stream/extras/$basearch/extras-common/"), "{t}");
        assert_eq!(unvault(&t).0, C8_EXTRAS_COMMON);
        let (t, _) = vault_rewrite(C8_HA, "8");
        assert!(t.contains("baseurl=https://vault.centos.org/8-stream/HighAvailability/$basearch/os/"), "{t}");
        assert_eq!(unvault(&t).0, C8_HA);
        // CentOS 7's kernel repositories live in another tree, kept as it is on the vault
        let kernel = "[centos-kernel]\nname=CentOS LTS Kernels for $basearch\nmirrorlist=http://mirrorlist.centos.org/?release=$releasever&arch=$basearch&repo=kernel&infra=$infra\n#baseurl=http://mirror.centos.org/altarch/7/kernel/$basearch/\nenabled=0\n";
        let (t, _) = vault_rewrite(kernel, "7");
        assert!(t.contains("baseurl=https://vault.centos.org/altarch/7/kernel/$basearch/") && !t.contains("7.9.2009/kernel"), "{t}");
        assert_eq!(unvault(&t).0, kernel);
        // a maintained release, or a file already on the vault, isn't touched
        assert_eq!(vault_rewrite(C7_BASE, "9").1, 0);
        let (t, _) = vault_rewrite(C7_BASE, "7");
        assert_eq!(vault_rewrite(&t, "7").1, 0, "a second rewrite changes nothing");
    }

    /// What the catalog offers on each CentOS: Stream 9 and 10 their own repositories, EPEL
    /// (and EPEL Next on 9 only), ELRepo and RPM Fusion; Stream 8 PowerTools and ha; 7 its
    /// base, updates and extras; the end-of-life two the vault.
    #[test]
    fn centos_catalog() {
        let ids = |major: &str| -> Vec<&str> {
            let e = Env { id: "centos".into(), like: vec!["rhel".into(), "fedora".into()], version: major.into(), major: major.into(), codename: String::new(), family: Family::Rhel, arch: "x86_64".into(), series: String::new() };
            KNOWN.iter().filter(|k| applies(k, &e)).map(|k| k.id).collect()
        };
        let s9 = ids("9");
        for id in ["baseos", "appstream", "crb", "extras-common", "highavailability", "nfv", "rt", "resilientstorage", "epel", "epel-next", "elrepo", "rpmfusion-free", "rpmfusion-nonfree", "docker"] {
            assert!(s9.contains(&id), "Stream 9 lacks {id}: {s9:?}");
        }
        assert!(!s9.contains(&"vault") && !s9.contains(&"powertools") && !s9.contains(&"ha"));
        let s10 = ids("10");
        assert!(s10.contains(&"epel") && s10.contains(&"crb") && !s10.contains(&"epel-next"), "{s10:?}");
        let s8 = ids("8");
        for id in ["baseos", "appstream", "powertools", "extras", "extras-common", "ha", "vault", "epel"] {
            assert!(s8.contains(&id), "Stream 8 lacks {id}: {s8:?}");
        }
        assert!(!s8.contains(&"crb") && !s8.contains(&"highavailability"));
        let c7 = ids("7");
        for id in ["base", "updates", "extras", "centosplus", "vault"] {
            assert!(c7.contains(&id), "CentOS 7 lacks {id}: {c7:?}");
        }
        assert!(!c7.contains(&"baseos") && !c7.contains(&"crb") && !c7.contains(&"epel"), "{c7:?}");
        // every id once per release
        for (m, v) in [("7", &c7), ("8", &s8), ("9", &s9), ("10", &s10)] {
            let mut d = v.clone();
            d.sort();
            d.dedup();
            assert_eq!(d.len(), v.len(), "an id twice on CentOS {m}: {v:?}");
        }
    }

    const PACMAN: &str = "[options]
HoldPkg     = pacman glibc
Architecture = auto

#[core-testing]
#Include = /etc/pacman.d/mirrorlist

[core]
Include = /etc/pacman.d/mirrorlist

#[extra-testing]
#Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

# If you want to run 32 bit applications on your x86_64 system,
# enable the multilib repositories as required here.

#[multilib-testing]
#Include = /etc/pacman.d/mirrorlist

#[multilib]
#Include = /etc/pacman.d/mirrorlist

# An example of a custom package repository.  See the pacman manpage for
# tips on creating your own repositories.
#[custom]
#SigLevel = Optional TrustAll
#Server = file:///home/custompkgs
";

    /// multilib on and off again: only its header and directive change, the comments around it
    /// stay, and off then on gives back the file.
    #[test]
    fn pacman_sections() {
        assert_eq!(pacman_state(PACMAN, "multilib"), Some(false));
        assert_eq!(pacman_state(PACMAN, "core"), Some(true));
        assert_eq!(pacman_state(PACMAN, "kde-unstable"), None);
        let on = pacman_set(PACMAN, "multilib", true, "/etc/pacman.d/mirrorlist", &[]).unwrap();
        assert!(on.contains("\n[multilib]\nInclude = /etc/pacman.d/mirrorlist\n"), "{on}");
        assert!(on.contains("#[multilib-testing]\n#Include") && on.contains("#[custom]\n#SigLevel = Optional TrustAll"), "neighbours untouched");
        assert!(on.contains("# enable the multilib repositories as required here."));
        assert_eq!(pacman_state(&on, "multilib"), Some(true));
        assert!(pacman_set(&on, "multilib", true, "", &[]).unwrap_err().contains("already on"));
        let off = pacman_set(&on, "multilib", false, "", &[]).unwrap();
        assert_eq!(off, PACMAN, "back as it was");
        assert!(pacman_set(PACMAN, "multilib", false, "", &[]).unwrap_err().contains("already off"));
        // a section that isn't there goes above the one it tests
        let added = pacman_set(PACMAN, "kde-unstable", true, "/etc/pacman.d/mirrorlist", &["core-testing", "core"]).unwrap();
        assert!(added.contains("Architecture = auto\n\n[kde-unstable]\nInclude = /etc/pacman.d/mirrorlist\n\n#[core-testing]"), "{added}");
        // and one with nothing to go above lands at the end
        let end = pacman_set(PACMAN, "cachyos", true, "/etc/pacman.d/cachyos-mirrorlist", &["nothing-here"]).unwrap();
        assert!(end.ends_with("#Server = file:///home/custompkgs\n\n[cachyos]\nInclude = /etc/pacman.d/cachyos-mirrorlist\n"), "{end}");
    }

    /// A section whose directives are spread over several lines, one of them a plain comment.
    #[test]
    fn pacman_section_with_a_comment_inside() {
        let t = "[extra]\nInclude = /etc/pacman.d/mirrorlist\n\n#[testing2]\n#SigLevel = Required\n# keep this note\n#Server = https://example.invalid/$repo/os/$arch\n\n[other]\nServer = x\n";
        let on = pacman_set(t, "testing2", true, "", &[]).unwrap();
        assert!(on.contains("[testing2]\nSigLevel = Required\n# keep this note\nServer = https://example.invalid/$repo/os/$arch\n\n[other]\nServer = x\n"), "{on}");
        assert_eq!(pacman_set(&on, "testing2", false, "", &[]).unwrap(), t);
    }

    #[test]
    fn archive_entries() {
        let m = &["main"][..];
        assert!(apt_archive("http://deb.debian.org/debian", &["bookworm", "bookworm-updates"], &["main", "non-free-firmware"], "bookworm"));
        assert!(apt_archive("http://security.debian.org/debian-security/", &["bookworm-security"], m, "bookworm"));
        assert!(apt_archive("http://ftp.de.debian.org/debian/", &["bookworm"], m, "bookworm"), "a mirror");
        assert!(apt_archive("http://ports.ubuntu.com/ubuntu-ports", &["noble", "noble-updates", "noble-backports"], &["main", "universe"], "noble"));
        assert!(!apt_archive("https://ppa.launchpadcontent.net/deadsnakes/ppa/ubuntu", &["noble"], m, "noble"), "a PPA");
        assert!(!apt_archive("https://esm.ubuntu.com/apps/ubuntu", &["noble-apps-security"], m, "noble"), "ESM");
        assert!(!apt_archive("https://download.docker.com/linux/debian", &["bookworm"], &["stable"], "bookworm"), "Docker: its own component");
        assert!(!apt_archive("http://repo.mongodb.org/apt/ubuntu", &["noble/mongodb-org/8.0"], &["multiverse"], "noble"), "MongoDB: its own suite");
        assert!(!apt_archive("http://apt.postgresql.org/pub/repos/apt", &["bookworm-pgdg"], m, "bookworm"));
        assert!(!apt_archive("http://deb.debian.org/debian", &["trixie"], m, "bookworm"), "another release");
        assert!(!apt_archive("http://deb.debian.org/debian", &["bookworm"], &[], "bookworm"));
    }

    const UBUNTU: &str = "Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
";

    /// deb822: a component leaves every archive stanza and comes back; a pocket goes next to the
    /// release (not into the security stanza); off then on gives back the file.
    #[test]
    fn apt_deb822() {
        let (off, n) = apt_edit(UBUNTU, true, AptPart::Component("multiverse"), false, "noble");
        assert_eq!(n, 2);
        assert!(!off.contains("multiverse") && off.contains("Components: main restricted universe\n"));
        let (on, n) = apt_edit(&off, true, AptPart::Component("multiverse"), true, "noble");
        assert_eq!((on.as_str(), n), (UBUNTU, 2));
        let (p, n) = apt_edit(UBUNTU, true, AptPart::Suite("noble-proposed"), true, "noble");
        assert_eq!(n, 1);
        assert!(p.contains("Suites: noble noble-updates noble-backports noble-proposed\n") && p.contains("Suites: noble-security\n"));
        let (back, n) = apt_edit(&p, true, AptPart::Suite("noble-proposed"), false, "noble");
        assert_eq!((back.as_str(), n), (UBUNTU, 1));
        // already there / already gone: nothing changes
        assert_eq!(apt_edit(UBUNTU, true, AptPart::Component("universe"), true, "noble").1, 0);
        // a component isn't taken out where it is the last one
        let lone = "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm\nComponents: main\n";
        assert_eq!(apt_edit(lone, true, AptPart::Component("main"), false, "bookworm").1, 0);
        // a stanza turned off isn't edited
        let disabled = UBUNTU.replacen("Types: deb\n", "Types: deb\nEnabled: no\n", 1);
        assert_eq!(apt_edit(&disabled, true, AptPart::Component("multiverse"), false, "noble").1, 1);
    }

    const DEBIAN12: &str = "deb http://deb.debian.org/debian bookworm main non-free-firmware
deb-src http://deb.debian.org/debian bookworm main non-free-firmware

deb http://deb.debian.org/debian-security/ bookworm-security main non-free-firmware
deb-src http://deb.debian.org/debian-security/ bookworm-security main non-free-firmware

deb http://deb.debian.org/debian bookworm-updates main non-free-firmware
deb-src http://deb.debian.org/debian bookworm-updates main non-free-firmware
# deb https://ppa.example/ubuntu bookworm main
";

    /// One-line: contrib added to all six archive lines and taken out again; backports added
    /// after the release's own lines (deb and deb-src) and removed; the comment stays.
    #[test]
    fn apt_one_line() {
        let (on, n) = apt_edit(DEBIAN12, false, AptPart::Component("contrib"), true, "bookworm");
        assert_eq!(n, 6);
        assert!(on.contains("deb http://deb.debian.org/debian-security/ bookworm-security main non-free-firmware contrib\n"));
        assert_eq!(apt_edit(&on, false, AptPart::Component("contrib"), false, "bookworm"), (DEBIAN12.to_string(), 6));
        let (bp, n) = apt_edit(DEBIAN12, false, AptPart::Suite("bookworm-backports"), true, "bookworm");
        assert_eq!(n, 2);
        assert!(bp.starts_with("deb http://deb.debian.org/debian bookworm main non-free-firmware\ndeb http://deb.debian.org/debian bookworm-backports main non-free-firmware\ndeb-src http://deb.debian.org/debian bookworm main non-free-firmware\ndeb-src http://deb.debian.org/debian bookworm-backports main non-free-firmware\n"), "{bp}");
        assert_eq!(apt_edit(&bp, false, AptPart::Suite("bookworm-backports"), true, "bookworm").1, 0, "already there");
        let (off, n) = apt_edit(&bp, false, AptPart::Suite("bookworm-backports"), false, "bookworm");
        assert_eq!(n, 2);
        assert!(off.contains("\n# deb http://deb.debian.org/debian bookworm-backports main non-free-firmware\n") && !off.lines().any(|l| l.starts_with("deb") && l.contains("backports")), "commented out, not deleted: {off}");
        // options in brackets are kept
        let signed = "deb [arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian bookworm main\n";
        assert_eq!(apt_edit(signed, false, AptPart::Component("contrib"), true, "bookworm").0, "deb [arch=amd64 signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian bookworm main contrib\n");
    }

    /// A system to test against: files under a fresh temporary root, scripted commands.
    fn system(tag: &str, family: Family, files: &[(&str, &str)], cmds: &[(&str, i32, &str)]) -> Ctx {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-repocat-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = crate::fsys::Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        Ctx::fake(root, family, cmds)
    }

    fn no_fetch(url: &str) -> Result<Vec<u8>, String> {
        panic!("nothing should be downloaded here: {url}")
    }

    fn written<'a>(p: &'a Plan, path: &str) -> Option<&'a str> {
        p.steps.iter().find_map(|s| match s {
            Step::Write { path: w, content, .. } if w == path => Some(content.as_str()),
            _ => None,
        })
    }

    const RPMQA: &str = "rpm -qa --qf ii \t%{NAME}\t%{VERSION}-%{RELEASE}\n";

    /// CentOS Stream 9: its own repositories from centos.repo; EPEL turns crb on first and
    /// installs epel-release; EPEL Next installs epel-next-release in EPEL's transaction (both
    /// from extras-common, before EPEL is on).
    #[test]
    fn centos_stream() {
        let files = [
            ("/etc/os-release", "NAME=\"CentOS Stream\"\nVERSION=\"9\"\nID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\n"),
            ("/etc/yum.repos.d/centos.repo", "[baseos]\nname=CentOS Stream $releasever - BaseOS\nmetalink=https://mirrors.centos.org/metalink?repo=centos-baseos-$stream&arch=$basearch&protocol=https,http\nenabled=1\n\n[crb]\nname=CentOS Stream $releasever - CRB\nmetalink=https://mirrors.centos.org/metalink?repo=centos-crb-$stream&arch=$basearch&protocol=https,http\nenabled=0\n"),
            ("/etc/yum.repos.d/centos-addons.repo", "[extras-common]\nname=CentOS Stream $releasever - Extras packages\nmetalink=https://mirrors.centos.org/metalink?repo=centos-extras-sig-extras-common-$stream&arch=$basearch&protocol=https,http\nenabled=1\n"),
        ];
        let ctx = system("centos9", Family::Rhel, &files, &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let cat = catalog(&ctx);
        let st = |id: &str| cat.iter().find(|(k, _, _)| k.id == id).map(|(_, s, _)| s.clone()).unwrap();
        assert_eq!((st("baseos"), st("extras-common"), st("crb"), st("epel"), st("epel-next")), (State::On, State::On, State::Off, State::Off, State::Off));
        assert!(set_plan(&ctx, "baseos", false, &no_fetch).unwrap_err().contains("needed by the system"));
        let p = set_plan(&ctx, "epel", true, &no_fetch).unwrap();
        assert!(written(&p, "/etc/yum.repos.d/centos.repo").is_some_and(|t| t.contains("[crb]\nname=CentOS Stream $releasever - CRB\nmetalink=https://mirrors.centos.org/metalink?repo=centos-crb-$stream&arch=$basearch&protocol=https,http\nenabled=1")), "crb first");
        assert_eq!(p.steps.last(), Some(&Step::run_undo(&["dnf", "-y", "install", "epel-release"], &["dnf", "-y", "remove", "epel-release"])));
        let p = set_plan(&ctx, "epel-next", true, &no_fetch).unwrap();
        assert_eq!(p.steps.last(), Some(&Step::run_undo(&["dnf", "-y", "install", "epel-release", "epel-next-release"], &["dnf", "-y", "remove", "epel-release", "epel-next-release"])), "one transaction: {:?}", p.steps);
        assert!(!cat.iter().any(|(k, _, _)| k.id == "vault"), "no vault on a maintained release");
    }

    /// AlmaLinux 9: states from the .repo files; CRB on with the smallest edit; BaseOS can't be
    /// turned off; EPEL turns CRB on first, then installs the distribution's epel-release.
    #[test]
    fn alma() {
        let files = [
            ("/etc/os-release", "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.9\"\n"),
            ("/etc/yum.repos.d/almalinux-baseos.repo", "[baseos]\nname=AlmaLinux $releasever - BaseOS\nmirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/baseos\nenabled=1\ngpgcheck=1\n"),
            ("/etc/yum.repos.d/almalinux-crb.repo", "[crb]\nname=AlmaLinux $releasever - CRB\nmirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/crb\nenabled=0\ngpgcheck=1\n\n[crb-debuginfo]\nenabled=0\n"),
        ];
        let ctx = system("alma", Family::Rhel, &files, &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let cat = catalog(&ctx);
        let st = |id: &str| cat.iter().find(|(k, _, _)| k.id == id).map(|(_, s, _)| s.clone()).unwrap();
        assert_eq!(st("baseos"), State::On);
        assert_eq!(st("crb"), State::Off);
        assert!(matches!(st("resilientstorage"), State::Unavailable(_)));
        assert_eq!(st("epel"), State::Off);
        assert!(!cat.iter().any(|(k, _, _)| k.id == "updates-testing"), "Fedora's entries aren't Alma's");
        let p = set_plan(&ctx, "crb", true, &no_fetch).unwrap();
        assert_eq!(written(&p, "/etc/yum.repos.d/almalinux-crb.repo").unwrap(), "[crb]\nname=AlmaLinux $releasever - CRB\nmirrorlist=https://mirrors.almalinux.org/mirrorlist/$releasever/crb\nenabled=1\ngpgcheck=1\n\n[crb-debuginfo]\nenabled=0\n");
        assert!(set_plan(&ctx, "baseos", false, &no_fetch).unwrap_err().contains("needed by the system"));
        assert!(set_plan(&ctx, "crb", false, &no_fetch).unwrap_err().contains("already off"));
        let p = set_plan(&ctx, "epel", true, &no_fetch).unwrap();
        assert!(written(&p, "/etc/yum.repos.d/almalinux-crb.repo").is_some_and(|t| t.contains("enabled=1")), "CRB first");
        assert_eq!(p.steps.last(), Some(&Step::run_undo(&["dnf", "-y", "install", "epel-release"], &["dnf", "-y", "remove", "epel-release"])));
        // AlmaLinux 10 has CRB on by default
        let k = KNOWN.iter().find(|k| k.id == "crb" && k.distros == ["almalinux"]).unwrap();
        assert_eq!(k.origin_on(&Env { major: "10".into(), ..env(&ctx) }), Origin::Default);
        assert_eq!(k.origin_on(&env(&ctx)), Origin::Optional);
    }

    /// dnf5's `config-manager setopt` writes an override that wins over the .repo file: the state
    /// is read through it, and turning it off edits the override.
    #[test]
    fn dnf5_overrides() {
        let files = [
            ("/etc/os-release", "ID=fedora\nVERSION_ID=43\n"),
            ("/etc/yum.repos.d/fedora-updates-testing.repo", "[updates-testing]\nname=Fedora $releasever - $basearch - Test Updates\nenabled=0\n"),
            ("/etc/dnf/repos.override.d/99-config_manager.repo", "# Generated by dnf5 config-manager.\n[updates-testing]\nenabled=1\n"),
        ];
        let ctx = system("dnf5", Family::Rhel, &files, &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        assert_eq!(catalog(&ctx).iter().find(|(k, _, _)| k.id == "updates-testing").unwrap().1, State::On);
        let p = set_plan(&ctx, "updates-testing", false, &no_fetch).unwrap();
        assert_eq!(written(&p, "/etc/dnf/repos.override.d/99-config_manager.repo"), Some("# Generated by dnf5 config-manager.\n[updates-testing]\nenabled=0\n"));
        assert!(written(&p, "/etc/yum.repos.d/fedora-updates-testing.repo").is_none());
    }

    /// Docker's own RPM signing key (download.docker.com/linux/fedora/gpg, 2026-12-09), whose
    /// fingerprint Docker publishes: it is accepted; another key, or the same file with a second
    /// key appended, is refused before anything is written.
    #[test]
    fn keyed_third_party() {
        const DOCKER: &str = include_str!("../../tests/fixtures/keys/docker-ce-rpm.asc");
        let files = [("/etc/os-release", "ID=fedora\nVERSION_ID=43\n")];
        let ctx = system("docker", Family::Rhel, &files, &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        assert_eq!(catalog(&ctx).iter().find(|(k, _, _)| k.id == "docker").unwrap().1, State::Off);
        let fetch = |url: &str| -> Result<Vec<u8>, String> {
            assert_eq!(url, "https://download.docker.com/linux/fedora/gpg");
            Ok(DOCKER.as_bytes().to_vec())
        };
        let p = set_plan(&ctx, "docker", true, &fetch).unwrap();
        assert_eq!(written(&p, "/etc/pki/rpm-gpg/docker-ce.asc"), Some(DOCKER));
        let repo = written(&p, "/etc/yum.repos.d/docker-ce.repo").unwrap();
        assert!(repo.contains("baseurl=https://download.docker.com/linux/fedora/$releasever/$basearch/stable\n") && repo.contains("gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/docker-ce.asc\n"), "{repo}");
        assert!(p.notes.iter().any(|n| n.contains("060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35")), "{:?}", p.notes);
        // a different key: refused
        let other = |_: &str| -> Result<Vec<u8>, String> { Ok(crate::sys::pgp::tests_key().as_bytes().to_vec()) };
        assert!(set_plan(&ctx, "docker", true, &other).unwrap_err().contains("refused the signing key"));
        // the right key with another appended: refused too (dnf and apt would trust both)
        let both = |_: &str| -> Result<Vec<u8>, String> { Ok(format!("{DOCKER}\n{}", crate::sys::pgp::tests_key()).into_bytes()) };
        assert!(set_plan(&ctx, "docker", true, &both).unwrap_err().contains("isn't the one published"));
        // and with another where only apt would find it, in a block with another title
        let hidden = |_: &str| -> Result<Vec<u8>, String> { Ok(format!("{DOCKER}\n{}", crate::sys::pgp::tests_key().replace("PUBLIC KEY BLOCK", "MESSAGE")).into_bytes()) };
        assert!(set_plan(&ctx, "docker", true, &hidden).unwrap_err().contains("isn't a public key"));
        // a download that fails: nothing planned
        let down = |_: &str| -> Result<Vec<u8>, String> { Err("couldn't download".into()) };
        assert!(set_plan(&ctx, "docker", true, &down).is_err());
        // removal: only what ctrlpanel set up
        assert!(set_plan(&ctx, "docker", false, &no_fetch).unwrap_err().contains("already off"));
        let files = [("/etc/os-release", "ID=fedora\nVERSION_ID=43\n"), ("/etc/yum.repos.d/docker-ce.repo", repo), ("/etc/pki/rpm-gpg/docker-ce.asc", DOCKER)];
        let ctx = system("docker2", Family::Rhel, &files, &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        assert_eq!(catalog(&ctx).iter().find(|(k, _, _)| k.id == "docker").unwrap().1, State::On);
        let p = set_plan(&ctx, "docker", false, &no_fetch).unwrap();
        assert_eq!(p.steps, vec![Step::Remove { path: "/etc/yum.repos.d/docker-ce.repo".into() }, Step::Remove { path: "/etc/pki/rpm-gpg/docker-ce.asc".into() }]);
        // a release Docker doesn't list
        let ctx = system("docker3", Family::Rhel, &[("/etc/os-release", "ID=fedora\nVERSION_ID=40\n")], &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        assert!(matches!(catalog(&ctx).iter().find(|(k, _, _)| k.id == "docker").unwrap().1, State::Unavailable(_)));
    }

    /// Removing Docker CE on Fedora also takes the key rpm imported for it out of rpm's trust,
    /// as the first step (the rollback imports it again from the key file, put back by then);
    /// not when another repository names the same key; with rpm 6's own command on rpm 6.
    #[test]
    fn removal_takes_the_imported_key_out() {
        const DOCKER: &str = include_str!("../../tests/fixtures/keys/docker-ce-rpm.asc");
        let e = Env { id: "fedora".into(), like: vec![], version: "43".into(), major: "43".into(), codename: String::new(), family: Family::Rhel, arch: "x86_64".into(), series: String::new() };
        let repo = v::docker_rpm(&e).unwrap().files[0].1.clone();
        let q = "rpm -q gpg-pubkey --qf %{NAME}-%{VERSION}-%{RELEASE}\t%{VERSION}\t%{SUMMARY}\n";
        let base = [("/etc/os-release", "ID=fedora\nVERSION_ID=43\n"), ("/etc/yum.repos.d/docker-ce.repo", repo.as_str()), ("/etc/pki/rpm-gpg/docker-ce.asc", DOCKER)];
        let cmds = |rpm: &'static str| -> Vec<(&'static str, i32, &'static str)> {
            vec![("uname -m", 0, "x86_64\n"), (RPMQA, 0, ""), (q, 0, "gpg-pubkey-621e9f35-58adea78\t621e9f35\tDocker Release (CE rpm) <docker@docker.com> public key\n"), ("rpm -q --qf %{DESCRIPTION} gpg-pubkey-621e9f35-58adea78", 0, DOCKER), ("rpm --version", 0, rpm)]
        };
        let ctx = system("rpmkey", Family::Rhel, &base, &cmds("RPM version 4.20.1\n"));
        let p = set_plan(&ctx, "docker", false, &no_fetch).unwrap();
        assert_eq!(p.steps[0], Step::run_undo(&["rpm", "-e", "gpg-pubkey-621e9f35-58adea78"], &["rpmkeys", "--import", "/etc/pki/rpm-gpg/docker-ce.asc"]));
        assert_eq!(&p.steps[1..], &[Step::Remove { path: "/etc/yum.repos.d/docker-ce.repo".into() }, Step::Remove { path: "/etc/pki/rpm-gpg/docker-ce.asc".into() }]);
        assert!(p.notes.iter().any(|n| n.contains("out of rpm's trust too")), "{:?}", p.notes);
        // rpm 6
        let ctx = system("rpmkey6", Family::Rhel, &base, &cmds("RPM version 6.0.2\n"));
        assert_eq!(set_plan(&ctx, "docker", false, &no_fetch).unwrap().steps[0], Step::run_undo(&["rpmkeys", "--delete", "621e9f35"], &["rpmkeys", "--import", "/etc/pki/rpm-gpg/docker-ce.asc"]));
        // another repository names the same key: it stays
        let mut shared = base.to_vec();
        shared.push(("/etc/yum.repos.d/other.repo", "[other]\nbaseurl=https://other.invalid\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/other.asc\n"));
        shared.push(("/etc/pki/rpm-gpg/other.asc", DOCKER));
        let mut c = cmds("RPM version 4.20.1\n");
        c.push(("rpm -qf /etc/pki/rpm-gpg/other.asc", 1, "file /etc/pki/rpm-gpg/other.asc is not owned by any package\n"));
        let ctx = system("rpmkey2", Family::Rhel, &shared, &c);
        let p = set_plan(&ctx, "docker", false, &no_fetch).unwrap();
        assert!(!p.steps.iter().any(|s| matches!(s, Step::Run { .. })), "{:?}", p.steps);
    }

    /// Arch: a testing repository brings its partner; core can be turned back on, not off;
    /// staging is shown only.
    #[test]
    fn arch() {
        let files = [("/etc/os-release", "NAME=\"Arch Linux\"\nID=arch\n"), ("/etc/pacman.conf", PACMAN)];
        let ctx = system("arch", Family::Arch, &files, &[("uname -m", 0, "x86_64\n"), ("pacman -Q", 0, "")]);
        let p = set_plan(&ctx, "extra-testing", true, &no_fetch).unwrap();
        let t = written(&p, "/etc/pacman.conf").unwrap();
        assert_eq!((pacman_state(t, "core-testing"), pacman_state(t, "extra-testing"), pacman_state(t, "multilib")), (Some(true), Some(true), Some(false)));
        assert!(p.notes.iter().any(|n| n.contains("pacman -Syu")));
        assert!(set_plan(&ctx, "core", false, &no_fetch).unwrap_err().contains("needed by the system"));
        assert!(set_plan(&ctx, "staging", true, &no_fetch).unwrap_err().contains("Do not enable"));
        // multilib-testing off takes nothing else with it; core-testing off takes extra-testing
        let both = pacman_set(&pacman_set(PACMAN, "core-testing", true, "", &[]).unwrap(), "extra-testing", true, "", &[]).unwrap();
        let ctx = system("arch2", Family::Arch, &[("/etc/os-release", "ID=arch\n"), ("/etc/pacman.conf", &both)], &[("uname -m", 0, "x86_64\n"), ("pacman -Q", 0, "")]);
        let p = set_plan(&ctx, "core-testing", false, &no_fetch).unwrap();
        assert_eq!(written(&p, "/etc/pacman.conf"), Some(PACMAN));
    }

    const UBUNTU2204: &str = "# See http://help.ubuntu.com/community/UpgradeNotes for how to upgrade to
# newer versions of the distribution.
deb http://archive.ubuntu.com/ubuntu/ jammy main restricted
# deb-src http://archive.ubuntu.com/ubuntu/ jammy main restricted

## Major bug fix updates produced after the final release of the
## distribution.
deb http://archive.ubuntu.com/ubuntu/ jammy-updates main restricted
# deb-src http://archive.ubuntu.com/ubuntu/ jammy-updates main restricted

deb http://archive.ubuntu.com/ubuntu/ jammy universe
# deb-src http://archive.ubuntu.com/ubuntu/ jammy universe
deb http://archive.ubuntu.com/ubuntu/ jammy-updates universe
# deb-src http://archive.ubuntu.com/ubuntu/ jammy-updates universe

deb http://archive.ubuntu.com/ubuntu/ jammy multiverse
# deb-src http://archive.ubuntu.com/ubuntu/ jammy multiverse
deb http://archive.ubuntu.com/ubuntu/ jammy-updates multiverse
# deb-src http://archive.ubuntu.com/ubuntu/ jammy-updates multiverse

deb http://archive.ubuntu.com/ubuntu/ jammy-backports main restricted universe multiverse
# deb-src http://archive.ubuntu.com/ubuntu/ jammy-backports main restricted universe multiverse

deb http://security.ubuntu.com/ubuntu/ jammy-security main restricted
# deb-src http://security.ubuntu.com/ubuntu/ jammy-security main restricted
deb http://security.ubuntu.com/ubuntu/ jammy-security universe
# deb-src http://security.ubuntu.com/ubuntu/ jammy-security universe
deb http://security.ubuntu.com/ubuntu/ jammy-security multiverse
# deb-src http://security.ubuntu.com/ubuntu/ jammy-security multiverse
";

    fn ubuntu(tag: &str, release: &str, files: &[(&str, &str)]) -> Ctx {
        let osr = format!("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"{}\"\nVERSION_CODENAME={release}\nUBUNTU_CODENAME={release}\n", if release == "jammy" { "22.04" } else { "24.04" });
        let mut all: Vec<(&str, &str)> = vec![("/etc/os-release", osr.as_str())];
        all.extend_from_slice(files);
        system(tag, Family::Debian, &all, &[("dpkg --print-architecture", 0, "amd64\n"), ("dpkg-query -W -f ${db:Status-Abbrev}\t${binary:Package}\t${Version}\n", 0, "")])
    }

    fn states(ctx: &Ctx) -> Vec<(&'static str, String)> {
        catalog(ctx).into_iter().map(|(k, s, _)| (k.id, s.word().to_string())).collect()
    }

    /// Ubuntu 22.04's sources.list, which gives universe and multiverse lines of their own: read
    /// by suite; multiverse off comments its own lines and leaves the shared one; back on, it
    /// goes once into each suite; source packages come back by uncommenting the twins; and
    /// -proposed is added after each line of the release.
    #[test]
    fn ubuntu_jammy() {
        let ctx = ubuntu("jammy", "jammy", &[("/etc/apt/sources.list", UBUNTU2204)]);
        let st = states(&ctx);
        for (id, want) in [("main", "on"), ("restricted", "on"), ("universe", "on"), ("multiverse", "on"), ("updates", "on"), ("security", "on"), ("backports", "on"), ("proposed", "off"), ("deb-src", "off")] {
            assert!(st.contains(&(id, want.to_string())), "{id} should be {want}: {st:?}");
        }
        assert!(!st.iter().any(|(id, _)| *id == "contrib"), "Debian's entries aren't Ubuntu's");
        let p = set_plan(&ctx, "multiverse", false, &no_fetch).unwrap();
        let off = written(&p, "/etc/apt/sources.list").unwrap().to_string();
        assert!(off.contains("\n# deb http://archive.ubuntu.com/ubuntu/ jammy multiverse\n") && off.contains("\ndeb http://archive.ubuntu.com/ubuntu/ jammy-backports main restricted universe\n") && off.contains("\n# deb http://security.ubuntu.com/ubuntu/ jammy-security multiverse\n"), "{off}");
        let ctx2 = ubuntu("jammy2", "jammy", &[("/etc/apt/sources.list", &off)]);
        assert!(states(&ctx2).contains(&("multiverse", "off".to_string())));
        let on = written(&set_plan(&ctx2, "multiverse", true, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert!(on.contains("\ndeb http://archive.ubuntu.com/ubuntu/ jammy main restricted multiverse\n") && on.contains("\ndeb http://archive.ubuntu.com/ubuntu/ jammy-updates main restricted multiverse\n") && on.contains("jammy-security main restricted multiverse\n"), "{on}");
        assert_eq!(on.matches("multiverse").count(), off.matches("multiverse").count() + 4, "once per suite (4 suites), no duplicates: {on}");
        assert!(states(&ubuntu("jammy3", "jammy", &[("/etc/apt/sources.list", &on)])).contains(&("multiverse", "on".to_string())));
        // source packages: the commented twins come back, and go again
        let src = written(&set_plan(&ctx, "deb-src", true, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert_eq!(src.lines().filter(|l| l.starts_with("deb-src ")).count(), 10);
        let ctx4 = ubuntu("jammy4", "jammy", &[("/etc/apt/sources.list", &src)]);
        assert_eq!(written(&set_plan(&ctx4, "deb-src", false, &no_fetch).unwrap(), "/etc/apt/sources.list"), Some(UBUNTU2204));
        // proposed: after each of the release's lines
        let pr = written(&set_plan(&ctx, "proposed", true, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert!(pr.contains("deb http://archive.ubuntu.com/ubuntu/ jammy main restricted\ndeb http://archive.ubuntu.com/ubuntu/ jammy-proposed main restricted\n"), "{pr}");
        assert_eq!(pr.lines().filter(|l| l.starts_with("deb ") && l.contains("jammy-proposed")).count(), 3);
        // and off: commented, then on again: uncommented, not added twice
        let ctx5 = ubuntu("jammy5", "jammy", &[("/etc/apt/sources.list", &pr)]);
        let pr_off = written(&set_plan(&ctx5, "proposed", false, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        let ctx6 = ubuntu("jammy6", "jammy", &[("/etc/apt/sources.list", &pr_off)]);
        assert_eq!(written(&set_plan(&ctx6, "proposed", true, &no_fetch).unwrap(), "/etc/apt/sources.list"), Some(pr.as_str()));
    }

    /// Ubuntu 24.04's deb822 ubuntu.sources: security off turns its stanza off (`Enabled: no`)
    /// and back on in place; backports leaves the shared stanza and comes back.
    #[test]
    fn ubuntu_noble() {
        let path = "/etc/apt/sources.list.d/ubuntu.sources";
        let ctx = ubuntu("noble", "noble", &[(path, UBUNTU)]);
        let st = states(&ctx);
        assert!(st.contains(&("backports", "on".into())) && st.contains(&("security", "on".into())) && st.contains(&("deb-src", "off".into())), "{st:?}");
        let off = written(&set_plan(&ctx, "security", false, &no_fetch).unwrap(), path).unwrap().to_string();
        assert!(off.contains("Suites: noble-security\nComponents: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\nEnabled: no\n"), "{off}");
        let ctx2 = ubuntu("noble2", "noble", &[(path, &off)]);
        assert!(states(&ctx2).contains(&("security", "off".into())));
        assert_eq!(written(&set_plan(&ctx2, "security", true, &no_fetch).unwrap(), path), Some(UBUNTU));
        let bp = written(&set_plan(&ctx, "backports", false, &no_fetch).unwrap(), path).unwrap().to_string();
        assert!(bp.contains("Suites: noble noble-updates\n"));
        let src = written(&set_plan(&ctx, "deb-src", true, &no_fetch).unwrap(), path).unwrap().to_string();
        assert_eq!(src.matches("Types: deb deb-src\n").count(), 2);
        // a third-party entry for the same release is left alone
        let more = format!("{UBUNTU}\nTypes: deb\nURIs: https://ppa.launchpadcontent.net/x/y/ubuntu\nSuites: noble\nComponents: main\n");
        let ctx3 = ubuntu("noble3", "noble", &[(path, &more)]);
        let t = written(&set_plan(&ctx3, "multiverse", false, &no_fetch).unwrap(), path).unwrap().to_string();
        assert!(t.ends_with("URIs: https://ppa.launchpadcontent.net/x/y/ubuntu\nSuites: noble\nComponents: main\n"), "{t}");
    }

    /// Debian 12 as its installer writes sources.list (one-line, deb-src on, the cdrom line
    /// commented): contrib goes into all six lines; security off comments its two lines, and on
    /// uncomments them; with none at all, an entry is added from the release's.
    #[test]
    fn debian_bookworm() {
        let list = "#deb cdrom:[Debian GNU/Linux 12.5.0 _Bookworm_ - Official amd64 NETINST with firmware 20240210-11:27]/ bookworm contrib main non-free-firmware

deb http://deb.debian.org/debian/ bookworm main non-free-firmware
deb-src http://deb.debian.org/debian/ bookworm main non-free-firmware

deb http://security.debian.org/debian-security bookworm-security main non-free-firmware
deb-src http://security.debian.org/debian-security bookworm-security main non-free-firmware

# bookworm-updates, to get updates before a point release is made;
# see https://www.debian.org/doc/manuals/debian-reference/ch02.en.html#_updates_and_backports
deb http://deb.debian.org/debian/ bookworm-updates main non-free-firmware
deb-src http://deb.debian.org/debian/ bookworm-updates main non-free-firmware
";
        let osr = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
        let deb = |tag: &str, l: &str| system(tag, Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list", l)], &[("dpkg --print-architecture", 0, "amd64\n"), ("dpkg-query -W -f ${db:Status-Abbrev}\t${binary:Package}\t${Version}\n", 0, "")]);
        let ctx = deb("deb12", list);
        let st = states(&ctx);
        for (id, want) in [("main", "on"), ("contrib", "off"), ("non-free", "off"), ("non-free-firmware", "on"), ("updates", "on"), ("security", "on"), ("backports", "off"), ("deb-src", "on")] {
            assert!(st.contains(&(id, want.to_string())), "{id} should be {want}: {st:?}");
        }
        let c = written(&set_plan(&ctx, "contrib", true, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert_eq!(c.lines().filter(|l| l.starts_with("deb") && l.ends_with("main non-free-firmware contrib")).count(), 6);
        assert!(c.starts_with("#deb cdrom:"), "the cdrom line is left alone");
        let off = written(&set_plan(&ctx, "security", false, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert_eq!(off.lines().filter(|l| l.starts_with("# deb") && l.contains("bookworm-security")).count(), 2);
        let ctx2 = deb("deb12b", &off);
        assert!(states(&ctx2).contains(&("security", "off".into())));
        assert_eq!(written(&set_plan(&ctx2, "security", true, &no_fetch).unwrap(), "/etc/apt/sources.list"), Some(list));
        // no security lines at all: one is added, modelled on the release's
        let none: String = list.lines().filter(|l| !l.contains("security")).map(|l| format!("{l}\n")).collect();
        let ctx3 = deb("deb12c", &none);
        let added = written(&set_plan(&ctx3, "security", true, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert!(added.ends_with("deb http://security.debian.org/debian-security bookworm-security main non-free-firmware\n"), "{added}");
        // backports: next to the release (deb and deb-src)
        let bp = written(&set_plan(&ctx, "backports", true, &no_fetch).unwrap(), "/etc/apt/sources.list").unwrap().to_string();
        assert!(bp.contains("deb http://deb.debian.org/debian/ bookworm main non-free-firmware\ndeb http://deb.debian.org/debian/ bookworm-backports main non-free-firmware\n"));
        assert!(set_plan(&ctx, "main", false, &no_fetch).unwrap_err().contains("needed by the system"));
    }

    /// A binary key (Zabbix's, deb.sury.org's, Tailscale's) is stored armored with its base64
    /// padded, whatever its length, and reads back as the same bytes and the same key.
    #[test]
    fn armor_pads_base64() {
        for n in 1..=7usize {
            let data: Vec<u8> = (0..n as u8).map(|b| b.wrapping_mul(37).wrapping_add(200)).collect();
            let a = crate::sys::pgp::enarmor(&data);
            let body: String = a.lines().filter(|l| !l.starts_with("-----") && !l.is_empty() && !l.starts_with('=')).collect();
            assert_eq!(body.len() % 4, 0, "{n} bytes: {a}");
            assert_eq!(crate::sys::sshkeys::b64_decode(&body).as_deref(), Some(&data[..]), "{n} bytes");
        }
        let text = crate::sys::pgp::tests_key();
        let body: String = text.lines().filter(|l| !l.starts_with("-----") && !l.is_empty() && !l.starts_with('=')).collect();
        let bin = crate::sys::sshkeys::b64_decode(&body).unwrap();
        assert_eq!(crate::sys::pgp::primary_fingerprints(crate::sys::pgp::enarmor(&bin).as_bytes()).unwrap(), crate::sys::pgp::primary_fingerprints(text.as_bytes()).unwrap());
    }

    /// `Third::base` patterns: text in order, `*` for anything, `|` between alternatives; the
    /// Microsoft prod pattern doesn't match Microsoft's other repositories.
    #[test]
    fn base_patterns() {
        assert!(base_match("https://packages.microsoft.com/ubuntu/24.04/prod", "packages.microsoft.com/*/prod"));
        assert!(base_match("https://packages.microsoft.com/rhel/9/prod/", "packages.microsoft.com/*/prod"));
        assert!(!base_match("https://packages.microsoft.com/repos/code", "packages.microsoft.com/*/prod"));
        assert!(base_match("https://deb.nodesource.com/node_24.x", "nodesource.com/*_24.x"));
        assert!(base_match("https://rpm.nodesource.com/pub_24.x/nodistro/nodejs/$basearch", "nodesource.com/*_24.x"));
        assert!(!base_match("https://deb.nodesource.com/node_26.x", "nodesource.com/*_24.x"));
        assert!(base_match("https://rpm.grafana.com", "apt.grafana.com|rpm.grafana.com"));
        assert!(base_match("https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=$basearch", "repo=epel-|/epel/"));
        assert!(!base_match("https://mirrors.rpmfusion.org/metalink?repo=free-el-updates-released-9", "repo=epel-|/epel/"));
        // AlmaLinux 10's epel-release can be its own x86-64-v2 rebuild (epel-release-almalinux-altarch)
        let alma = KNOWN.iter().find_map(|k| match k.ctl {
            Ctl::Third(t) if k.id == "epel" && k.distros == EL => Some(t.base),
            _ => None,
        });
        assert!(alma.is_some_and(|b| base_match("https://epel.repo.almalinux.org/$releasever${stream:+s}/x86_64_v2/", b)));
    }

    /// Releases to try every vendor's definition on: (os-release ID, ID_LIKE, VERSION_ID,
    /// codename, family, architecture).
    const RELEASES: &[(&str, &str, &str, &str, Family, &str)] = &[
        ("debian", "", "12", "bookworm", Family::Debian, "amd64"),
        ("debian", "", "13", "trixie", Family::Debian, "amd64"),
        ("debian", "", "13", "trixie", Family::Debian, "arm64"),
        ("ubuntu", "debian", "22.04", "jammy", Family::Debian, "amd64"),
        ("ubuntu", "debian", "24.04", "noble", Family::Debian, "amd64"),
        ("ubuntu", "debian", "26.04", "resolute", Family::Debian, "arm64"),
        ("ubuntu", "debian", "26.10", "stonking", Family::Debian, "amd64"),
        ("linuxmint", "ubuntu debian", "22", "noble", Family::Debian, "amd64"),
        ("fedora", "", "43", "", Family::Rhel, "x86_64"),
        ("fedora", "", "45", "", Family::Rhel, "aarch64"),
        ("rhel", "fedora", "8.10", "", Family::Rhel, "x86_64"),
        ("almalinux", "rhel centos fedora", "8.10", "", Family::Rhel, "x86_64"),
        ("rocky", "rhel centos fedora", "9.7", "", Family::Rhel, "x86_64"),
        ("almalinux", "rhel centos fedora", "10.1", "", Family::Rhel, "aarch64"),
        ("centos", "rhel fedora", "10", "", Family::Rhel, "x86_64"),
    ];

    /// Every keyed third-party entry on every release it applies to: what it writes is what the
    /// catalog then recognises as on (its URL matches the entry's pattern), every key is fetched
    /// over HTTPS into a file of its own that the repository names and nothing else does, every
    /// dnf section checks package signatures, every apt entry has a Signed-By, and RHEL 8's
    /// releases get the module step only where the vendor says so. The releases each vendor
    /// builds for are checked against its servers by tests/e2e/repo-urls.sh.
    #[test]
    fn every_vendor_definition_is_consistent() {
        let mut checked = 0;
        for (id, like, ver, code, family, arch) in RELEASES {
            let e = Env { id: id.to_string(), like: like.split_whitespace().map(String::from).collect(), version: ver.to_string(), major: ver.split('.').next().unwrap().to_string(), codename: code.to_string(), family: *family, arch: arch.to_string(), series: String::new() };
            for k in KNOWN.iter().filter(|k| applies(k, &e)) {
                let Ctl::Third(t) = k.ctl else { continue };
                let How::Keyed { fingerprints, setup, .. } = t.how else { continue };
                assert!(!fingerprints.is_empty(), "{}", k.id);
                let Some(s) = setup(&e) else { continue };
                let what = format!("{} on {id} {ver} {arch}", k.id);
                assert!(!s.keys.is_empty() && !s.files.is_empty(), "{what}");
                for (url, path) in &s.keys {
                    assert!(url.starts_with("https://"), "{what}: {url}");
                    assert!(path.starts_with(if *family == Family::Debian { "/etc/apt/keyrings/" } else { "/etc/pki/rpm-gpg/" }), "{what}: {path}");
                }
                let mut entries = Vec::new();
                for (path, text) in &s.files {
                    assert!(!text.contains("{") && !text.contains("\n\n\n"), "{what}: {path}:\n{text}");
                    if path.starts_with("/etc/apt/preferences.d/") {
                        assert!(text.contains("Pin-Priority: "), "{what}");
                        continue;
                    }
                    let got = if path.ends_with(".sources") { repos::parse_deb822(path, text) } else { repos::parse_repo(path, text) };
                    assert!(!got.is_empty(), "{what}: nothing parsed from {path}:\n{text}");
                    if path.ends_with(".repo") {
                        let sections = text.matches("\n[").count() + usize::from(text.starts_with('['));
                        assert_eq!(text.matches("gpgcheck=1").count() - text.matches("repo_gpgcheck=1").count(), sections, "{what}: every section checks packages:\n{text}");
                    } else {
                        assert!(text.contains("Signed-By: /etc/apt/keyrings/"), "{what}");
                        let suite = got[0].suites.clone();
                        assert_eq!(suite.ends_with('/'), !text.contains("Components:"), "{what}: a flat suite has no components:\n{text}");
                    }
                    entries.extend(got);
                }
                for r in &entries {
                    assert!(r.enabled, "{what}: {r:?}");
                    assert!(base_match(&r.uri, t.base), "{what}: {} isn't recognised by {}", r.uri, t.base);
                    // the key it names is one of the entry's own
                    let named: Vec<&str> = r.key.split_whitespace().map(|x| x.trim_start_matches("file://")).collect();
                    assert!(named.iter().all(|n| s.keys.iter().any(|(_, p)| p == n)), "{what}: names {:?}, has {:?}", r.key, s.keys);
                }
                assert!(s.modules.is_empty() || *family == Family::Rhel, "{what}");
                checked += 1;
            }
        }
        assert!(checked > 150, "{checked} definitions checked");
    }

    /// Not a test of its own: prints, for every keyed third-party entry on every release and
    /// CPU the catalog offers it for, each key's URL with its pins and each repository's
    /// metadata URL with what it must list, for tests/e2e/repo-urls.sh to fetch and check
    /// against the vendors' servers (`cargo test vendor_urls -- --ignored --nocapture`).
    #[test]
    #[ignore]
    fn vendor_urls() {
        let mut rel: Vec<(&str, &str, &str, &str, Family, &str)> = Vec::new();
        for a in ["amd64", "arm64"] {
            for (v, c) in [("12", "bookworm"), ("13", "trixie")] {
                rel.push(("debian", "", v, c, Family::Debian, a));
            }
            for (v, c) in [("22.04", "jammy"), ("24.04", "noble"), ("25.10", "questing"), ("26.04", "resolute"), ("26.10", "stonking")] {
                rel.push(("ubuntu", "debian", v, c, Family::Debian, a));
            }
        }
        for a in ["x86_64", "aarch64"] {
            for v in ["43", "44", "45"] {
                rel.push(("fedora", "", v, "", Family::Rhel, a));
            }
            for id in ["rhel", "almalinux", "rocky", "centos"] {
                for v in ["8", "9", "10"] {
                    rel.push((id, "rhel fedora", v, "", Family::Rhel, a));
                }
            }
        }
        for (id, like, ver, code, family, arch) in rel {
            let e = Env { id: id.into(), like: like.split_whitespace().map(String::from).collect(), version: ver.into(), major: ver.split('.').next().unwrap().into(), codename: code.into(), family, arch: arch.into(), series: String::new() };
            // every release series of an entry that has several
            for (k, series) in KNOWN.iter().filter(|k| applies(k, &e)).flat_map(|k| if k.series.is_empty() { vec![(k, "")] } else { k.series.iter().map(|s| (k, *s)).collect() }) {
                let Ctl::Third(t) = k.ctl else { continue };
                let How::Keyed { fingerprints, setup, .. } = t.how else { continue };
                let e = with_series(&e, series);
                let Some(s) = setup(&e) else { continue };
                let what = if series.is_empty() { format!("{} {id} {ver} {arch}", k.id) } else { format!("{}@{series} {id} {ver} {arch}", k.id) };
                for (url, _) in &s.keys {
                    println!("key\t{what}\t{url}\t{}", fingerprints.iter().map(|f| crate::sys::pgp::normalize(f)).collect::<Vec<_>>().join(","));
                }
                for (path, text) in &s.files {
                    if path.ends_with(".sources") {
                        for r in repos::parse_deb822(path, text) {
                            let u = r.uri.trim_end_matches('/');
                            let flat = r.suites.ends_with('/');
                            let rel = if flat { format!("{u}/{}Release", r.suites.trim_start_matches('/')) } else { format!("{u}/dists/{}/Release", r.suites) };
                            println!("apt\t{what}\t{rel}\t{}|{}", r.components, if flat { "" } else { arch });
                        }
                    } else if path.ends_with(".repo") {
                        for r in repos::parse_repo(path, text) {
                            let sub = |x: &str| x.replace("$basearch", arch).replace("$releasever_major", &e.major).replace("$releasever", &e.major).replace("${stream:+s}", "").replace("&infra=$infra&content=$contentdir", "");
                            let first = sub(r.uri.split_whitespace().next().unwrap_or(""));
                            if text.contains(&format!("baseurl={}", r.uri.split_whitespace().next().unwrap_or(""))) {
                                println!("dnf\t{what}\t{}/repodata/repomd.xml\t", first.trim_end_matches('/'));
                            } else {
                                println!("list\t{what}\t{first}\t");
                            }
                        }
                    }
                }
            }
        }
    }

    /// A flat apt repository (Kubernetes, Jenkins) is written without Components, as
    /// sources.list(5) requires; Netdata's adds By-Hash.
    #[test]
    fn flat_apt_repositories() {
        let e = Env { id: "debian".into(), like: vec![], version: "13".into(), major: "13".into(), codename: "trixie".into(), family: Family::Debian, arch: "amd64".into(), series: String::new() };
        let k8s = v::kubernetes(&e).unwrap();
        assert_eq!(k8s.files[0].1, "# Kubernetes v1.37, set up by ctrlpanel\nTypes: deb\nURIs: https://pkgs.k8s.io/core:/stable:/v1.37/deb/\nSuites: /\nSigned-By: /etc/apt/keyrings/kubernetes.asc\n");
        assert!(v::jenkins(&e).unwrap().files[0].1.contains("Suites: binary/\nSigned-By:"));
        assert!(v::netdata(&e).unwrap().files[0].1.contains("Suites: trixie/\nBy-Hash: Yes\nSigned-By: /etc/apt/keyrings/netdata.asc\n"));
    }

    /// Rocky 8: CRB is called PowerTools there, so EPEL turns PowerTools on first; CRB isn't
    /// listed. The 9 and 10 releases list CRB and not PowerTools.
    #[test]
    fn el8_powertools() {
        let files = [
            ("/etc/os-release", "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"8.10\"\n"),
            ("/etc/yum.repos.d/Rocky-PowerTools.repo", "[powertools]\nname=Rocky Linux $releasever - PowerTools\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=PowerTools-$releasever\nenabled=0\ngpgcheck=1\n"),
        ];
        let ctx = system("rocky8", Family::Rhel, &files, &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let ids: Vec<&str> = catalog(&ctx).iter().map(|(k, _, _)| k.id).collect();
        assert!(ids.contains(&"powertools") && !ids.contains(&"crb"), "{ids:?}");
        let p = set_plan(&ctx, "epel", true, &no_fetch).unwrap();
        assert!(written(&p, "/etc/yum.repos.d/Rocky-PowerTools.repo").is_some_and(|t| t.contains("enabled=1")), "{:?}", p.steps);
        assert_eq!(p.steps.last(), Some(&Step::run_undo(&["dnf", "-y", "install", "epel-release"], &["dnf", "-y", "remove", "epel-release"])));
        let nine = Env { major: "9".into(), ..env(&ctx) };
        assert!(KNOWN.iter().any(|k| k.id == "crb" && applies(k, &nine)) && !KNOWN.iter().any(|k| k.id == "powertools" && applies(k, &nine)));
    }

    /// Docker's apt key: its fingerprint isn't published, so the pin is the one recorded from the
    /// key Docker serves, and the preview says so.
    #[test]
    fn recorded_pin_is_labelled() {
        const KEY: &str = include_str!("../../tests/fixtures/keys/docker-ce-deb.asc");
        let osr = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n";
        let ctx = system("dockerdeb", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/debian.sources", "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n")], &[("dpkg --print-architecture", 0, "amd64\n")]);
        let fetch = |url: &str| -> Result<Vec<u8>, String> {
            assert_eq!(url, "https://download.docker.com/linux/debian/gpg");
            Ok(KEY.as_bytes().to_vec())
        };
        let p = set_plan(&ctx, "docker", true, &fetch).unwrap();
        assert_eq!(written(&p, "/etc/apt/sources.list.d/docker.sources"), Some("# Docker CE, set up by ctrlpanel\nTypes: deb\nURIs: https://download.docker.com/linux/debian\nSuites: trixie\nComponents: stable\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/docker.asc\n"));
        assert!(p.notes.iter().any(|n| n.contains("9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C 0EBF CD88") && n.contains("recorded") && n.contains("doesn't publish")), "{:?}", p.notes);
    }

    /// Microsoft's key file is shared: removing the prod repository keeps it while VS Code's
    /// entry still names it, and removes it once nothing does.
    #[test]
    fn shared_key_is_kept() {
        const KEY: &str = include_str!("../../tests/fixtures/keys/microsoft.asc");
        let osr = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
        let e = Env { id: "debian".into(), like: vec![], version: "12".into(), major: "12".into(), codename: "bookworm".into(), family: Family::Debian, arch: "amd64".into(), series: String::new() };
        let prod = v::microsoft(&e).unwrap().files[0].1.clone();
        let vscode = "Types: deb\nURIs: https://packages.microsoft.com/repos/code\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/microsoft.asc\n";
        let base = [("/etc/os-release", osr), ("/etc/apt/sources.list.d/microsoft-prod.sources", prod.as_str()), ("/etc/apt/keyrings/microsoft.asc", KEY)];
        let mut with = base.to_vec();
        with.push(("/etc/apt/sources.list.d/vscode.sources", vscode));
        let ctx = system("mskeep", Family::Debian, &with, &[("dpkg --print-architecture", 0, "amd64\n")]);
        let p = set_plan(&ctx, "microsoft", false, &no_fetch).unwrap();
        assert_eq!(p.steps, vec![Step::Remove { path: "/etc/apt/sources.list.d/microsoft-prod.sources".into() }]);
        assert!(p.notes.iter().any(|n| n.contains("keeps /etc/apt/keyrings/microsoft.asc") && n.contains("vscode.sources")), "{:?}", p.notes);
        // a commented-out mention doesn't count
        let mut commented = base.to_vec();
        commented.push(("/etc/apt/sources.list", "# deb [signed-by=/etc/apt/keyrings/microsoft.asc] https://packages.microsoft.com/repos/code stable main\n"));
        let ctx = system("msgone", Family::Debian, &commented, &[("dpkg --print-architecture", 0, "amd64\n")]);
        let p = set_plan(&ctx, "microsoft", false, &no_fetch).unwrap();
        assert!(p.steps.contains(&Step::Remove { path: "/etc/apt/keyrings/microsoft.asc".into() }), "{:?}", p.steps);
        // on dnf, a gpgkey=file:// line names it the same way
        assert_eq!(key_user(&system("msdnf", Family::Rhel, &[("/etc/yum.repos.d/code.repo", "[code]\nbaseurl=https://packages.microsoft.com/yumrepos/vscode\ngpgkey=file:///etc/pki/rpm-gpg/microsoft.asc\n")], &[]), "/etc/pki/rpm-gpg/microsoft.asc", &[]).as_deref(), Some("/etc/yum.repos.d/code.repo"));
    }

    /// MariaDB's and MySQL's repositories hold packages of the same names: one at a time.
    #[test]
    fn conflicting_entries() {
        let osr = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n";
        let maria = "Types: deb\nURIs: https://dlm.mariadb.com/repo/mariadb-server/11.8/repo/ubuntu\nSuites: noble\nComponents: main\nSigned-By: /etc/apt/keyrings/mariadb.asc\n";
        let ctx = system("conflict", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/mariadb.sources", maria)], &[("dpkg --print-architecture", 0, "amd64\n")]);
        assert!(states(&ctx).contains(&("mariadb", "on".into())));
        let err = set_plan(&ctx, "mysql", true, &no_fetch).unwrap_err();
        assert!(err.contains("MariaDB is set up") && err.contains("remove it first"), "{err}");
    }

    /// PostgreSQL's dnf repository on AlmaLinux 8: the distribution's postgresql module is
    /// turned off before the repository is written (undone by a reset), and reset again when
    /// it is removed. On 9 there's no module step.
    #[test]
    fn el8_module_steps() {
        const KEY: &str = include_str!("../../tests/fixtures/keys/pgdg-rhel.asc");
        let osr = |v: &str| format!("ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"{v}\"\n");
        let fetch = |url: &str| -> Result<Vec<u8>, String> {
            assert_eq!(url, "https://download.postgresql.org/pub/repos/yum/keys/PGDG-RPM-GPG-KEY-RHEL");
            Ok(KEY.as_bytes().to_vec())
        };
        let o8 = osr("8.10");
        let ctx = system("pgdg8", Family::Rhel, &[("/etc/os-release", o8.as_str())], &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let p = set_plan(&ctx, "pgdg", true, &fetch).unwrap();
        let disable = Step::run_undo(&["dnf", "-y", "-q", "module", "disable", "postgresql"], &["dnf", "-y", "-q", "module", "reset", "postgresql"]);
        let at = p.steps.iter().position(|s| *s == disable).expect("module step");
        let repo_at = p.steps.iter().position(|s| matches!(s, Step::Write { path, .. } if path == "/etc/yum.repos.d/pgdg-redhat-all.repo")).unwrap();
        assert!(at < repo_at);
        let repo = written(&p, "/etc/yum.repos.d/pgdg-redhat-all.repo").unwrap().to_string();
        assert!(repo.contains("baseurl=https://download.postgresql.org/pub/repos/yum/18/redhat/rhel-8-$basearch\n"), "{repo}");
        let ctx = system("pgdg8b", Family::Rhel, &[("/etc/os-release", o8.as_str()), ("/etc/yum.repos.d/pgdg-redhat-all.repo", repo.as_str()), ("/etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL", KEY)], &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let p = set_plan(&ctx, "pgdg", false, &no_fetch).unwrap();
        assert!(p.steps.contains(&Step::run_undo(&["dnf", "-y", "-q", "module", "reset", "postgresql"], &["dnf", "-y", "-q", "module", "disable", "postgresql"])), "{:?}", p.steps);
        let o9 = osr("9.7");
        let ctx = system("pgdg9", Family::Rhel, &[("/etc/os-release", o9.as_str())], &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        assert!(!set_plan(&ctx, "pgdg", true, &fetch).unwrap().steps.iter().any(|s| matches!(s, Step::Run { .. })));
    }

    /// Kubernetes' key carries an expiry date: the catalog reports it; a refresh writes the
    /// vendor's copy when it differs from the stored one, says so when it doesn't, and refuses a
    /// key that isn't pinned.
    #[test]
    fn key_expiry_and_refresh() {
        const KEY: &str = include_str!("../../tests/fixtures/keys/kubernetes-v1.37.asc");
        let osr = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n";
        let e = Env { id: "debian".into(), like: vec![], version: "13".into(), major: "13".into(), codename: "trixie".into(), family: Family::Debian, arch: "amd64".into(), series: String::new() };
        let src = v::kubernetes(&e).unwrap().files[0].1.clone();
        // a stored key that isn't the vendor's (here another key altogether) is replaced
        let stale = crate::sys::pgp::tests_key().to_string();
        let ctx = system("k8s", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/kubernetes.sources", src.as_str()), ("/etc/apt/keyrings/kubernetes.asc", stale.as_str())], &[("dpkg --print-architecture", 0, "amd64\n")]);
        let k = find(&ctx, "kubernetes").unwrap();
        let keys = keys_here(&ctx, &e, k);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].1, None, "the test key in its place never expires");
        let fetch = |url: &str| -> Result<Vec<u8>, String> {
            assert_eq!(url, "https://pkgs.k8s.io/core:/stable:/v1.37/deb/Release.key");
            Ok(KEY.as_bytes().to_vec())
        };
        let p = refresh_plan(&ctx, "kubernetes", &fetch).unwrap();
        // the vendor's armor as gpg writes it, without its Version header
        assert_eq!(written(&p, "/etc/apt/keyrings/kubernetes.asc"), Some(KEY.replacen("Version: GnuPG v1.4.5 (GNU/Linux)\n", "", 1).as_str()));
        assert!(p.notes.iter().any(|n| n.contains("was never expires, now expires 2026-12-29")), "{:?}", p.notes);
        let other = |_: &str| -> Result<Vec<u8>, String> { Ok(crate::sys::pgp::tests_key().as_bytes().to_vec()) };
        assert!(refresh_plan(&ctx, "kubernetes", &other).unwrap_err().contains("refused the signing key"));
        let ctx = system("k8s2", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/kubernetes.sources", src.as_str()), ("/etc/apt/keyrings/kubernetes.asc", KEY)], &[("dpkg --print-architecture", 0, "amd64\n")]);
        assert!(refresh_plan(&ctx, "kubernetes", &fetch).unwrap_err().contains("same key"));
        // the same key laid out otherwise (an armor comment): the same key
        let commented = KEY.replace("Version: GnuPG", "Comment: another copy\nVersion: GnuPG");
        let ctx = system("k8s4", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/kubernetes.sources", src.as_str()), ("/etc/apt/keyrings/kubernetes.asc", commented.as_str())], &[("dpkg --print-architecture", 0, "amd64\n")]);
        assert!(refresh_plan(&ctx, "kubernetes", &fetch).unwrap_err().contains("same key"));
        assert!(refresh_plan(&ctx, "main", &no_fetch).unwrap_err().contains("distribution's own"));
        // a stored file with a second key where apt reads one and a list of public key blocks
        // doesn't show it: written again without it
        let smuggled = format!("{KEY}\n{}", crate::sys::pgp::tests_key().replace("PUBLIC KEY BLOCK", "MESSAGE"));
        let ctx = system("k8s5", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/kubernetes.sources", src.as_str()), ("/etc/apt/keyrings/kubernetes.asc", smuggled.as_str())], &[("dpkg --print-architecture", 0, "amd64\n")]);
        let p = refresh_plan(&ctx, "kubernetes", &fetch).unwrap();
        assert!(written(&p, "/etc/apt/keyrings/kubernetes.asc").is_some_and(|t| !t.contains("MESSAGE")), "{:?}", p.steps);
        // not set up by ctrlpanel: nothing of ctrlpanel's to refresh
        let ctx = system("k8s3", Family::Debian, &[("/etc/os-release", osr)], &[("dpkg --print-architecture", 0, "amd64\n")]);
        assert!(refresh_plan(&ctx, "kubernetes", &no_fetch).unwrap_err().contains("wasn't set up by ctrlpanel"));
    }

    /// A vendor's entry shaped like the archive (Tailscale's ".../stable/ubuntu noble main") isn't
    /// the archive: known by the Origin of the index apt keeps of it, or by a Signed-By keyring
    /// that isn't the distribution's; turning universe on leaves it alone.
    #[test]
    fn archive_shaped_vendor_entries() {
        let list = "deb http://archive.ubuntu.com/ubuntu noble main\ndeb https://pkgs.tailscale.com/stable/ubuntu noble main\ndeb [signed-by=/usr/share/keyrings/zabbix.gpg] https://repo.zabbix.com/zabbix/7.0/ubuntu noble main\n";
        let osr = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n";
        let files = [
            ("/etc/os-release", osr),
            ("/etc/apt/sources.list", list),
            ("/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble_InRelease", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nLabel: Ubuntu\n"),
            ("/var/lib/apt/lists/pkgs.tailscale.com_stable_ubuntu_dists_noble_InRelease", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Tailscale\nLabel: Tailscale\n"),
        ];
        let ctx = system("shaped", Family::Debian, &files, &[("dpkg --print-architecture", 0, "amd64\n")]);
        assert_eq!(foreign_uris(&ctx), ["https://pkgs.tailscale.com/stable/ubuntu", "https://repo.zabbix.com/zabbix/7.0/ubuntu"]);
        // an index apt refused, in partial/, says so too
        let mut refused = files.to_vec();
        refused.retain(|(p, _)| !p.contains("tailscale"));
        refused.push(("/var/lib/apt/lists/partial/pkgs.tailscale.com_stable_ubuntu_dists_noble_InRelease", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nDate: Sun, 06 Dec 2026 21:20:21 UTC\nOrigin: Tailscale\n"));
        let ctx2 = system("shaped2", Family::Debian, &refused, &[("dpkg --print-architecture", 0, "amd64\n")]);
        assert!(foreign_uris(&ctx2).contains(&"https://pkgs.tailscale.com/stable/ubuntu".to_string()));
        assert!(apt_archive("https://pkgs.tailscale.com/stable/ubuntu", &["noble"], &["main"], "noble"), "the shape alone says archive");
        let p = set_plan(&ctx, "universe", true, &no_fetch).unwrap();
        assert_eq!(written(&p, "/etc/apt/sources.list"), Some("deb http://archive.ubuntu.com/ubuntu noble main universe\ndeb https://pkgs.tailscale.com/stable/ubuntu noble main\ndeb [signed-by=/usr/share/keyrings/zabbix.gpg] https://repo.zabbix.com/zabbix/7.0/ubuntu noble main\n"));
    }

    /// os-release values go into repository files: a codename with a line break in it can't add
    /// a field to the entry.
    #[test]
    fn release_values_are_plain_names() {
        let ctx = system("osr", Family::Debian, &[("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=\"bookworm\\nTrusted: yes\"\n")], &[("dpkg --print-architecture", 0, "amd64\n")]);
        let e = env(&ctx);
        assert_eq!(e.codename, "bookwormnTrustedyes");
        assert!(!e.codename.contains(['\n', ' ', ':']));
    }

    /// An entry with release series: added with the one chosen (the default otherwise, with
    /// the others named), refused a series it doesn't have; the series set up here is read
    /// back from its file (edited, by the lines it still shares); one set up here moves to
    /// another by rewriting its file (the same key stays), and is removed as it is.
    #[test]
    fn release_series() {
        const KEY: &str = include_str!("../../tests/fixtures/keys/kubernetes-v1.37.asc");
        let osr = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n";
        let arch = [("dpkg --print-architecture", 0, "amd64\n")];
        let src = "/etc/apt/sources.list.d/kubernetes.sources";
        let keyfile = "/etc/apt/keyrings/kubernetes.asc";
        let fetch_v = |want: &'static str| move |url: &str| -> Result<Vec<u8>, String> {
            assert_eq!(url, format!("https://pkgs.k8s.io/core:/stable:/v{want}/deb/Release.key"));
            Ok(KEY.as_bytes().to_vec())
        };
        let ctx = system("ser-off", Family::Debian, &[("/etc/os-release", osr)], &arch);
        let e = env(&ctx);
        let k = find(&ctx, "kubernetes").unwrap();
        assert_eq!(series_offered(&e, k), vec!["1.37", "1.36", "1.35"]);
        assert_eq!(series_here(&ctx, &e, k), None);
        // a series chosen
        let p = set_series_plan(&ctx, "kubernetes", true, Some("1.36"), &fetch_v("1.36")).unwrap();
        assert_eq!(p.title, "Add Kubernetes 1.36");
        let file = written(&p, src).unwrap().to_string();
        assert!(file.contains("URIs: https://pkgs.k8s.io/core:/stable:/v1.36/deb/\n"), "{file}");
        assert!(written(&p, keyfile).is_some());
        assert!(p.notes.iter().any(|n| n.contains("release series 1.36") && n.contains("1.37, 1.35")), "{:?}", p.notes);
        // the default, with the others named
        let p = set_plan(&ctx, "kubernetes", true, &fetch_v("1.37")).unwrap();
        assert!(written(&p, src).unwrap().contains("/v1.37/deb/"));
        assert!(p.notes.iter().any(|n| n.contains("release series 1.37") && n.contains("1.36, 1.35")), "{:?}", p.notes);
        // refused: a series it doesn't have, one where it has none, one when turning it off
        assert!(set_series_plan(&ctx, "kubernetes", true, Some("1.30"), &no_fetch).unwrap_err().contains("isn't one of its release series (1.37, 1.36, 1.35)"));
        assert!(set_series_plan(&ctx, "docker", true, Some("1"), &no_fetch).unwrap_err().contains("has no release series"));
        assert!(set_series_plan(&ctx, "kubernetes", false, Some("1.36"), &no_fetch).unwrap_err().contains("is turned on"));

        // 1.36 set up here
        let ctx = system("ser-on", Family::Debian, &[("/etc/os-release", osr), (src, file.as_str()), (keyfile, KEY)], &arch);
        let e = env(&ctx);
        assert_eq!(state(&ctx, &e, k), State::On);
        assert_eq!(series_here(&ctx, &e, k), Some("1.36"));
        assert_eq!(keys_here(&ctx, &e, k).len(), 1);
        assert!(set_series_plan(&ctx, "kubernetes", true, Some("1.36"), &fetch_v("1.36")).unwrap_err().contains("1.36 is already on"));
        assert!(set_plan(&ctx, "kubernetes", true, &no_fetch).unwrap_err().contains("already on"));
        // moved to 1.37: the file rewritten, the same key left as it is
        let p = set_series_plan(&ctx, "kubernetes", true, Some("1.37"), &fetch_v("1.37")).unwrap();
        assert_eq!(p.title, "Switch Kubernetes from 1.36 to 1.37");
        assert_eq!(p.steps.len(), 1, "{:?}", p.steps);
        assert!(written(&p, src).unwrap().contains("/v1.37/deb/"));
        assert!(p.notes.iter().any(|n| n.contains("stay as they are")), "{:?}", p.notes);
        // a key that isn't pinned is refused there too
        let other = |_: &str| -> Result<Vec<u8>, String> { Ok(crate::sys::pgp::tests_key().as_bytes().to_vec()) };
        assert!(set_series_plan(&ctx, "kubernetes", true, Some("1.35"), &other).unwrap_err().contains("refused the signing key"));
        // removed as set up
        let p = set_plan(&ctx, "kubernetes", false, &no_fetch).unwrap();
        assert_eq!(p.title, "Remove Kubernetes 1.36");
        assert!(p.steps.contains(&Step::Remove { path: src.into() }) && p.steps.contains(&Step::Remove { path: keyfile.into() }), "{:?}", p.steps);

        // edited since: a comment added still reads as 1.36; another address altogether doesn't
        let commented = format!("# pinned for the cluster\n{file}");
        let ctx = system("ser-edit", Family::Debian, &[("/etc/os-release", osr), (src, commented.as_str()), (keyfile, KEY)], &arch);
        assert_eq!(series_here(&ctx, &env(&ctx), k), Some("1.36"));
        let moved = file.replace("pkgs.k8s.io/core:/stable:/v1.36", "pkgs.k8s.io/core:/stable:/v1.38");
        let ctx = system("ser-edit2", Family::Debian, &[("/etc/os-release", osr), (src, moved.as_str()), (keyfile, KEY)], &arch);
        assert_eq!(series_here(&ctx, &env(&ctx), k), None);
        assert!(set_series_plan(&ctx, "kubernetes", true, Some("1.37"), &no_fetch).unwrap_err().contains("changed since ctrlpanel wrote it"));
        // set up outside ctrlpanel
        let own = "deb [signed-by=/etc/apt/keyrings/k8s.gpg] https://pkgs.k8s.io/core:/stable:/v1.34/deb/ /\n";
        let ctx = system("ser-own", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/k8s.list", own)], &arch);
        assert_eq!(state(&ctx, &env(&ctx), k), State::On);
        assert!(set_series_plan(&ctx, "kubernetes", true, Some("1.37"), &no_fetch).unwrap_err().contains("set up outside ctrlpanel"));
    }

    /// Elastic's apt file is named after its series, as Elastic's instructions name theirs: a
    /// move from 9.x to 8.x writes the 8.x file and removes the 9.x one, and keeps the key both
    /// name. On dnf, PostgreSQL's server series is the second section of one file.
    #[test]
    fn release_series_files() {
        const ELASTIC: &str = include_str!("../../tests/fixtures/keys/elastic.asc");
        const PGDG: &str = include_str!("../../tests/fixtures/keys/pgdg-rhel.asc");
        let osr = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n";
        let arch = [("dpkg --print-architecture", 0, "amd64\n")];
        let e = Env { id: "ubuntu".into(), like: vec!["debian".into()], version: "24.04".into(), major: "24".into(), codename: "noble".into(), family: Family::Debian, arch: "amd64".into(), series: String::new() };
        let nine = v::elastic(&e).unwrap().files.remove(0);
        assert_eq!(nine.0, "/etc/apt/sources.list.d/elastic-9.x.sources", "the name earlier versions wrote");
        let fetch = |url: &str| -> Result<Vec<u8>, String> {
            assert_eq!(url, "https://artifacts.elastic.co/GPG-KEY-elasticsearch");
            Ok(ELASTIC.as_bytes().to_vec())
        };
        let key = "/etc/apt/keyrings/elasticsearch.asc";
        let ctx = system("ser-el", Family::Debian, &[("/etc/os-release", osr), (nine.0, nine.1.as_str()), (key, ELASTIC)], &arch);
        let k = find(&ctx, "elastic").unwrap();
        assert_eq!(series_here(&ctx, &env(&ctx), k), Some("9.x"));
        let p = set_series_plan(&ctx, "elastic", true, Some("8.x"), &fetch).unwrap();
        let eight = written(&p, "/etc/apt/sources.list.d/elastic-8.x.sources").unwrap();
        assert!(eight.contains("URIs: https://artifacts.elastic.co/packages/8.x/apt\n"), "{eight}");
        assert!(p.steps.contains(&Step::Remove { path: nine.0.into() }));
        assert!(!p.steps.iter().any(|s| matches!(s, Step::Remove { path } | Step::Write { path, .. } if path == key)), "{:?}", p.steps);
        let ctx = system("ser-el8", Family::Debian, &[("/etc/os-release", osr), ("/etc/apt/sources.list.d/elastic-8.x.sources", eight), (key, ELASTIC)], &arch);
        let e8 = env(&ctx);
        assert_eq!(series_here(&ctx, &e8, k), Some("8.x"));
        assert_eq!(managed(&ctx), vec![("elastic", vec!["/etc/apt/sources.list.d/elastic-8.x.sources"])]);
        let p = set_plan(&ctx, "elastic", false, &no_fetch).unwrap();
        assert!(p.steps.contains(&Step::Remove { path: "/etc/apt/sources.list.d/elastic-8.x.sources".into() }) && p.steps.contains(&Step::Remove { path: key.into() }), "{:?}", p.steps);

        let osr = "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.7\"\n";
        let fetch = |_: &str| -> Result<Vec<u8>, String> { Ok(PGDG.as_bytes().to_vec()) };
        let ctx = system("ser-pg", Family::Rhel, &[("/etc/os-release", osr)], &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let p = set_series_plan(&ctx, "pgdg", true, Some("16"), &fetch).unwrap();
        let repo = written(&p, "/etc/yum.repos.d/pgdg-redhat-all.repo").unwrap();
        assert!(repo.contains("[pgdg-common]\n") && repo.contains("[pgdg16]\n") && repo.contains("baseurl=https://download.postgresql.org/pub/repos/yum/16/redhat/rhel-9-$basearch\n"), "{repo}");
        assert!(!repo.contains("pgdg18"), "{repo}");
        let ctx = system("ser-pg2", Family::Rhel, &[("/etc/os-release", osr), ("/etc/yum.repos.d/pgdg-redhat-all.repo", repo), ("/etc/pki/rpm-gpg/PGDG-RPM-GPG-KEY-RHEL", PGDG)], &[("uname -m", 0, "x86_64\n"), (RPMQA, 0, "")]);
        let p = set_series_plan(&ctx, "pgdg", true, Some("17"), &fetch).unwrap();
        assert_eq!(p.title, "Switch PostgreSQL (PGDG) from 16 to 17");
        assert!(written(&p, "/etc/yum.repos.d/pgdg-redhat-all.repo").unwrap().contains("[pgdg17]\n"));
        assert!(!p.steps.iter().any(|s| matches!(s, Step::Run { .. })), "no module step on a move: {:?}", p.steps);
    }
}
