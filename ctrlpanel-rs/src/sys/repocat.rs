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
    Env { id: get("ID"), version: get("VERSION_ID"), major: get("VERSION_ID").split('.').next().unwrap_or("").to_string(), codename, family: ctx.family, like, arch }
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
    /// A third-party repository.
    Third(&'static Third),
}

/// A third-party repository and how it is set up.
#[derive(Debug)]
pub struct Third {
    /// Text every entry of it has in its URL, to recognise it however it was set up.
    pub base: &'static str,
    /// Catalog entries turned on first, which it needs (EPEL needs CRB).
    pub first: &'static [&'static str],
    /// How it is added.
    pub how: How,
}

/// How a third-party repository is added.
#[derive(Debug)]
pub enum How {
    /// A package in the distribution's own signed repositories that sets it up (epel-release on
    /// AlmaLinux and Rocky).
    Package { pkg: &'static str },
    /// The vendor's keys, fetched when the change is previewed and refused unless every primary
    /// key in them is one of `fingerprints` (as the vendor publishes them), then its repository
    /// files. `setup` gives both for a release, or None where the vendor doesn't support it.
    Keyed { fingerprints: &'static [&'static str], setup: fn(&Env) -> Option<Setup> },
}

/// What a keyed third-party repository writes on one release.
pub struct Setup {
    /// Each key: where it is downloaded from, and the file it is written to.
    pub keys: Vec<(String, &'static str)>,
    /// The repository files (path, content); the first is how ctrlpanel knows it set it up.
    pub files: Vec<(&'static str, String)>,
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
    k.distros.contains(&e.id.as_str()) || (k.distros.contains(&"ubuntu") && e.like.iter().any(|l| l == "ubuntu"))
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

/// Whether a parsed entry is the archive of release `codename`.
fn is_archive(r: &Repo, codename: &str) -> bool {
    let sv: Vec<&str> = r.suites.split_whitespace().collect();
    let cv: Vec<&str> = r.components.split_whitespace().collect();
    r.kind.split_whitespace().any(|k| k == "deb") && r.uri.split_whitespace().any(|u| apt_archive(u, &sv, &cv, codename))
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
        Ctl::AptComponent(c) => {
            // by suite: on for a suite when any of its entries has it (a component can have a line of its own)
            let arch: Vec<Repo> = apt_entries(ctx).into_iter().filter(|r| r.enabled && is_archive(r, &e.codename)).collect();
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
            if !all.iter().any(|r| r.enabled && is_archive(r, &e.codename)) {
                return State::Unavailable("no entry for the distribution's archive in the apt sources".into());
            }
            let src = |r: &Repo| r.enabled && r.kind.split_whitespace().any(|k| k == "deb-src") && r.uri.split_whitespace().any(|u| apt_archive(u, &r.suites.split_whitespace().collect::<Vec<_>>(), &r.components.split_whitespace().collect::<Vec<_>>(), &e.codename));
            if all.iter().any(src) { State::On } else { State::Off }
        }
        Ctl::AptPocket { suffix, .. } => {
            let suite = format!("{}-{suffix}", e.codename);
            if apt_entries(ctx).iter().any(|r| r.enabled && is_archive(r, &e.codename) && r.suites.split_whitespace().any(|s| s == suite)) { State::On } else { State::Off }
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
                Family::Rhel => dnf_repos(ctx).iter().any(|r| r.enabled && r.uri.contains(t.base)),
                Family::Arch => ctx.file("/etc/pacman.conf").is_some_and(|c| c.lines().any(|l| !l.trim_start().starts_with('#') && l.contains(t.base))),
                _ => apt_entries(ctx).iter().any(|r| r.enabled && r.uri.contains(t.base)),
            };
            let pkg = matches!(t.how, How::Package { pkg } if ctx.installed().contains(pkg));
            if here || pkg {
                State::On
            } else if let How::Keyed { setup, .. } = t.how
                && setup(e).is_none()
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
    let o = match run(&["curl", "-fsSL", "--proto", "=https", "--max-time", "30", "--max-filesize", "1048576", url]) {
        Ok(o) => o,
        Err(_) => run(&["wget", "-q", "-O", "-", "--https-only", "--timeout=30", url]).map_err(|_| "neither curl nor wget is installed, so the signing key can't be downloaded".to_string())?,
    };
    if !o.status.success() {
        return Err(format!("couldn't download {url}: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(o.stdout)
}

/// An ASCII-armored copy of a key (RFC 9580 6; the CRC-24 line is optional and left out), so it
/// can be written as text: apt reads armored keys from a `.asc` file, rpm imports them.
fn armor(key: &[u8]) -> String {
    if key.iter().position(|b| !b.is_ascii_whitespace()).is_some_and(|i| key[i..].starts_with(b"-----BEGIN PGP")) {
        return String::from_utf8_lossy(key).into_owned();
    }
    let b64 = crate::sys::sshkeys::b64_encode(key);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    format!("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n", lines.join("\n"))
}

/// The plan that turns catalog entry `id` on or off (adds or removes a third-party one).
/// `fetch` downloads a vendor's key (the tests pass their own).
pub fn set_plan(ctx: &Ctx, id: &str, on: bool, fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Plan, String> {
    let e = env(ctx);
    let k = find(ctx, id).ok_or_else(|| format!("{id} isn't in the repository catalog for {} (ctrlpanel pkg repos lists it)", if e.id.is_empty() { "this system" } else { &e.id }))?;
    let st = state(ctx, &e, k);
    match (&st, on) {
        (State::Shown, _) => return Err(format!("{}: {}", k.name, if k.warn.is_empty() { "ctrlpanel only shows it" } else { k.warn })),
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
    let mut plan = Plan::new(format!("{verb} {}", k.name), "packages");
    match k.ctl {
        Ctl::Info => unreachable!("handled above"),
        Ctl::AptComponent(c) => {
            for (path, text, deb822) in apt_files(ctx) {
                let (new, n) = apt_edit(&text, deb822, AptPart::Component(c), on, &e.codename);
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
            for (path, text, deb822) in apt_files(ctx) {
                let (new, n) = apt_src_edit(&text, deb822, on, &e.codename);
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
    if on && !k.warn.is_empty() {
        plan.notes.push(k.warn.into());
    }
    Ok(plan)
}

/// Turn a pocket of the apt archive on or off. On: an entry of it that is there but off
/// (commented out, `Enabled: no`) is turned back on; where there is none, the suite is added next
/// to the release's own, or (`uri`) an entry of its own is added after the release's. Off: the
/// suite leaves the stanzas that list it with others, and its own entries are turned off
/// (commented out, `Enabled: no`); nothing is deleted.
fn apt_pocket(ctx: &Ctx, e: &Env, plan: &mut Plan, suite: &str, uri: Option<&str>, on: bool) -> Result<(), String> {
    let files = apt_files(ctx);
    let only = |r: &Repo| r.suites.split_whitespace().eq([suite]);
    let ours = |r: &Repo| r.uri.split_whitespace().any(|u| apt_archive(u, &[suite], &r.components.split_whitespace().collect::<Vec<_>>(), &e.codename));
    let mut news: Vec<(String, String, String, bool)> = files.iter().map(|(p, t, d)| (p.clone(), t.clone(), t.clone(), *d)).collect();
    for (path, _, new, deb822) in news.iter_mut() {
        let entries = if *deb822 { repos::parse_deb822(path, new) } else { repos::parse_list(path, new) };
        if on {
            for r in entries.iter().filter(|r| only(r) && !r.enabled && ours(r)) {
                *new = repos::toggled(new, r, true)?;
            }
        } else {
            *new = apt_edit(new, *deb822, AptPart::Suite(suite), false, &e.codename).0;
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
                    *new = apt_edit(new, *deb822, AptPart::Suite(suite), true, &e.codename).0;
                }
            }
            Some(u) => {
                // an entry of its own, after the release's: its types, components and key
                let base = news.iter().position(|(path, _, text, deb822)| {
                    let entries = if *deb822 { repos::parse_deb822(path, text) } else { repos::parse_list(path, text) };
                    entries.iter().any(|r| r.enabled && is_archive(r, &e.codename) && r.suites.split_whitespace().any(|s| s == e.codename))
                });
                let i = base.ok_or_else(|| format!("there's no entry for {} itself to model {suite} on", e.codename))?;
                let (path, _, text, deb822) = &news[i];
                let entries = if *deb822 { repos::parse_deb822(path, text) } else { repos::parse_list(path, text) };
                let r = entries.into_iter().find(|r| r.enabled && is_archive(r, &e.codename) && r.suites.split_whitespace().any(|s| s == e.codename)).expect("found above");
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
        How::Package { pkg } if on => plan.steps.push(Step::run_undo(&["dnf", "-y", "install", pkg], &["dnf", "-y", "remove", pkg])),
        How::Package { pkg } => {
            plan.steps.push(Step::run_undo(&["dnf", "-y", "remove", pkg], &["dnf", "-y", "install", pkg]));
            plan.notes.push("packages already installed from it stay installed".into());
        }
        How::Keyed { fingerprints, setup } => {
            let s = setup(e).ok_or_else(|| format!("{} isn't offered for {} {}", k.name, e.id, if e.codename.is_empty() { &e.version } else { &e.codename }))?;
            if on {
                let mut seen = Vec::new();
                for (url, path) in &s.keys {
                    let key = fetch(url)?;
                    let got = crate::sys::pgp::check_pinned(&key, fingerprints).map_err(|why| format!("refused the signing key from {url}: {why}"))?;
                    seen.extend(got.iter().map(|f| crate::sys::pgp::spaced(f)));
                    plan.steps.push(Step::Write { path: path.to_string(), content: armor(&key), mode: 0o644 });
                }
                for (path, content) in s.files {
                    plan.steps.push(Step::Write { path: path.to_string(), content, mode: 0o644 });
                }
                plan.notes.push(format!("signing key {} checked against the fingerprint published at {}", seen.join(", "), k.source));
                plan.notes.push(format!("{} reads it at its next refresh (Packages › refresh)", if e.family == Family::Rhel { "dnf" } else { "apt" }));
            } else {
                if !s.files.first().is_some_and(|(f, _)| ctx.exists(f)) {
                    return Err(format!("{} was set up outside ctrlpanel: turn its entry off in Sources", k.name));
                }
                for path in s.files.iter().map(|(f, _)| *f).chain(s.keys.iter().map(|(_, p)| *p)) {
                    if ctx.exists(path) {
                        plan.steps.push(Step::Remove { path: path.to_string() });
                    }
                }
                plan.notes.push("packages already installed from it stay installed".into());
            }
        }
    }
    Ok(())
}


// ---- Third-party repositories. Each file follows the vendor's own definition (cited at its
// entry), with its key in a file of its own.

/// A deb822 entry for a third-party apt repository.
fn deb822(name: &str, uri: &str, suite: &str, comps: &str, arch: &str, key: &str) -> String {
    format!("# {name}, set up by ctrlpanel\nTypes: deb\nURIs: {uri}\nSuites: {suite}\nComponents: {comps}\nArchitectures: {arch}\nSigned-By: {key}\n")
}

/// Ubuntu's version for a codename (vendors name their directories by version).
fn ubuntu_version(codename: &str) -> Option<&'static str> {
    Some(match codename {
        "jammy" => "22.04",
        "noble" => "24.04",
        "questing" => "25.10",
        "resolute" => "26.04",
        _ => return None,
    })
}

/// Whether a release is Ubuntu or one of its derivatives.
fn ubuntuish(e: &Env) -> bool {
    e.id == "ubuntu" || e.like.iter().any(|l| l == "ubuntu")
}

/// Microsoft's repositories for Debian, Ubuntu, Fedora and RHEL's family: those created after
/// April 2025 use the 2025 key, older ones the original key.
fn microsoft(e: &Env) -> Option<Setup> {
    let (dist, ver, new) = match e.family {
        Family::Debian if ubuntuish(e) => ("ubuntu", ubuntu_version(&e.codename)?, matches!(e.codename.as_str(), "questing" | "resolute")),
        Family::Debian if e.id == "debian" => match e.codename.as_str() {
            "bookworm" => ("debian", "12", false),
            "trixie" => ("debian", "13", true),
            _ => return None,
        },
        Family::Rhel if e.id == "fedora" && matches!(e.major.as_str(), "43" | "44") => ("fedora", e.major.as_str(), true),
        Family::Rhel if e.id != "fedora" && matches!(e.major.as_str(), "9" | "10") => ("rhel", e.major.as_str(), e.major == "10"),
        _ => return None,
    };
    let url = if new { "https://packages.microsoft.com/keys/microsoft-2025.asc" } else { "https://packages.microsoft.com/keys/microsoft.asc" };
    if e.family == Family::Debian {
        if !["amd64", "arm64", "armhf"].contains(&e.arch.as_str()) {
            return None;
        }
        let key = if new { "/etc/apt/keyrings/microsoft-2025.asc" } else { "/etc/apt/keyrings/microsoft.asc" };
        let repo = deb822("Microsoft packages", &format!("https://packages.microsoft.com/{dist}/{ver}/prod"), &e.codename, "main", &e.arch, key);
        return Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/apt/sources.list.d/microsoft-prod.sources", repo)] });
    }
    let key = if new { "/etc/pki/rpm-gpg/microsoft-2025.asc" } else { "/etc/pki/rpm-gpg/microsoft.asc" };
    let repo = format!("[packages-microsoft-com-prod]\nname=Microsoft packages (set up by ctrlpanel)\nbaseurl=https://packages.microsoft.com/{dist}/{ver}/prod/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/microsoft-prod.repo", repo)] })
}

/// Docker CE for Fedora, RHEL and CentOS Stream (the releases Docker lists).
fn docker_rpm(e: &Env) -> Option<Setup> {
    let ok = match e.id.as_str() {
        "fedora" => matches!(e.major.as_str(), "43" | "44" | "45"),
        "rhel" => matches!(e.major.as_str(), "8" | "9" | "10"),
        "centos" => matches!(e.major.as_str(), "9" | "10"),
        _ => false,
    };
    if !ok {
        return None;
    }
    let key = "/etc/pki/rpm-gpg/docker-ce.asc";
    let repo = format!("[docker-ce-stable]\nname=Docker CE Stable - $basearch (set up by ctrlpanel)\nbaseurl=https://download.docker.com/linux/{}/$releasever/$basearch/stable\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\n", e.id);
    Some(Setup { keys: vec![(format!("https://download.docker.com/linux/{}/gpg", e.id), key)], files: vec![("/etc/yum.repos.d/docker-ce.repo", repo)] })
}

/// Google Chrome for Debian and Ubuntu (64-bit x86 only), as Chrome's own package writes it.
fn chrome(e: &Env) -> Option<Setup> {
    if e.arch != "amd64" {
        return None;
    }
    let key = "/etc/apt/keyrings/google-chrome.asc";
    let repo = deb822("Google Chrome", "https://dl.google.com/linux/chrome-stable/deb/", "stable", "main", "amd64", key);
    Some(Setup { keys: vec![("https://dl.google.com/linux/linux_signing_key.pub".into(), key)], files: vec![("/etc/apt/sources.list.d/google-chrome.sources", repo)] })
}

/// HashiCorp's tools for the releases its packaging guide lists.
fn hashicorp(e: &Env) -> Option<Setup> {
    if e.family == Family::Debian {
        let ok = if ubuntuish(e) { matches!(e.codename.as_str(), "jammy" | "noble" | "questing" | "resolute") } else { e.id == "debian" && e.codename == "trixie" };
        if !ok {
            return None;
        }
        let key = "/etc/apt/keyrings/hashicorp.asc";
        let repo = deb822("HashiCorp", "https://apt.releases.hashicorp.com", &e.codename, "main", &e.arch, key);
        return Some(Setup { keys: vec![("https://apt.releases.hashicorp.com/gpg".into(), key)], files: vec![("/etc/apt/sources.list.d/hashicorp.sources", repo)] });
    }
    let dir = match e.id.as_str() {
        "fedora" if matches!(e.major.as_str(), "43" | "44" | "45") => "fedora",
        "rhel" | "centos" | "almalinux" | "rocky" if matches!(e.major.as_str(), "8" | "9" | "10") => "RHEL",
        _ => return None,
    };
    let key = "/etc/pki/rpm-gpg/RPM-GPG-KEY-hashicorp";
    let repo = format!("[hashicorp]\nname=HashiCorp Stable - $basearch (set up by ctrlpanel)\nbaseurl=https://rpm.releases.hashicorp.com/{dir}/$releasever/$basearch/stable\nenabled=1\ngpgcheck=1\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![("https://rpm.releases.hashicorp.com/gpg".into(), key)], files: vec![("/etc/yum.repos.d/hashicorp.repo", repo)] })
}

/// The PostgreSQL project's apt repository (PGDG), for the releases its wiki lists.
fn pgdg(e: &Env) -> Option<Setup> {
    let ok = if ubuntuish(e) { matches!(e.codename.as_str(), "jammy" | "noble" | "resolute") } else { e.id == "debian" && matches!(e.codename.as_str(), "bookworm" | "trixie") };
    if !ok || !["amd64", "arm64", "ppc64el"].contains(&e.arch.as_str()) {
        return None;
    }
    let key = "/etc/apt/keyrings/postgresql.asc";
    let repo = deb822("PostgreSQL (PGDG)", "https://apt.postgresql.org/pub/repos/apt", &format!("{}-pgdg", e.codename), "main", &e.arch, key);
    Some(Setup { keys: vec![("https://www.postgresql.org/media/keys/ACCC4CF8.asc".into(), key)], files: vec![("/etc/apt/sources.list.d/pgdg.sources", repo)] })
}

/// RPM Fusion's free or nonfree repositories, as its release packages define them (the EL
/// metalink over HTTPS, which the same host serves for Fedora).
fn rpmfusion(e: &Env, part: &'static str) -> Option<Setup> {
    let kind = if part == "free" { "Free" } else { "Nonfree" };
    if e.id == "fedora" {
        let v: u32 = e.major.parse().ok()?;
        if !(33..=46).contains(&v) {
            return None;
        }
        let (key, url) = if part == "free" {
            ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-fedora-2020", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-fedora-2020")
        } else {
            ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-fedora-2020", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-fedora-2020")
        };
        let section = |id: &str, name: &str, repo: &str| format!("[{id}]\nname=RPM Fusion for Fedora $releasever - {name}\nmetalink=https://mirrors.rpmfusion.org/metalink?repo={repo}&arch=$basearch\nenabled=1\nmetadata_expire=14d\ntype=rpm-md\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n");
        let (main, upd): (&'static str, &'static str) = if part == "free" { ("/etc/yum.repos.d/rpmfusion-free.repo", "/etc/yum.repos.d/rpmfusion-free-updates.repo") } else { ("/etc/yum.repos.d/rpmfusion-nonfree.repo", "/etc/yum.repos.d/rpmfusion-nonfree-updates.repo") };
        return Some(Setup {
            keys: vec![(url.into(), key)],
            files: vec![(main, section(&format!("rpmfusion-{part}"), kind, &format!("{part}-fedora-$releasever"))), (upd, section(&format!("rpmfusion-{part}-updates"), &format!("{kind} - Updates"), &format!("{part}-fedora-updates-released-$releasever")))],
        });
    }
    let m = e.major.as_str();
    if !matches!(m, "9" | "10") {
        return None;
    }
    let (key, url): (&'static str, &'static str) = match (part, m) {
        ("free", "9") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-9", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-el-9"),
        ("free", _) => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-free-el-10", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-free-el-10"),
        (_, "9") => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-el-9", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-el-9"),
        _ => ("/etc/pki/rpm-gpg/RPM-GPG-KEY-rpmfusion-nonfree-el-10", "https://rpmfusion.org/keys?action=AttachFile&do=get&target=RPM-GPG-KEY-rpmfusion-nonfree-el-10"),
    };
    let file: &'static str = if part == "free" { "/etc/yum.repos.d/rpmfusion-free-updates.repo" } else { "/etc/yum.repos.d/rpmfusion-nonfree-updates.repo" };
    let repo = format!("[rpmfusion-{part}-updates]\nname=RPM Fusion for EL {m} - {kind} - Updates\nmetalink=https://mirrors.rpmfusion.org/metalink?repo={part}-el-updates-released-{m}&arch=$basearch\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file://{key}\n");
    Some(Setup { keys: vec![(url.into(), key)], files: vec![(file, repo)] })
}

fn rpmfusion_free(e: &Env) -> Option<Setup> {
    rpmfusion(e, "free")
}

fn rpmfusion_nonfree(e: &Env) -> Option<Setup> {
    rpmfusion(e, "nonfree")
}

/// EPEL on RHEL itself, as the epel-release package defines it (on AlmaLinux and Rocky the
/// distribution's own epel-release package is used instead).
fn epel_rhel(e: &Env) -> Option<Setup> {
    let (repo, key, url) = match e.major.as_str() {
        "9" => (
            "[epel]\nname=Extra Packages for Enterprise Linux 9 - $basearch\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-9&arch=$basearch&infra=$infra&content=$contentdir\nenabled=1\ngpgcheck=1\ncountme=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-9\n",
            "/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-9",
            "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-9",
        ),
        "10" => (
            "[epel]\nname=Extra Packages for Enterprise Linux $releasever - $basearch\nmetalink=https://mirrors.fedoraproject.org/metalink?repo=epel-$releasever${stream:+s}&arch=$basearch\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-$releasever_major\ngpgcheck=1\nrepo_gpgcheck=0\nmetadata_expire=24h\ncountme=1\nenabled=1\n",
            "/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-10",
            "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-10",
        ),
        _ => return None,
    };
    Some(Setup { keys: vec![(url.into(), key)], files: vec![("/etc/yum.repos.d/epel.repo", repo.into())] })
}

/// ELRepo, exactly as its elrepo-release package defines it (http mirrors; every package is
/// signature-checked). EL9 also needs the 2009 key for packages released before 2025.
fn elrepo(e: &Env) -> Option<Setup> {
    let m = e.major.as_str();
    let (keys, gpgkey): (Vec<(String, &'static str)>, &str) = match m {
        "9" => (
            vec![("https://www.elrepo.org/RPM-GPG-KEY-elrepo.org".into(), "/etc/pki/rpm-gpg/RPM-GPG-KEY-elrepo.org"), ("https://www.elrepo.org/RPM-GPG-KEY-v2-elrepo.org".into(), "/etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org")],
            "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-elrepo.org file:///etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org",
        ),
        "10" => (vec![("https://www.elrepo.org/RPM-GPG-KEY-v2-elrepo.org".into(), "/etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org")], "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-v2-elrepo.org"),
        _ => return None,
    };
    let repo = format!(
        "### Name: ELRepo.org Community Enterprise Linux Repository for el{m}\n### URL: https://elrepo.org/\n\n[elrepo]\nname=ELRepo.org Community Enterprise Linux Repository - el{m}\nbaseurl=http://elrepo.org/linux/elrepo/el{m}/$basearch/\n\thttp://mirrors.coreix.net/elrepo/elrepo/el{m}/$basearch/\n\thttp://mirror.rackspace.com/elrepo/elrepo/el{m}/$basearch/\n\thttp://linux-mirrors.fnal.gov/linux/elrepo/elrepo/el{m}/$basearch/\nmirrorlist=http://mirrors.elrepo.org/mirrors-elrepo.el{m}\nenabled=1\ncountme=1\ngpgcheck=1\ngpgkey={gpgkey}\n"
    );
    Some(Setup { keys, files: vec![("/etc/yum.repos.d/elrepo.repo", repo)] })
}

/// `text` with source packages (deb-src) turned on or off for the archive of `codename`, and how
/// many entries changed. deb822: deb-src in the Types of each archive stanza. One-line: the
/// archive's deb-src lines commented out, or back in; where there are none, a deb-src twin added
/// after each deb line.
pub fn apt_src_edit(text: &str, deb822: bool, on: bool, codename: &str) -> (String, usize) {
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
            let archive = r.is_some_and(|r| r.enabled && r.uri.split_whitespace().any(|u| apt_archive(u, &r.suites.split_whitespace().collect::<Vec<_>>(), &r.components.split_whitespace().collect::<Vec<_>>(), codename)));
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
    let archive = |r: &Repo| apt_archive(&r.uri, &r.suites.split_whitespace().collect::<Vec<_>>(), &r.components.split_whitespace().collect::<Vec<_>>(), codename);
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
const fn k(id: &'static str, name: &'static str, distros: &'static [&'static str], origin: Origin, about: &'static str, warn: &'static str, ctl: Ctl, source: &'static str) -> Known {
    Known { id, name, distros, origin, default_in: &[], required: false, about, warn, ctl, source }
}

const EL: &[&str] = &["almalinux", "rocky"];
const DEB_AREAS: &str = "https://www.debian.org/doc/debian-policy/ch-archive.html#archive-areas";
const UBU_ARCHIVE: &str = "https://documentation.ubuntu.com/project/how-ubuntu-is-made/concepts/package-archive/";
const FEDORA_REPOS: &str = "https://docs.fedoraproject.org/en-US/quick-docs/fedora-repositories/";
const FEDORA_3RD: &str = "https://docs.fedoraproject.org/en-US/workstation-working-group/third-party-repos/";
const ALMA_REPOS: &str = "https://wiki.almalinux.org/repos/AlmaLinux.html";
const ROCKY_REPOS: &str = "https://docs.rockylinux.org/10/teams/rel_eng/repo/";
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
    Known { default_in: &["10"], ..k("crb", "CRB (CodeReady Linux Builder)", &["almalinux"], Origin::Optional, "Libraries and tools for building software; many EPEL packages need it. On by default in AlmaLinux 10", "", Ctl::Dnf("crb"), ALMA_REPOS) },
    k("crb", "CRB (CodeReady Linux Builder)", &["rocky"], Origin::Optional, "Libraries and tools for building software; many EPEL packages need it", "", Ctl::Dnf("crb"), ROCKY_REPOS),
    k("highavailability", "HighAvailability", EL, Origin::Optional, "Cluster failover (pacemaker, corosync)", "", Ctl::Dnf("highavailability"), ALMA_REPOS),
    k("resilientstorage", "ResilientStorage", EL, Origin::Optional, "Shared and clustered storage (GFS2); gone in the 10 releases", "", Ctl::Dnf("resilientstorage"), ALMA_REPOS),
    k("rt", "RT", EL, Origin::Optional, "The real-time kernel (x86-64)", "", Ctl::Dnf("rt"), ALMA_REPOS),
    k("nfv", "NFV", EL, Origin::Optional, "Real-time for network functions virtualisation (x86-64)", "", Ctl::Dnf("nfv"), ALMA_REPOS),
    k("sap", "SAP", EL, Origin::Optional, "Components for SAP NetWeaver", "", Ctl::Dnf("sap"), ALMA_REPOS),
    k("saphana", "SAP HANA", EL, Origin::Optional, "Components for SAP HANA and S/4HANA", "", Ctl::Dnf("saphana"), ALMA_REPOS),
    k("plus", "Plus", EL, Origin::Optional, "Patched replacements of core packages (a .plus suffix) and extra builds", "replaces packages from BaseOS and AppStream with changed versions", Ctl::Dnf("plus"), ROCKY_REPOS),
    k("security", "Security", &["rocky"], Origin::Optional, "Urgent security fixes ahead of the upstream ones, replaced by the official updates", "", Ctl::Dnf("security"), ROCKY_REPOS),
    k("devel", "Devel", &["rocky"], Origin::Optional, "The build root and i686 packages, unsupported", "Rocky: \"DO NOT LEAVE ENABLED\": turn it off again when done", Ctl::Dnf("devel"), ROCKY_REPOS),
    // ---- RHEL: subscription-manager owns the repositories (redhat.repo is rewritten)
    Known { required: true, ..k("baseos", "BaseOS", &["rhel"], Origin::Default, "The core operating system", "", Ctl::SubMan("rhel-{m}-for-{arch}-baseos-rpms"), RHEL_REPOS) },
    Known { required: true, ..k("appstream", "AppStream", &["rhel"], Origin::Default, "Applications, language runtimes and databases", "", Ctl::SubMan("rhel-{m}-for-{arch}-appstream-rpms"), RHEL_REPOS) },
    k("crb", "CodeReady Linux Builder", &["rhel"], Origin::Optional, "Developer libraries and tools, unsupported; EPEL needs it", "", Ctl::SubMan("codeready-builder-for-rhel-{m}-{arch}-rpms"), "https://docs.fedoraproject.org/en-US/epel/getting-started/"),
    k("highavailability", "High Availability", &["rhel"], Origin::Optional, "The High Availability add-on (a subscription of its own)", "", Ctl::SubMan("rhel-{m}-for-{arch}-highavailability-rpms"), "https://access.redhat.com/solutions/45930"),
    k("resilientstorage", "Resilient Storage", &["rhel"], Origin::Optional, "The Resilient Storage add-on (RHEL 9; discontinued in RHEL 10)", "", Ctl::SubMan("rhel-{m}-for-{arch}-resilientstorage-rpms"), "https://access.redhat.com/solutions/45930"),
    k("rt", "Real Time", &["rhel"], Origin::Optional, "RHEL for Real Time", "", Ctl::SubMan("rhel-{m}-for-{arch}-rt-rpms"), "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux_for_real_time/9/html-single/installing_rhel_9_for_real_time/index"),
    // ---- Third party, RPM
    k("epel", "EPEL (Extra Packages for Enterprise Linux)", EL, Origin::ThirdParty, "Fedora-built extra packages for RHEL's family, which never replace its own; from the distribution's epel-release package", "needs CRB, which is turned on with it", Ctl::Third(&Third { base: "epel", first: &["crb"], how: How::Package { pkg: "epel-release" } }), "https://docs.fedoraproject.org/en-US/epel/getting-started/"),
    k("epel", "EPEL (Extra Packages for Enterprise Linux)", &["rhel"], Origin::ThirdParty, "Fedora-built extra packages for RHEL, which never replace its own", "needs CodeReady Linux Builder, which is turned on with it", Ctl::Third(&Third { base: "epel", first: &["crb"], how: How::Keyed { fingerprints: &["FF8A D134 4597 106E CE81 3B91 8A38 72BF 3228 467C", "7D8D 15CB FC4E 6268 8591 FB26 33D9 8517 E37E D158"], setup: epel_rhel } }), "https://fedoraproject.org/security/"),
    k("rpmfusion-free", "RPM Fusion free", &["fedora"], Origin::ThirdParty, "Free software Fedora can't ship (patent-encumbered codecs and the like)", "", Ctl::Third(&Third { base: "rpmfusion.org/metalink?repo=free", first: &[], how: How::Keyed { fingerprints: &["E9A4 91A3 DE24 7814 E7E0 67EA E06F 8ECD D651 FF2E"], setup: rpmfusion_free } }), "https://rpmfusion.org/keys"),
    k("rpmfusion-nonfree", "RPM Fusion nonfree", &["fedora"], Origin::ThirdParty, "Redistributable software that isn't free (drivers, firmware, Steam)", "", Ctl::Third(&Third { base: "rpmfusion.org/metalink?repo=nonfree", first: &[], how: How::Keyed { fingerprints: &["79BD B88F 9BBF 7391 0FD4 095B 6A2A F961 9484 3C65"], setup: rpmfusion_nonfree } }), "https://rpmfusion.org/keys"),
    k("rpmfusion-free", "RPM Fusion free", &["almalinux", "rocky", "rhel"], Origin::ThirdParty, "Free software RHEL's family can't ship (patent-encumbered codecs and the like)", "needs EPEL, which is set up with it", Ctl::Third(&Third { base: "rpmfusion.org/metalink?repo=free", first: &["epel"], how: How::Keyed { fingerprints: &["EDC0 0FE7 418C 9DF7 EF49 91A4 7403 EA33 2964 58F3", "5FC4 AE73 FC2B 08B9 DFE7 EB99 0C84 89D8 DB85 DDD7"], setup: rpmfusion_free } }), "https://rpmfusion.org/keys"),
    k("rpmfusion-nonfree", "RPM Fusion nonfree", &["almalinux", "rocky", "rhel"], Origin::ThirdParty, "Redistributable software that isn't free (drivers, firmware)", "needs EPEL, which is set up with it", Ctl::Third(&Third { base: "rpmfusion.org/metalink?repo=nonfree", first: &["epel"], how: How::Keyed { fingerprints: &["BB24 128A 4BB3 C335 2C0B 75A2 E417 4E6B AAB2 12EA", "06DE E60A C32C 1F08 1BD5 47DB F447 105D 1BC7 B804"], setup: rpmfusion_nonfree } }), "https://rpmfusion.org/keys"),
    k("elrepo", "ELRepo", &["almalinux", "rocky", "rhel"], Origin::ThirdParty, "Hardware drivers as kernel modules (storage, network, graphics) and newer kernels (kernel-lt, kernel-ml)", "", Ctl::Third(&Third { base: "elrepo.org", first: &[], how: How::Keyed { fingerprints: &["B8A7 5587 4DA2 40C9 DAC4 E715 5160 0989 EAA3 1D4A", "96C0 104F 6315 4731 1E0B B1AE 309B C305 BAAD AE52"], setup: elrepo } }), "https://elrepo.org/wiki/doku.php?id=key"),
    k("docker", "Docker CE", &["fedora", "rhel", "centos"], Origin::ThirdParty, "Docker Engine, its CLI, containerd and the buildx and compose plugins", "", Ctl::Third(&Third { base: "download.docker.com", first: &[], how: How::Keyed { fingerprints: &["060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35"], setup: docker_rpm } }), "https://docs.docker.com/engine/install/fedora/"),
    k("microsoft", "Microsoft packages", &["debian", "ubuntu", "fedora", "rhel", "almalinux", "rocky"], Origin::ThirdParty, "Microsoft's packages: .NET, PowerShell, SQL Server tools, Defender for Endpoint and more", "", Ctl::Third(&Third { base: "packages.microsoft.com", first: &[], how: How::Keyed { fingerprints: &["BC52 8686 B50D 79E3 39D3 721C EB3E 94AD BE12 29CF", "AA86 F75E 427A 19DD 3334 6403 EE4D 7792 F748 182B"], setup: microsoft } }), "https://learn.microsoft.com/en-us/linux/packages"),
    k("hashicorp", "HashiCorp", &["debian", "ubuntu", "fedora", "rhel", "centos", "almalinux", "rocky"], Origin::ThirdParty, "Terraform, Vault, Consul, Nomad, Packer and HashiCorp's other tools", "", Ctl::Third(&Third { base: "releases.hashicorp.com", first: &[], how: How::Keyed { fingerprints: &["D55C 0D1A C78A 8D81 26CB 631C FC9C A96A CA02 6560"], setup: hashicorp } }), "https://www.hashicorp.com/trust/security"),
    // ---- Third party, apt
    k("chrome", "Google Chrome", &["debian", "ubuntu"], Origin::ThirdParty, "Google Chrome (64-bit x86); Chrome's package keeps this entry up to date once installed", "", Ctl::Third(&Third { base: "dl.google.com/linux/chrome", first: &[], how: How::Keyed { fingerprints: &["EB4C 1BFD 4F04 2F6D DDCC EC91 7721 F63B D38B 4796"], setup: chrome } }), "https://www.google.com/linuxrepositories/"),
    k("pgdg", "PostgreSQL (PGDG)", &["debian", "ubuntu"], Origin::ThirdParty, "Every supported PostgreSQL version and its extensions, from the PostgreSQL project", "", Ctl::Third(&Third { base: "apt.postgresql.org", first: &[], how: How::Keyed { fingerprints: &["B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8"], setup: pgdg } }), "https://www.postgresql.org/download/linux/debian/"),
    k("docker", "Docker CE", &["debian", "ubuntu"], Origin::ThirdParty, "Docker Engine, its CLI, containerd and the buildx and compose plugins", "Docker doesn't publish the fingerprint of its apt signing key, so ctrlpanel can't check the key: follow https://docs.docker.com/engine/install/", Ctl::Info, "https://docs.docker.com/engine/install/debian/"),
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
pub fn apt_edit(text: &str, deb822: bool, part: AptPart, add: bool, codename: &str) -> (String, usize) {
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
            let matching = enabled && uris.split_whitespace().any(|u| apt_archive(u, &sv, &cv, codename));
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
        let p = parse(l).filter(|(_, uri, suite, comps)| active && apt_archive(uri, &[suite.as_str()], &comps.iter().map(String::as_str).collect::<Vec<_>>(), codename));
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

    /// os-release values go into repository files: a codename with a line break in it can't add
    /// a field to the entry.
    #[test]
    fn release_values_are_plain_names() {
        let ctx = system("osr", Family::Debian, &[("/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=\"bookworm\\nTrusted: yes\"\n")], &[("dpkg --print-architecture", 0, "amd64\n")]);
        let e = env(&ctx);
        assert_eq!(e.codename, "bookwormnTrustedyes");
        assert!(!e.codename.contains(['\n', ' ', ':']));
    }
}
