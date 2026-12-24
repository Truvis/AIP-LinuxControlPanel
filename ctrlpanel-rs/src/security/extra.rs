// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Checks from a gap analysis of the catalog against the CIS benchmarks (Ubuntu 24.04, Debian
//! 12, RHEL 9) and the DISA STIGs (Ubuntu 24.04, RHEL 9) as ComplianceAsCode encodes them, and
//! against how intruders persist on Linux. Each detect reads files or runs a read-only command;
//! none has an automatic fix yet (each would change who can log in or what a package manager
//! trusts: the finding says what to change).
//!
//! | Check | Reads | Benchmark (ComplianceAsCode rule) |
//! |---|---|---|
//! | upd-pkg-signatures | dnf.conf and .repo files, `apt-config dump` and sources, pacman.conf | ensure_gpgcheck_globally_activated (CIS R9 1.2.1.2, RHEL-09-214015), enable_gpgcheck_for_all_repositories (RHEL-09-214025), ensure_gpgcheck_local_packages (RHEL-09-214020), apt_conf_disallow_unauthenticated (UBTU-24-300001) |
//! | upd-repo-keys | apt sources and their Signed-By key files (or embedded keys), /etc/apt/trusted.gpg and trusted.gpg.d with `dpkg-query -S`, .repo gpgkey files; a key lasts as long as a key in it can sign (signing subkeys included) | CIS U24/D12/R9 1.2.1.1 (manual), ensure_redhat_gpgkey_installed (RHEL-09-214010) for the RHEL key itself |
//! | ssh-keys-audit | /etc/passwd, `sshd -T` (authorizedkeysfile, authorizedkeyscommand, trustedusercakeys, authorizedprincipalscommand), each account's key files | none (ATT&CK T1098.004) |
//! | acct-root-path | sudoers secure_path, ENV_SUPATH, /etc/environment, root's shell files | accounts_root_path_dirs_no_write, root_path_no_dot, root_path_all_dirs (CIS 5.4.2.5) |
//! | acct-password-hashes | /etc/passwd, /etc/shadow, login.defs ENCRYPT_METHOD | accounts_password_all_shadowed (CIS 7.2.1), set_password_hashing_algorithm_logindefs (CIS 5.4.1.4, UBTU-24-400400, RHEL-09-611140), accounts_password_all_shadowed_sha512 (RHEL-09-671015) |
//! | acct-trust-files | hosts.equiv, shosts.equiv, each home's .rhosts, .shosts, .netrc, .forward | no_rsh_trust_files, no_forward_files, no_netrc_files (CIS U24/D12 7.2.10, R9 7.2.9), no_host_based_files (RHEL-09-252070), no_user_host_based_files (RHEL-09-252075) |
//! | acct-unique-ids | /etc/passwd, /etc/group | account_unique_id, group_unique_id, account_unique_name, group_unique_name (CIS 7.2.4-7.2.8), accounts_root_gid_zero, groups_no_zero_gid_except_root (CIS 5.4.2.2-5.4.2.3), RHEL-09-411030, RHEL-09-411110 |
//! | ctr-api-exposed | daemon.json, docker.service, listening sockets, the engine sockets' modes | none (ATT&CK T1610, T1611, T1133) |
//! | kernel-userns | user.max_user_namespaces, kernel.unprivileged_userns_clone, kernel.apparmor_restrict_unprivileged_userns | sysctl_user_max_user_namespaces_no_remediation (RHEL-09-213105) |
//! | kernel-cpu-mitigations | /sys/devices/system/cpu/vulnerabilities, /proc/cmdline | grub2_pti_argument (RHEL-09-212050) |
//! | kernel-usermode-helpers | kernel.core_pattern, kernel.hotplug, /sys/kernel/uevent_helper, kernel.poweroff_cmd | sysctl_kernel_core_pattern (RHEL-09-213040) |
//! | boot-secure-boot | the SecureBoot and MokSBStateRT EFI variables | none (ATT&CK T1542.003) |
//! | boot-rescue-auth | emergency/rescue units, debug-shell, /proc/cmdline, ctrl-alt-del.target | require_emergency_target_auth (RHEL-09-611195), require_singleuser_auth (RHEL-09-611200), service_debug-shell_disabled (RHEL-09-211055), disable_ctrlaltdel_reboot (RHEL-09-211050, UBTU-24-300026) |

use std::os::unix::fs::MetadataExt;

use super::{Check, Ctx, Finding};
use crate::distro::Family;

/// Findings' lists, capped like the rest of the catalog's.
pub(super) fn items(v: Vec<String>) -> Vec<String> {
    let n = v.len();
    items_of(v, n)
}

/// [`items`] for the start of a list of `count`.
pub(super) fn items_of(mut v: Vec<String>, count: usize) -> Vec<String> {
    v.truncate(12);
    if count > v.len() {
        v.push(format!("... and {} more", count - v.len()));
    }
    v
}

/// Fail on `bad`, warn on `warn`, else pass with `ok`.
pub(super) fn verdict(bad: Vec<String>, warn: Vec<String>, fail_msg: &str, warn_msg: &str, ok: &str) -> Finding {
    if !bad.is_empty() {
        Finding::fail(format!("{fail_msg} ({})", bad.len())).items(items([bad, warn].concat()))
    } else if !warn.is_empty() {
        Finding::warn(format!("{warn_msg} ({})", warn.len())).items(items(warn))
    } else {
        Finding::pass(ok)
    }
}

/// Owner uid and mode of a path, following links.
fn meta(ctx: &Ctx, path: &str) -> Option<(u32, u32)> {
    std::fs::metadata(ctx.root.p(path)).ok().map(|m| (m.uid(), m.mode() & 0o7777))
}

/// A path root owns and nobody else can write, nor any directory above it (the conditions for
/// root to trust what it runs from there).
fn root_safe(ctx: &Ctx, path: &str) -> Result<(), String> {
    let mut p = std::path::PathBuf::from(path);
    loop {
        let s = p.to_string_lossy().to_string();
        if let Some((uid, mode)) = meta(ctx, &s) {
            if uid != 0 {
                return Err(format!("{s} belongs to uid {uid}"));
            }
            // the sticky bit lets a world-writable directory such as /tmp still protect root's files
            if mode & 0o022 != 0 && !(p != std::path::Path::new(path) && mode & 0o1000 != 0) {
                return Err(format!("{s} is writable by {} (mode {mode:o})", if mode & 0o002 != 0 { "everyone" } else { "its group" }));
            }
        }
        if !p.pop() || p.as_os_str().is_empty() {
            return Ok(());
        }
    }
}

// ------------------------------------------------------------------------------- updates

/// An INI file's sections: [name] -> key -> value (dnf.conf, .repo files).
pub fn ini(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut v: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for l in text.lines().map(str::trim) {
        if l.starts_with('#') || l.starts_with(';') || l.is_empty() {
            continue;
        }
        if let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            v.push((name.trim().to_string(), Vec::new()));
        } else if let (Some((k, val)), Some(last)) = (l.split_once('='), v.last_mut()) {
            last.1.push((k.trim().to_lowercase(), val.trim().to_string()));
        }
    }
    v
}

/// dnf's false: 0, false, no, off.
fn off(v: &str) -> bool {
    matches!(v.to_lowercase().as_str(), "0" | "false" | "no" | "off")
}

/// dnf: [main] gpgcheck (pkg_gpgcheck in dnf5) and localpkg_gpgcheck off, or an enabled
/// repository whose packages aren't checked: gpgcheck off there, or set nowhere, as dnf's own
/// default is off (dnf.conf(5): "The default is False", dnf 4 and 5 alike; the distributions turn
/// it on in dnf.conf or, on dnf 5, in /usr/share/dnf5/libdnf.conf.d). `main`: the [main] files
/// in the order dnf reads them, the last value winning; `overrides`: dnf 5's repos.override.d,
/// whose sections name repositories by pattern; `enforced`: rpm refuses unsigned packages by
/// itself (%_pkgverify_level all or signature, rpm 6's default), so unset is no hole.
/// <https://dnf.readthedocs.io/en/latest/conf_ref.html>,
/// <https://dnf5.readthedocs.io/en/latest/dnf5.conf.5.html>
pub fn dnf_unsigned(main: &[(String, String)], repos: &[(String, String)], overrides: &[(String, String)], enforced: bool) -> Vec<String> {
    let mut bad = Vec::new();
    // the last gpgcheck of one section's settings, either spelling
    let check = |kv: &[(String, String)]| kv.iter().rev().find(|(k, _)| k == "gpgcheck" || k == "pkg_gpgcheck").map(|(_, v)| !off(v));
    let mut on = None;
    for (file, text) in main {
        for (_, kv) in ini(text).iter().filter(|(sec, _)| sec == "main") {
            for (k, v) in kv.iter().filter(|(k, v)| matches!(k.as_str(), "gpgcheck" | "pkg_gpgcheck" | "localpkg_gpgcheck") && off(v)) {
                bad.push(format!("{file}: {k}={v}"));
            }
            on = check(kv).or(on);
        }
    }
    for (file, text) in repos {
        for (sec, kv) in ini(text).iter().filter(|(sec, _)| sec != "main") {
            let mut enabled = kv.iter().rev().find(|(k, _)| k == "enabled").is_none_or(|(_, v)| !off(v));
            let mut own = check(kv).map(|on| (on, file));
            for (f, t) in overrides {
                for (_, o) in ini(t).iter().filter(|(pat, _)| super::glob_match(pat, sec)) {
                    enabled = o.iter().rev().find(|(k, _)| k == "enabled").map_or(enabled, |(_, v)| !off(v));
                    own = check(o).map(|on| (on, f)).or(own);
                }
            }
            match own {
                _ if !enabled => {}
                Some((false, f)) => bad.push(format!("{f} [{sec}]: gpgcheck=0")),
                None if on.is_none() && !enforced => bad.push(format!("{file} [{sec}]: gpgcheck is set neither here nor in dnf.conf's [main], and dnf's default is off")),
                _ => {}
            }
        }
    }
    bad
}

/// apt's true: 1, yes, true, with, on, enable (StringToBool in
/// <https://salsa.debian.org/apt-team/apt/-/blob/main/apt-pkg/contrib/strutl.cc>).
fn apt_true(v: &str) -> bool {
    matches!(v.trim_matches(['"', ';', ' ']).to_lowercase().as_str(), "1" | "yes" | "true" | "with" | "on" | "enable")
}

/// apt: `apt-config dump` options that accept unsigned or insecure repositories, and sources
/// marked trusted (one-line [trusted=yes] or deb822 Trusted: yes) or allow-insecure, in any of
/// apt's words for yes.
pub fn apt_unsigned(dump: &str, sources: &[(String, String)]) -> Vec<String> {
    let mut bad: Vec<String> = dump
        .lines()
        .filter(|l| ["APT::Get::AllowUnauthenticated ", "Acquire::AllowInsecureRepositories ", "Acquire::AllowDowngradeToInsecureRepositories "].iter().any(|k| l.strip_prefix(k).is_some_and(apt_true)))
        .map(|l| format!("apt-config: {}", l.trim_end_matches(';')))
        .collect();
    for (file, text) in sources {
        // a deb822 value may stand on an indented line of its own after the field
        let mut field = String::new();
        for l in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            let low = l.trim().to_lowercase();
            let options = low.strip_prefix("deb").and_then(|r| r.split_once('[')).and_then(|(_, r)| r.split_once(']')).map_or("", |(o, _)| o);
            let one_line = options.split_whitespace().filter_map(|o| o.split_once('=')).any(|(k, v)| matches!(k, "trusted" | "allow-insecure") && apt_true(v));
            let value = if l.starts_with([' ', '\t']) {
                low.as_str()
            } else {
                let (k, v) = low.split_once(':').unwrap_or(("", ""));
                field = k.trim().to_string();
                v
            };
            if one_line || (matches!(field.as_str(), "trusted" | "allow-insecure") && apt_true(value)) {
                bad.push(format!("{file}: {}", crate::util::sanitize(l.trim())));
            }
        }
    }
    bad
}

/// pacman.conf SigLevel lines that let unsigned packages in (Never, Optional, PackageNever,
/// PackageOptional); TrustAll (any key in the keyring, whatever its trust) is a warning.
pub fn pacman_unsigned(conf: &str) -> (Vec<String>, Vec<String>) {
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    let mut section = String::new();
    for l in conf.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        if let Some(s) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            section = s.to_string();
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        if k.trim() != "SigLevel" {
            continue;
        }
        let words: Vec<&str> = v.split_whitespace().collect();
        if words.iter().any(|w| matches!(*w, "Never" | "Optional" | "PackageNever" | "PackageOptional")) {
            bad.push(format!("pacman.conf [{section}]: SigLevel = {}", v.trim()));
        } else if words.iter().any(|w| matches!(*w, "TrustAll" | "PackageTrustAll")) {
            warn.push(format!("pacman.conf [{section}]: SigLevel = {}", v.trim()));
        }
    }
    (bad, warn)
}

/// Package signatures checked: nothing lets an unsigned or tampered package install.
pub fn pkg_signatures_detect(ctx: &Ctx, _: &Check) -> Finding {
    let files = |dir: &str, ext: &str| -> Vec<(String, String)> { ctx.list(dir).into_iter().filter(|n| n.ends_with(ext)).filter_map(|n| ctx.file(&format!("{dir}/{n}")).map(|t| (format!("{dir}/{n}"), t))).collect() };
    let (bad, warn) = match ctx.family {
        Family::Rhel => {
            // dnf 5: its drop-ins in name order (one in /etc hides the distribution's of the same
            // name), then dnf.conf; dnf 4 reads dnf.conf alone
            let mut main = Vec::new();
            let mut overrides = Vec::new();
            if ctx.have("dnf5") {
                let named = |etc: &str, usr: &str, ext: &str| {
                    let mut v: std::collections::BTreeMap<String, (String, String)> = files(usr, ext).into_iter().map(|(p, t)| (p.rsplit('/').next().unwrap_or("").to_string(), (p, t))).collect();
                    v.extend(files(etc, ext).into_iter().map(|(p, t)| (p.rsplit('/').next().unwrap_or("").to_string(), (p, t))));
                    v.into_values().collect::<Vec<_>>()
                };
                main = named("/etc/dnf/libdnf5.conf.d", "/usr/share/dnf5/libdnf.conf.d", ".conf");
                overrides = named("/etc/dnf/repos.override.d", "/usr/share/dnf5/repos.override.d", ".repo");
            }
            main.extend(["/etc/dnf/dnf.conf", "/etc/yum.conf"].into_iter().find_map(|p| ctx.file(p).map(|t| (p.to_string(), t))));
            let level = ctx.cmd(&["rpm", "--eval", "%{?_pkgverify_level}"]).out;
            (dnf_unsigned(&main, &files("/etc/yum.repos.d", ".repo"), &overrides, matches!(level.trim(), "all" | "signature")), Vec::new())
        }
        Family::Debian => {
            let dump = if ctx.have("apt-config") { ctx.cmd(&["apt-config", "dump"]).out } else { String::new() };
            let mut src = files("/etc/apt/sources.list.d", ".list");
            src.extend(files("/etc/apt/sources.list.d", ".sources"));
            if let Some(t) = ctx.file("/etc/apt/sources.list") {
                src.push(("/etc/apt/sources.list".into(), t));
            }
            (apt_unsigned(&dump, &src), Vec::new())
        }
        Family::Arch => pacman_unsigned(&ctx.file("/etc/pacman.conf").unwrap_or_default()),
        Family::Other => return Finding::na("no supported package manager"),
    };
    verdict(bad, warn, "the package manager accepts unsigned or unverified packages", "a repository trusts any key in the keyring", "every repository's packages are checked against their signing keys")
}

// ------------------------------------------------------------------------- repository keys

/// The packages that put the distribution's own archive keys in apt's global keyring
/// (/etc/apt/trusted.gpg.d): a key file there from anything else is trusted for every
/// repository, the distribution's included. From the archives' Contents indexes (Debian trixie,
/// Ubuntu noble, 2026-12-10) and the packages' own file lists (Linux Mint's linuxmint-keyring,
/// Raspberry Pi OS's raspberrypi-archive-keyring). Kali's kali-archive-keyring keeps its keys in
/// /usr/share/keyrings. Debian's own third-party keyrings (neurodebian-, fasttrack-) are left
/// out on purpose: they make another archive's key global.
const DISTRO_KEYRINGS: [&str; 8] = ["debian-archive-keyring", "debian-ports-archive-keyring", "ubuntu-keyring", "ubuntu-cloud-keyring", "ubuntu-oem-keyring", "ubuntu-dbgsym-keyring", "linuxmint-keyring", "raspberrypi-archive-keyring"];

/// Primary keys: fingerprint and when it expires (None: never).
pub type Keys = Vec<(String, Option<u64>)>;
/// A global apt key file: its path, the package it came from, its keys.
pub type GlobalKey = (String, Option<String>, Keys);
/// Reads a key file's keys.
pub type KeyReader<'a> = &'a dyn Fn(&str) -> Keys;

/// Keys within this many seconds of expiring are reported (30 days).
const KEY_SOON: u64 = 30 * 86400;

/// The primary keys in a key file (armored or binary) with when each expires; nothing for a
/// file that isn't one (a GnuPG keybox, a missing file).
pub fn key_list(data: &[u8]) -> Vec<(String, Option<u64>)> {
    crate::sys::pgp::expiries(data).unwrap_or_default()
}

/// What a set of keys a repository accepts means at `now`: every one expired (true, with when
/// the last did), or every one left expiring within 30 days (false, with when the last will);
/// None when a key outlives that, or there are no keys to judge.
pub fn key_verdict(keys: &[(String, Option<u64>)], now: u64) -> Option<(bool, u64)> {
    if keys.is_empty() {
        return None;
    }
    let live: Vec<Option<u64>> = keys.iter().map(|(_, x)| *x).filter(|x| x.is_none_or(|t| t > now)).collect();
    if live.is_empty() {
        return Some((true, keys.iter().filter_map(|(_, x)| *x).max().unwrap_or(0)));
    }
    let last = live.iter().map(|x| x.unwrap_or(u64::MAX)).max().unwrap_or(u64::MAX);
    (last < now + KEY_SOON).then_some((false, last))
}

/// The OpenPGP key blocks embedded in a deb822 file's Signed-By fields (sources.list(5): each
/// line indented, a blank line written as " .").
pub fn embedded_keys(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for l in text.lines() {
        if let Some(block) = cur.as_mut() {
            if l.starts_with([' ', '\t']) {
                let t = l.trim();
                block.push_str(if t == "." { "" } else { t });
                block.push('\n');
                continue;
            }
            out.push(cur.take().unwrap_or_default());
        }
        if let Some(v) = l.strip_prefix("Signed-By:").or_else(|| l.strip_prefix("signed-by:")) {
            let v = v.trim();
            if v.is_empty() || v.starts_with("-----BEGIN") {
                cur = Some(if v.is_empty() { String::new() } else { format!("{v}\n") });
            }
        }
    }
    out.extend(cur);
    out.into_iter().filter(|b| b.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")).collect()
}

/// apt: each enabled entry's keys (its Signed-By files, keys embedded in its file, or every
/// globally trusted key when it names none) judged at `now`; third-party entries that name no
/// key; and key files in the global keyring that aren't the distribution's. `global` is each
/// global key file with the package it came from and its keys; `file_keys` reads a key file.
pub fn apt_repo_keys(sources: &[(String, String)], global: &[GlobalKey], file_keys: KeyReader, codename: &str, foreign: &[String], now: u64) -> (Vec<String>, Vec<String>) {
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    let day = crate::sys::repocat::day;
    let all_global: Vec<(String, Option<u64>)> = global.iter().flat_map(|(_, _, k)| k.clone()).collect();
    let mut seen = std::collections::HashSet::new();
    for (file, text) in sources {
        let deb822 = file.ends_with(".sources");
        let entries = if deb822 { crate::sys::repos::parse_deb822(file, text) } else { crate::sys::repos::parse_list(file, text) };
        let embedded: Vec<(String, Option<u64>)> = embedded_keys(text).iter().flat_map(|b| key_list(b.as_bytes())).collect();
        for r in entries.iter().filter(|r| r.enabled && r.kind.split_whitespace().any(|k| k.starts_with("deb"))) {
            let uri = r.uri.split_whitespace().next().unwrap_or("").to_string();
            if !seen.insert((uri.clone(), r.suites.clone())) {
                continue;
            }
            let what = format!("{file}: {uri} {}", r.suites);
            let keys: Vec<(String, Option<u64>)> = match r.key.as_str() {
                "any trusted key" => {
                    let sv: Vec<&str> = r.suites.split_whitespace().collect();
                    let cv: Vec<&str> = r.components.split_whitespace().collect();
                    if !r.uri.split_whitespace().any(|u| crate::sys::repocat::apt_archive(u, &sv, &cv, codename) && !foreign.iter().any(|f| f == u.trim_end_matches('/'))) {
                        warn.push(format!("{what}: names no key (Signed-By), so any key apt trusts can sign it"));
                    }
                    all_global.clone()
                }
                "a key in the file" => embedded.clone(),
                spec => {
                    let mut k = Vec::new();
                    for t in spec.split([',', ' ']).filter(|t| !t.is_empty()) {
                        if t.starts_with('/') {
                            k.extend(file_keys(t));
                        } else {
                            // a fingerprint selects from the global keys (or a subkey's primary)
                            let f = crate::sys::pgp::normalize(t.trim_end_matches('!'));
                            k.extend(all_global.iter().filter(|(g, _)| *g == f).cloned());
                        }
                    }
                    k
                }
            };
            match key_verdict(&keys, now) {
                Some((true, when)) => bad.push(format!("{what}: every key it accepts has expired (the last on {}), so apt refuses its updates", day(when))),
                Some((false, when)) => warn.push(format!("{what}: its signing key expires {}", day(when))),
                None => {}
            }
        }
    }
    for (path, owner, keys) in global {
        if keys.is_empty() || owner.as_deref().is_some_and(|o| DISTRO_KEYRINGS.contains(&o)) {
            continue;
        }
        let from = owner.as_deref().map_or("no package: added by hand or by apt-key".to_string(), |o| format!("from the package {o}"));
        warn.push(format!("{path} ({from}): {} key{} trusted for every repository, the distribution's included", keys.len(), if keys.len() == 1 { "" } else { "s" }));
    }
    (bad, warn)
}

pub use crate::sys::repocat::apt_list_base;

/// What moving apt's global keys changes: keyring and source files to write, global key files
/// to remove, what each step is for, and the entries left as they are (and why).
#[derive(Debug, Default, PartialEq)]
pub struct KeyMoves {
    pub writes: Vec<(String, String)>,
    pub removes: Vec<String>,
    pub notes: Vec<String>,
    pub skipped: Vec<String>,
}

/// A one-line apt source with `signed-by=path` added to the entries of `uri` and `suite` (deb and
/// deb-src lines), and how many lines changed.
pub fn one_line_signed_by(text: &str, uri: &str, suite: &str, path: &str) -> (String, usize) {
    let mut n = 0;
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            let t = l.trim_start();
            let Some((kind, rest)) = t.split_once(char::is_whitespace) else { return l.to_string() };
            if kind != "deb" && kind != "deb-src" {
                return l.to_string();
            }
            let rest = rest.trim_start();
            let (opts, after) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
                Some((o, a)) => (Some(o.trim()), a.trim_start()),
                None => (None, rest),
            };
            let mut w = after.split_whitespace();
            let (Some(u), Some(su)) = (w.next(), w.next()) else { return l.to_string() };
            if u.trim_end_matches('/') != uri.trim_end_matches('/') || su != suite || opts.is_some_and(|o| o.contains("signed-by=")) {
                return l.to_string();
            }
            n += 1;
            let indent = &l[..l.len() - t.len()];
            let opts = match opts {
                Some(o) if !o.is_empty() => format!("{o} signed-by={path}"),
                _ => format!("signed-by={path}"),
            };
            format!("{indent}{kind} [{opts}] {after}")
        })
        .collect();
    let end = if text.ends_with('\n') { "\n" } else { "" };
    (format!("{}{end}", lines.join("\n")), n)
}

/// A deb822 source with a Signed-By line added to the stanza listing `uri` and `suite` that has
/// none, and how many stanzas changed.
pub fn deb822_signed_by(text: &str, uri: &str, suite: &str, path: &str) -> (String, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut n = 0;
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
        let stanza = &lines[start..i];
        let field = |k: &str| stanza.iter().find_map(|l| l.split_once(':').filter(|(a, _)| a.trim().eq_ignore_ascii_case(k)).map(|(_, v)| v.trim().to_string()));
        let ours = field("URIs").is_some_and(|v| v.split_whitespace().any(|u| u.trim_end_matches('/') == uri.trim_end_matches('/'))) && field("Suites").is_some_and(|v| v.split_whitespace().any(|x| x == suite)) && field("Signed-By").is_none();
        out.extend(stanza.iter().map(|l| l.to_string()));
        if ours {
            // after the last field line (comments may close a stanza)
            let at = out.iter().rposition(|l| !l.trim_start().starts_with('#')).unwrap_or(out.len() - 1) + 1;
            out.insert(at, format!("Signed-By: {path}"));
            n += 1;
        }
    }
    let end = if text.ends_with('\n') { "\n" } else { "" };
    (format!("{}{end}", out.join("\n")), n)
}

/// Move apt's global keys to keyrings of their own: each enabled third-party entry that names
/// no key gets Signed-By to the certificate that signs its repository (found from the issuer of
/// the signed index apt keeps of it), copied to /etc/apt/keyrings/HOST.asc; one a package put in
/// the global keyring is named where it is (the package keeps it up to date). A global key file
/// no package installed is removed once every certificate in it moved and no entry was left
/// unmatched (it could be the one that needs it). `global`: each global key file, the package it
/// came from, its bytes; `lists` reads a file of /var/lib/apt/lists; `exists`, any other path.
pub fn apt_key_moves(sources: &[(String, String)], global: &[(String, Option<String>, Vec<u8>)], lists: &dyn Fn(&str) -> Option<Vec<u8>>, exists: &dyn Fn(&str) -> bool, codename: &str, foreign: &[String]) -> KeyMoves {
    use crate::sys::pgp::{certificates, enarmor, signers, spaced, Cert};
    let mut m = KeyMoves::default();
    let distro = |o: &Option<String>| o.as_deref().is_some_and(|o| DISTRO_KEYRINGS.contains(&o));
    let certs: Vec<(usize, Cert)> = global.iter().enumerate().flat_map(|(i, (_, _, b))| certificates(b).unwrap_or_default().into_iter().map(move |c| (i, c))).collect();
    let mut edited: Vec<(String, String)> = Vec::new();
    // keyring path -> content, so entries signed by the same keys share one
    let mut keyrings: Vec<(String, String)> = Vec::new();
    let mut moved: std::collections::HashSet<String> = std::collections::HashSet::new();
    // an entry left unmatched may need any global key: none is removed then
    let mut unmatched = false;
    for (file, text) in sources {
        let deb822 = file.ends_with(".sources");
        let entries = if deb822 { crate::sys::repos::parse_deb822(file, text) } else { crate::sys::repos::parse_list(file, text) };
        for r in entries.iter().filter(|r| r.enabled && r.key == "any trusted key" && r.kind.split_whitespace().any(|k| k == "deb")) {
            let sv: Vec<&str> = r.suites.split_whitespace().collect();
            let cv: Vec<&str> = r.components.split_whitespace().collect();
            if r.uri.split_whitespace().any(|u| crate::sys::repocat::apt_archive(u, &sv, &cv, codename) && !foreign.iter().any(|f| f == u.trim_end_matches('/'))) {
                continue;
            }
            let what = format!("{file}: {} {}", r.uri, r.suites);
            // every URI and suite of the entry, matched to the certificates that sign it
            let mut found: Vec<usize> = Vec::new();
            let mut why = None;
            'pairs: for u in r.uri.split_whitespace() {
                for su in &sv {
                    let base = apt_list_base(u, su);
                    // apt keeps an index it refused (no key it reads signs it) in partial/
                    let partial = base.replacen("/var/lib/apt/lists/", "/var/lib/apt/lists/partial/", 1);
                    let Some(sig) = [format!("{base}_InRelease"), format!("{base}_Release.gpg"), format!("{partial}_InRelease"), format!("{partial}_Release.gpg")].iter().find_map(|p| lists(p)) else {
                        why = Some("apt has no signed index of it yet: refresh the package lists (Packages › refresh), then fix again".to_string());
                        break 'pairs;
                    };
                    let who = signers(&sig);
                    let hits: Vec<usize> = certs.iter().enumerate().filter(|(_, (_, c))| who.iter().any(|w| c.issued(w))).map(|(k, _)| k).collect();
                    if hits.is_empty() {
                        why = Some(format!("its index is signed by {}, which isn't in the global keyring", if who.is_empty() { "nothing ctrlpanel can read".to_string() } else { who.join(", ") }));
                        break 'pairs;
                    }
                    found.extend(hits);
                }
            }
            if let Some(w) = why {
                m.skipped.push(format!("{what}: {w}"));
                unmatched = true;
                continue;
            }
            found.sort_unstable();
            found.dedup();
            if found.iter().all(|&k| distro(&global[certs[k].0].1)) {
                m.skipped.push(format!("{what}: signed by the distribution's own key"));
                continue;
            }
            let fprs: Vec<String> = found.iter().map(|&k| spaced(&certs[k].1.fpr)).collect();
            // the package's own file where a package put every one of its keys there
            let owned: Vec<&str> = found.iter().map(|&k| global[certs[k].0].0.as_str()).collect();
            let path = if found.iter().all(|&k| global[certs[k].0].1.is_some()) {
                let mut o = owned.clone();
                o.dedup();
                m.notes.push(format!("{what}: signed by {}; Signed-By names {} where its package keeps it (that package also keeps it in the global keyring)", fprs.join(", "), o.join(", ")));
                o.join(if deb822 { " " } else { "," })
            } else {
                let content = enarmor(&found.iter().flat_map(|&k| certs[k].1.bytes.clone()).collect::<Vec<u8>>());
                let host = r.uri.split_whitespace().next().unwrap_or("").split("://").nth(1).unwrap_or("repository").split(['/', '@', ':']).next().unwrap_or("repository");
                let slug: String = host.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
                let mut n = 1;
                let path = loop {
                    let p = if n == 1 { format!("/etc/apt/keyrings/{slug}.asc") } else { format!("/etc/apt/keyrings/{slug}-{n}.asc") };
                    match keyrings.iter().find(|(kp, _)| *kp == p) {
                        Some((_, c)) if *c == content => break p,
                        None if !exists(&p) => {
                            keyrings.push((p.clone(), content.clone()));
                            break p;
                        }
                        _ => n += 1,
                    }
                };
                for &k in &found {
                    moved.insert(certs[k].1.fpr.clone());
                }
                m.notes.push(format!("{what}: signed by {}; Signed-By {path}", fprs.join(", ")));
                path
            };
            let cur = edited.iter().find(|(p, _)| p == file).map_or_else(|| text.clone(), |(_, t)| t.clone());
            let mut new = cur.clone();
            for u in r.uri.split_whitespace() {
                for su in &sv {
                    new = if deb822 { deb822_signed_by(&new, u, su, &path).0 } else { one_line_signed_by(&new, u, su, &path).0 };
                }
            }
            if new != cur {
                match edited.iter_mut().find(|(p, _)| p == file) {
                    Some(e) => e.1 = new,
                    None => edited.push((file.clone(), new)),
                }
            }
        }
    }
    m.writes = keyrings.into_iter().chain(edited).collect();
    for (i, (path, owner, _)) in global.iter().enumerate() {
        let mine: Vec<&Cert> = certs.iter().filter(|(j, _)| *j == i).map(|(_, c)| c).collect();
        if owner.is_some() || mine.is_empty() || !mine.iter().any(|c| moved.contains(&c.fpr)) {
            continue;
        }
        let left: Vec<String> = mine.iter().filter(|c| !moved.contains(&c.fpr)).map(|c| spaced(&c.fpr)).collect();
        if unmatched {
            m.notes.push(format!("keeps {path}: an entry left as it is may need it"));
        } else if !left.is_empty() {
            m.notes.push(format!("keeps {path}: it also holds {}, which signs none of the repositories here (remove it by hand if nothing needs it)", left.join(", ")));
        } else {
            m.removes.push(path.clone());
        }
    }
    m
}

/// The fix: apt's global third-party keys moved to keyrings of their own, each entry limited to
/// its own with Signed-By (only apt: dnf names each repository's key already).
pub fn repo_keys_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    // (dnf: rpm's keys that no repository names, taken out of its trust)
    if ctx.family == Family::Rhel {
        let e = crate::sys::repocat::env(ctx);
        let vars = |s: &str| s.replace("$releasever_major", &e.major).replace("$releasever", &e.major).replace("$basearch", &e.arch).replace("$arch", &e.arch);
        let named = rpm_named(ctx, &vars, &[]).ok_or("a repository names a key that isn't a file here, so any of rpm's keys could be the one it uses: nothing to remove")?;
        let orphans = rpm_orphans(&rpm_keys(ctx), &named);
        if orphans.is_empty() {
            return Err("rpm trusts no key that a repository here doesn't name; expired keys come back renewed from their vendor (Packages › Catalog, K)".into());
        }
        let major = rpm_major(ctx);
        let mut plan = Plan::default();
        for (k, fpr) in &orphans {
            plan.steps.extend(rpm_key_delete(k, major));
            plan = plan.note(format!("takes {} ({}, {}) out of rpm's trust; the rollback imports it again", k.nvr, k.summary, crate::sys::pgp::spaced(fpr)));
        }
        return Ok(plan.note("a package signed only by a removed key no longer installs until its repository's key is imported again (dnf asks the next time)"));
    }
    if ctx.family != Family::Debian {
        return Err("no repository keys to move here: follow the details".into());
    }
    let mut src = Vec::new();
    if let Some(t) = ctx.file("/etc/apt/sources.list") {
        src.push(("/etc/apt/sources.list".to_string(), t));
    }
    let mut names = ctx.list("/etc/apt/sources.list.d");
    names.sort();
    src.extend(names.into_iter().filter(|n| n.ends_with(".list") || n.ends_with(".sources")).filter_map(|n| ctx.file(&format!("/etc/apt/sources.list.d/{n}")).map(|t| (format!("/etc/apt/sources.list.d/{n}"), t))));
    let mut paths = vec!["/etc/apt/trusted.gpg".to_string()];
    let mut d = ctx.list("/etc/apt/trusted.gpg.d");
    d.sort();
    paths.extend(d.into_iter().filter(|n| n.ends_with(".gpg") || n.ends_with(".asc")).map(|n| format!("/etc/apt/trusted.gpg.d/{n}")));
    let global: Vec<(String, Option<String>, Vec<u8>)> = paths
        .into_iter()
        .filter_map(|p| {
            let bytes = ctx.root.read(&p).ok()?;
            let o = ctx.cmd(&["dpkg-query", "-S", &p]);
            let owner = if o.ok() { o.out.split(':').next().map(|x| x.trim().to_string()).filter(|x| !x.is_empty() && !x.contains(' ')) } else { None };
            Some((p, owner, bytes))
        })
        .collect();
    let codename = crate::sys::repocat::env(ctx).codename;
    let foreign = crate::sys::repocat::foreign_uris(ctx);
    let m = apt_key_moves(&src, &global, &|p| ctx.root.read(p).ok(), &|p| ctx.exists(p), &codename, &foreign);
    if m.writes.is_empty() && m.removes.is_empty() {
        return Err(if m.skipped.is_empty() { "no third-party repository relies on the global keyring here".into() } else { format!("nothing it can move: {}", m.skipped.join("; ")) });
    }
    let mut plan = Plan::default();
    for (path, content) in m.writes {
        plan.steps.push(Step::Write { path, content, mode: 0o644 });
    }
    for path in m.removes {
        plan.steps.push(Step::Remove { path });
    }
    for n in m.notes {
        plan = plan.note(n);
    }
    for s in m.skipped {
        plan = plan.note(format!("left as it is: {s}"));
    }
    Ok(plan.note("apt reads the keyrings at its next refresh (Packages › refresh); a vendor that rotates its key later needs the new one in the keyring named here"))
}

/// A .repo file's sections: id, enabled, gpgcheck off, and its gpgkey= values (several on one
/// line, or on the indented lines after it).
pub fn repo_gpgkeys(text: &str) -> Vec<(String, bool, bool, Vec<String>)> {
    let mut out: Vec<(String, bool, bool, Vec<String>)> = Vec::new();
    let mut in_key = false;
    for raw in text.lines() {
        let l = raw.trim();
        if l.starts_with('#') || l.starts_with(';') || l.is_empty() {
            continue;
        }
        if let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            out.push((name.trim().to_string(), true, false, Vec::new()));
            in_key = false;
            continue;
        }
        let Some(cur) = out.last_mut() else { continue };
        if raw.starts_with([' ', '\t']) && in_key {
            cur.3.extend(l.split([' ', ',']).filter(|t| !t.is_empty()).map(String::from));
            continue;
        }
        in_key = false;
        if let Some((k, v)) = l.split_once('=') {
            match k.trim().to_lowercase().as_str() {
                "enabled" => cur.1 = !off(v.trim()),
                "gpgcheck" | "pkg_gpgcheck" => cur.2 = off(v.trim()),
                "gpgkey" => {
                    cur.3.extend(v.split([' ', ',']).filter(|t| !t.is_empty()).map(String::from));
                    in_key = true;
                }
                _ => {}
            }
        }
    }
    out
}

/// dnf: each enabled repository's gpgkey files judged at `now` (variables expanded by `vars`),
/// and keys it would fetch over plain HTTP on first use.
pub fn dnf_repo_keys(repos: &[(String, String)], file_keys: KeyReader, vars: &dyn Fn(&str) -> String, now: u64) -> (Vec<String>, Vec<String>) {
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    let day = crate::sys::repocat::day;
    for (file, text) in repos {
        for (id, enabled, unchecked, gpgkeys) in repo_gpgkeys(text) {
            if !enabled || unchecked || id == "main" {
                continue;
            }
            let mut keys = Vec::new();
            for g in &gpgkeys {
                let g = vars(g);
                if let Some(path) = g.strip_prefix("file://") {
                    keys.extend(file_keys(path));
                } else if g.starts_with("http://") {
                    warn.push(format!("{file} [{id}]: its key comes over plain HTTP ({g}) and dnf imports it on first use"));
                }
            }
            match key_verdict(&keys, now) {
                Some((true, when)) => bad.push(format!("{file} [{id}]: every key it names has expired (the last on {}), so dnf refuses its packages", day(when))),
                Some((false, when)) => warn.push(format!("{file} [{id}]: its signing key expires {}", day(when))),
                None => {}
            }
        }
    }
    (bad, warn)
}

/// A key rpm trusts (imported by `rpmkeys --import`, or by dnf the first time it needed it): its
/// package name (gpg-pubkey-VERSION-RELEASE), the version rpm gives it (the key ID, or from rpm 6
/// the fingerprint), its summary, and the key, armored.
#[derive(Clone, Debug, PartialEq)]
pub struct RpmKey {
    pub nvr: String,
    pub version: String,
    pub summary: String,
    pub armored: String,
}

/// The keys rpm trusts. rpm checks a package against all of them, whichever repository it came
/// from: dnf's gpgkey= only says which key to import when one is missing.
pub fn rpm_keys(ctx: &Ctx) -> Vec<RpmKey> {
    let o = ctx.cmd(&["rpm", "-q", "gpg-pubkey", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}\t%{VERSION}\t%{SUMMARY}\n"]);
    if !o.ok() {
        return Vec::new();
    }
    o.out
        .lines()
        .filter_map(|l| {
            let mut f = l.splitn(3, '\t');
            let (nvr, version) = (f.next()?, f.next()?);
            if !nvr.starts_with("gpg-pubkey-") || version.is_empty() {
                return None;
            }
            let armored = ctx.cmd(&["rpm", "-q", "--qf", "%{DESCRIPTION}", nvr]).out;
            Some(RpmKey { nvr: nvr.to_string(), version: version.to_string(), summary: f.next().unwrap_or("").trim().to_string(), armored })
        })
        .collect()
}

/// rpm's keys that nothing here names, with their fingerprints: no enabled repository's gpgkey
/// file and no key file a package installed in /etc/pki/rpm-gpg (the distribution's own, older
/// ones included) holds them. `named`: the fingerprints that are named.
pub fn rpm_orphans(keys: &[RpmKey], named: &[String]) -> Vec<(RpmKey, String)> {
    keys.iter()
        .filter_map(|k| {
            let certs = crate::sys::pgp::certificates(k.armored.as_bytes()).ok()?;
            (!certs.iter().any(|c| named.contains(&c.fpr))).then(|| (k.clone(), certs[0].fpr.clone()))
        })
        .collect()
}

/// The fingerprints named on this system: every enabled, signature-checking repository's
/// gpgkey files (variables expanded by `vars`) and every key file in /etc/pki/rpm-gpg a package
/// installed. None when an enabled repository names a key that isn't a local file: any imported
/// key could then be the one it fetched, so none is called unnamed.
pub fn rpm_named(ctx: &Ctx, vars: &dyn Fn(&str) -> String, except: &[&str]) -> Option<Vec<String>> {
    let mut named: Vec<String> = Vec::new();
    let add = |named: &mut Vec<String>, path: &str| {
        if let Ok(b) = ctx.root.read(path) {
            named.extend(crate::sys::pgp::certificates(&b).unwrap_or_default().into_iter().map(|c| c.fpr));
        }
    };
    let mut names = ctx.list("/etc/yum.repos.d");
    names.sort();
    for n in names.into_iter().filter(|n| n.ends_with(".repo")) {
        let path = format!("/etc/yum.repos.d/{n}");
        if except.contains(&path.as_str()) {
            continue;
        }
        for (_, enabled, unchecked, gpgkeys) in repo_gpgkeys(&ctx.file(&path).unwrap_or_default()) {
            if !enabled || unchecked {
                continue;
            }
            for g in gpgkeys.iter().map(|g| vars(g)) {
                add(&mut named, g.strip_prefix("file://")?);
            }
        }
    }
    let mut keyfiles: Vec<String> = ctx.list("/etc/pki/rpm-gpg").into_iter().map(|n| format!("/etc/pki/rpm-gpg/{n}")).filter(|p| !except.contains(&p.as_str())).collect();
    keyfiles.sort();
    if !keyfiles.is_empty() {
        // one rpm -qf for them all: a package name per owned file, "file ... is not owned" otherwise
        let mut argv = vec!["rpm", "-qf"];
        argv.extend(keyfiles.iter().map(String::as_str));
        let o = ctx.cmd(&argv);
        for (path, line) in keyfiles.iter().zip(o.out.lines()) {
            if !line.contains("not owned") && !line.trim().is_empty() {
                add(&mut named, path);
            }
        }
    }
    Some(named)
}

/// The steps that take a key out of rpm's trust, keeping a copy to import again on rollback:
/// `rpmkeys --delete FINGERPRINT` from rpm 6 (which deprecates erasing gpg-pubkey), `rpm -e
/// gpg-pubkey-...` before.
pub fn rpm_key_delete(k: &RpmKey, rpm_major: u32) -> Vec<crate::engine::Step> {
    use crate::engine::Step;
    let backup = format!("/var/lib/ctrlpanel/rpm-keys/{}.asc", k.version);
    let del: Vec<&str> = if rpm_major >= 6 { vec!["rpmkeys", "--delete", &k.version] } else { vec!["rpm", "-e", &k.nvr] };
    vec![Step::Write { path: backup.clone(), content: k.armored.clone(), mode: 0o600 }, Step::run_undo(&del, &["rpmkeys", "--import", &backup])]
}

/// rpm's major version (6 for "RPM version 6.0.2").
pub fn rpm_major(ctx: &Ctx) -> u32 {
    ctx.cmd(&["rpm", "--version"]).out.split_whitespace().last().and_then(|v| v.split('.').next()).and_then(|m| m.parse().ok()).unwrap_or(4)
}

/// Repository signing keys: none expired or about to; on apt, every third-party repository
/// limited to its own key (Signed-By) and no third-party key in the global keyring.
pub fn repo_keys_detect(ctx: &Ctx, _: &Check) -> Finding {
    let now = crate::util::now_epoch();
    let file_keys = |p: &str| -> Vec<(String, Option<u64>)> { ctx.root.read(p).map(|b| key_list(&b)).unwrap_or_default() };
    let files = |dir: &str, ext: &[&str]| -> Vec<(String, String)> {
        let mut names = ctx.list(dir);
        names.sort();
        names.into_iter().filter(|n| ext.iter().any(|e| n.ends_with(e))).filter_map(|n| ctx.file(&format!("{dir}/{n}")).map(|t| (format!("{dir}/{n}"), t))).collect()
    };
    let (bad, warn) = match ctx.family {
        Family::Debian => {
            let mut src = Vec::new();
            if let Some(t) = ctx.file("/etc/apt/sources.list") {
                src.push(("/etc/apt/sources.list".to_string(), t));
            }
            src.extend(files("/etc/apt/sources.list.d", &[".list", ".sources"]));
            let mut paths = vec!["/etc/apt/trusted.gpg".to_string()];
            let mut d = ctx.list("/etc/apt/trusted.gpg.d");
            d.sort();
            paths.extend(d.into_iter().filter(|n| n.ends_with(".gpg") || n.ends_with(".asc")).map(|n| format!("/etc/apt/trusted.gpg.d/{n}")));
            let global: Vec<GlobalKey> = paths
                .into_iter()
                .filter(|p| ctx.exists(p))
                .map(|p| {
                    let o = ctx.cmd(&["dpkg-query", "-S", &p]);
                    let owner = if o.ok() { o.out.split(':').next().map(|x| x.trim().to_string()).filter(|x| !x.is_empty() && !x.contains(' ')) } else { None };
                    let keys = file_keys(&p);
                    (p, owner, keys)
                })
                .collect();
            let codename = crate::sys::repocat::env(ctx).codename;
            let foreign = crate::sys::repocat::foreign_uris(ctx);
            let (mut bad, warn) = apt_repo_keys(&src, &global, &file_keys, &codename, &foreign, now);
            // apt 3 (Debian 13, Ubuntu 25.04 and later) no longer reads the legacy keyring
            let apt_major = ctx.cmd(&["apt", "--version"]).out.split_whitespace().nth(1).and_then(|v| v.split('.').next()).and_then(|m| m.parse::<u32>().ok()).unwrap_or(0);
            if apt_major >= 3 && global.iter().any(|(p, _, k)| p == "/etc/apt/trusted.gpg" && !k.is_empty()) {
                bad.push(format!("/etc/apt/trusted.gpg: apt {apt_major} doesn't read this legacy keyring any more, so repositories signed by its keys fail to refresh (the fix moves them)"));
            }
            (bad, warn)
        }
        Family::Rhel => {
            let e = crate::sys::repocat::env(ctx);
            let vars = |s: &str| s.replace("$releasever_major", &e.major).replace("$releasever", &e.major).replace("$basearch", &e.arch).replace("$arch", &e.arch);
            let (bad, mut warn) = dnf_repo_keys(&files("/etc/yum.repos.d", &[".repo"]), &file_keys, &vars, now);
            if let Some(named) = rpm_named(ctx, &vars, &[]) {
                for (k, fpr) in rpm_orphans(&rpm_keys(ctx), &named) {
                    warn.push(format!("rpm trusts {} ({}, {}) for every package, and no enabled repository names it", k.nvr, k.summary, crate::sys::pgp::spaced(&fpr)));
                }
            }
            (bad, warn)
        }
        Family::Arch => return Finding::na("pacman's keyring is kept by archlinux-keyring (pacman-key --populate, refresh-keys)"),
        Family::Other => return Finding::na("no supported package manager"),
    };
    let managed = crate::sys::repocat::managed(ctx);
    let (bad, warn) = (refresh_hints(bad, &managed), refresh_hints(warn, &managed));
    verdict(bad, warn, "a repository's signing keys have all expired", "repository keys to look at", "every repository's key is current and limited to that repository")
}

/// Expiry findings about a repository file the catalog set up, with the command that fetches the
/// vendor's renewed key.
pub fn refresh_hints(items: Vec<String>, managed: &[(&str, Vec<&str>)]) -> Vec<String> {
    items
        .into_iter()
        .map(|i| match managed.iter().find(|(_, files)| files.iter().any(|f| i.starts_with(&format!("{f}:")) || i.starts_with(&format!("{f} [")))) {
            Some((id, _)) if i.contains("expire") => format!("{i}: `ctrlpanel pkg repo refresh {id}` (Packages › Catalog, K) fetches the vendor's renewed key"),
            _ => i,
        })
        .collect()
}

// ------------------------------------------------------------------------------- SSH keys

/// An authorized_keys line's options that limit what the key can do: restrict, or a forced
/// command.
fn limited(line: &str) -> bool {
    let opts = if line.starts_with("ssh-") || line.starts_with("ecdsa-") || line.starts_with("sk-") { "" } else { line.split_whitespace().next().unwrap_or("") };
    // a forced command that runs from a temporary or hidden place is a backdoor, not a limit
    if opts.split(',').filter_map(|o| o.strip_prefix("command=")).any(|c| !crate::sys::suspect::startup_signs(c.trim_matches('"')).is_empty()) {
        return false;
    }
    opts.split(',').any(|o| o == "restrict" || o.starts_with("command="))
}

/// The key files sshd reads for an account: AuthorizedKeysFile's tokens (%h home, %u user, %%
/// a percent; relative paths from the home directory).
pub fn key_files(authorized_keys_file: &str, user: &str, home: &str) -> Vec<String> {
    let home = if home.len() > 1 { home.trim_end_matches('/') } else { home };
    authorized_keys_file
        .split_whitespace()
        .filter(|t| *t != "none")
        .map(|t| {
            let t = t.replace("%h", home).replace("%u", user).replace("%%", "%");
            if t.starts_with('/') { t } else { format!("{}/{t}", home.trim_end_matches('/')) }
        })
        .collect()
}

/// Keys that let someone in where nobody should log in: on a system account or one with no
/// login shell, without restrict or a forced command (nologin still allows `ssh -N` tunnels);
/// the deprecated authorized_keys2; keys setting environment=; an AuthorizedKeysCommand or
/// AuthorizedPrincipalsCommand that isn't root's alone. Certificates need no key of their own
/// anywhere: who holds the key of a CA sshd trusts (TrustedUserCAKeys, a key marked
/// cert-authority) signs one for any account, so these are for review.
pub fn ssh_keys_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.have("sshd") && !ctx.exists("/etc/ssh/sshd_config") {
        return Finding::na("no OpenSSH server");
    }
    let settings = ctx.sshd().as_ref().map(|s| s.values.clone()).unwrap_or_default();
    let opt = |k: &str| settings.get(k).cloned();
    let matched = super::sshd_matched(ctx);
    // a keyword's value for everybody and the ones Match blocks give it, each with where it is set
    let all = |k: &str| -> Vec<(String, String)> {
        let own = opt(k).map(|v| ("for every connection".to_string(), v));
        own.into_iter().chain(matched.iter().filter(|m| m.key == k).map(|m| (format!("{}: Match {}", m.place, m.criteria), m.value.clone()))).filter(|(_, v)| v != "none" && !v.is_empty()).collect()
    };
    let mut akf = opt("authorizedkeysfile").unwrap_or_else(|| ".ssh/authorized_keys .ssh/authorized_keys2".into());
    // sshd -T leaves out what a Match block names for some accounts
    for m in matched.iter().filter(|m| m.key == "authorizedkeysfile") {
        akf.push_str(&format!(" {}", m.value));
    }
    let uid_min = ctx.uid_min();
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    let mut looked: Vec<String> = Vec::new();
    let accounts = crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default());
    let can_login = |shell: &str| !(shell.ends_with("nologin") || shell.ends_with("/false"));
    for (user, uid, _, _, home, shell) in &accounts {
        let (user, uid, home, shell) = (user.as_str(), *uid, home.as_str(), shell.as_str());
        if home.is_empty() || home == "/" {
            continue;
        }
        let no_login = !can_login(shell);
        let system = uid != 0 && uid < uid_min;
        // RHEL's operator shares /root with root: root's keys are root's; they also let operator
        // open tunnels, which is worth knowing but not the same finding
        if (system || no_login)
            && let Some(owner) = accounts.iter().find(|a| a.4 == home && a.0 != user && can_login(&a.5) && (a.1 == 0 || a.1 >= uid_min))
        {
            if key_files(&akf, user, home).iter().any(|f| ctx.file(f).is_some_and(|t| t.lines().any(|l| !l.trim().is_empty() && !l.trim().starts_with('#')))) {
                warn.push(format!("{user} shares {home} with {}: {}'s SSH keys also let in {user} (tunnels with ssh -N, as {user} has no login shell)", owner.0, owner.0));
            }
            continue;
        }
        for f in key_files(&akf, user, home) {
            looked.push(f.clone());
            let Some(text) = ctx.file(&f) else { continue };
            let keys: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
            if keys.is_empty() {
                continue;
            }
            if (system || no_login) && keys.iter().any(|k| !limited(k)) {
                bad.push(format!("{f}: {} key(s) on {user} ({}), not limited by restrict or command=", keys.len(), if no_login { "no login shell" } else { "a system account" }));
            }
            if f.ends_with("authorized_keys2") {
                warn.push(format!("{f}: authorized_keys2 is deprecated; keys hide there"));
            }
            if keys.iter().any(|k| k.split_whitespace().next().is_some_and(|o| o.contains("environment="))) {
                warn.push(format!("{f}: a key sets environment= (it can set LD_PRELOAD for the session when PermitUserEnvironment allows it)"));
            }
            if keys.iter().any(|k| k.split_whitespace().next().is_some_and(|o| o.split(',').any(|o| o == "cert-authority"))) {
                warn.push(format!("{f}: a key marked cert-authority: whoever has its private half signs certificates that let in as {user}"));
            }
        }
    }
    for (name, key) in [("AuthorizedKeysCommand", "authorizedkeyscommand"), ("AuthorizedPrincipalsCommand", "authorizedprincipalscommand")] {
        for (_, cmd) in all(key) {
            let prog = cmd.split_whitespace().next().unwrap_or("").to_string();
            let signs = crate::sys::suspect::startup_signs(&prog);
            if let Err(e) = root_safe(ctx, &prog).and_then(|_| if signs.is_empty() { Ok(()) } else { Err(signs.join("; ")) }) {
                bad.push(format!("{name} {prog}: {e}"));
            }
        }
    }
    for (place, f) in all("trustedusercakeys") {
        let n = ctx.file(&f).unwrap_or_default().lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count();
        if let Err(e) = root_safe(ctx, &f) {
            bad.push(format!("TrustedUserCAKeys {f} ({place}): {e}"));
        }
        warn.push(format!("TrustedUserCAKeys {f} ({place}): whoever has the private half of its {n} key(s) signs certificates that let in as any account, root too, with nothing in its authorized_keys"));
    }
    verdict(bad, warn, "SSH keys let someone in where nobody should log in", "SSH key files worth a look", "no keys on system or no-login accounts; key files as expected").unless_blocked(ctx.blocked(looked))
}

// ------------------------------------------------------------------------------- accounts

/// The entries of a PATH value.
fn path_entries(v: &str) -> Vec<String> {
    v.trim().trim_matches('"').split(':').map(str::to_string).collect()
}

/// Root's PATH, wherever it is set: no empty or relative entry (the current directory), and
/// no directory, or one above it, that anyone but root can write.
pub fn root_path_detect(ctx: &Ctx, _: &Check) -> Finding {
    let mut paths: Vec<(String, String)> = Vec::new();
    for l in crate::security::checks::sudo_defaults(ctx).unwrap_or_default() {
        if let Some(v) = l.split_once("secure_path").and_then(|(_, r)| r.trim_start().strip_prefix('=')) {
            paths.push(("sudoers secure_path".into(), v.trim().trim_matches('"').to_string()));
        }
    }
    if let Some(v) = ctx.file("/etc/login.defs").unwrap_or_default().lines().find_map(|l| l.trim().strip_prefix("ENV_SUPATH")) {
        paths.push(("login.defs ENV_SUPATH".into(), v.trim().trim_start_matches("PATH=").to_string()));
    }
    for f in ["/etc/environment", "/root/.bashrc", "/root/.profile", "/root/.bash_profile"] {
        for l in ctx.file(f).unwrap_or_default().lines().map(str::trim) {
            let l = l.strip_prefix("export ").unwrap_or(l);
            if let Some(v) = l.strip_prefix("PATH=") {
                paths.push((f.to_string(), v.to_string()));
            }
        }
    }
    let mut bad = Vec::new();
    for (src, value) in &paths {
        for e in path_entries(value) {
            // an entry built from $HOME, $PATH or a command can't be judged without running the shell
            if e.contains('$') || e.contains('`') {
                continue;
            }
            if e.is_empty() || e == "." || !e.starts_with('/') {
                bad.push(format!("{src}: {} entry \"{e}\" (the current directory)", if e.is_empty() { "an empty" } else { "a relative" }));
            } else if let Err(why) = root_safe(ctx, &e) {
                bad.push(format!("{src}: {e}: {why}"));
            }
        }
    }
    let ok = if paths.is_empty() { "no PATH set for root outside the shell's defaults".to_string() } else { format!("{} PATH setting(s) for root, every directory root's own", paths.len()) };
    verdict(bad, Vec::new(), "root's PATH has a directory others can write, or the current directory", "", &ok).unless_blocked(ctx.blocked(["/etc/sudoers", "/root/.bashrc"]))
}

/// Hashes: none left in /etc/passwd; none in the weak old formats (DES, MD5); new passwords
/// hashed with yescrypt or SHA-512.
pub fn password_hashes_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for l in ctx.file("/etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 2 && !f[0].starts_with(['+', '-']) && !matches!(f[1], "x" | "*" | "!" | "!!") {
            bad.push(format!("/etc/passwd: {} has {} in /etc/passwd (anyone can read it)", f[0], if f[1].is_empty() { "an empty password" } else { "its password hash" }));
        }
    }
    let Some(shadow) = ctx.file("/etc/shadow") else { return Finding::na("/etc/shadow can't be read (run as root)") };
    for l in shadow.lines() {
        let f: Vec<&str> = l.split(':').collect();
        let (user, h) = (f.first().copied().unwrap_or(""), f.get(1).copied().unwrap_or("").trim_start_matches('!'));
        let weak = if h.starts_with("$1$") {
            Some("MD5")
        } else if h.len() == 13 && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '/') {
            Some("DES crypt")
        } else if h.starts_with("$3$") {
            Some("NT hash")
        } else {
            None
        };
        if let Some(w) = weak {
            bad.push(format!("{user}: a {w} hash (cracked in seconds to hours on a GPU)"));
        } else if h.starts_with("$5$") {
            warn.push(format!("{user}: SHA-256 crypt (fine, but SHA-512 or yescrypt is the benchmark's)"));
        }
    }
    let method = ctx.file("/etc/login.defs").unwrap_or_default().lines().find_map(|l| l.trim().strip_prefix("ENCRYPT_METHOD").map(|v| v.trim().to_uppercase()));
    match method.as_deref() {
        Some("MD5" | "DES") => bad.push(format!("login.defs ENCRYPT_METHOD {}: new passwords get a weak hash", method.unwrap_or_default())),
        Some("SHA256") => warn.push("login.defs ENCRYPT_METHOD SHA256: SHA512 or YESCRYPT is the benchmark's".into()),
        _ => {}
    }
    verdict(bad, warn, "weak or exposed password hashes", "password hashing below the benchmark", "every hash in /etc/shadow, in a strong format")
}

/// The rsh-era trust files, and mail forwarding into a program: .rhosts and .shosts (and
/// hosts.equiv, shosts.equiv) let hosts in without a password where rsh or host-based SSH is
/// on; a .netrc holds passwords; a .forward with a pipe runs a program on every mail.
pub fn trust_files_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for f in ["/etc/hosts.equiv", "/etc/ssh/shosts.equiv"] {
        if ctx.file(f).is_some_and(|t| t.lines().any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))) {
            bad.push(format!("{f} trusts hosts"));
        }
    }
    let mut homes = crate::sys::preload::homes(&ctx.root);
    homes.push("/root".into());
    homes.sort();
    homes.dedup();
    for h in &homes {
        for n in [".rhosts", ".shosts"] {
            if ctx.exists(&format!("{h}/{n}")) {
                bad.push(format!("{h}/{n}"));
            }
        }
        let netrc = format!("{h}/.netrc");
        if let Some((_, mode)) = meta(ctx, &netrc) {
            if mode & 0o077 != 0 {
                bad.push(format!("{netrc}: passwords others can read (mode {mode:o})"));
            } else {
                warn.push(format!("{netrc}: passwords in a file"));
            }
        }
        if ctx.file(&format!("{h}/.forward")).is_some_and(|t| t.contains('|')) {
            bad.push(format!("{h}/.forward runs a program on every mail"));
        }
    }
    verdict(bad, warn, "files that trust hosts or run programs without a password", "credential files", "no .rhosts, .shosts, hosts.equiv or piped .forward").unless_blocked(ctx.blocked(homes.iter().map(|h| format!("{h}/.rhosts"))))
}

/// Each UID, GID, user name and group name used once; GID 0 only root's.
pub fn unique_ids_detect(ctx: &Ctx, _: &Check) -> Finding {
    use std::collections::BTreeMap;
    let mut bad = Vec::new();
    let users = crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default());
    let mut by_uid: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut by_name: BTreeMap<String, usize> = BTreeMap::new();
    for (name, uid, gid, ..) in &users {
        by_uid.entry(*uid).or_default().push(name.clone());
        *by_name.entry(name.clone()).or_default() += 1;
        // the accounts CIS 5.4.2.2 allows GID 0: root and the historic sync, shutdown, halt, operator
        if *gid == 0 && !matches!(name.as_str(), "root" | "sync" | "shutdown" | "halt" | "operator") {
            bad.push(format!("{name}: primary group GID 0 (root's)"));
        }
    }
    for (uid, names) in by_uid.iter().filter(|(_, v)| v.len() > 1) {
        bad.push(format!("UID {uid} shared by {}", names.join(", ")));
    }
    for (n, c) in by_name.iter().filter(|(_, c)| **c > 1) {
        bad.push(format!("user name {n} appears {c} times"));
    }
    let mut by_gid: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut gnames: BTreeMap<String, usize> = BTreeMap::new();
    for l in ctx.file("/etc/group").unwrap_or_default().lines().filter(|l| !l.starts_with(['+', '-'])) {
        let f: Vec<&str> = l.split(':').collect();
        let (Some(name), Some(gid)) = (f.first(), f.get(2).and_then(|g| g.parse::<u32>().ok())) else { continue };
        by_gid.entry(gid).or_default().push(name.to_string());
        *gnames.entry(name.to_string()).or_default() += 1;
        if gid == 0 && *name != "root" {
            bad.push(format!("group {name} has GID 0"));
        }
    }
    for (gid, names) in by_gid.iter().filter(|(_, v)| v.len() > 1) {
        bad.push(format!("GID {gid} shared by {}", names.join(", ")));
    }
    for (n, c) in gnames.iter().filter(|(_, c)| **c > 1) {
        bad.push(format!("group name {n} appears {c} times"));
    }
    verdict(bad, Vec::new(), "IDs or names used twice, or root's group given away", "", &format!("{} accounts and their groups, each ID once", users.len()))
}

// ------------------------------------------------------------------------------- containers

/// Container engine APIs: Docker's on TCP without TLS verification is root on this host for
/// anyone who reaches the port (Kinsing, TeamTNT, Commando Cat); a socket others can write is
/// the same locally.
pub fn container_api_detect(ctx: &Ctx, _: &Check) -> Finding {
    let socks = ["/run/docker.sock", "/var/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock"];
    let present: Vec<&str> = socks.iter().copied().filter(|s| ctx.exists(s)).collect();
    let docker_cfg = ctx.file("/etc/docker/daemon.json").unwrap_or_default();
    let unit = if ctx.have("systemctl") && (ctx.have("dockerd") || !present.is_empty()) { ctx.cmd(&["systemctl", "cat", "docker.service"]).out } else { String::new() };
    if present.is_empty() && docker_cfg.is_empty() && unit.is_empty() {
        return Finding::na("no Docker, containerd or Podman API here");
    }
    let mut bad = Vec::new();
    for s in &present {
        if let Some((_, mode)) = meta(ctx, s)
            && mode & 0o006 != 0
        {
            bad.push(format!("{s} can be used by every user (mode {mode:o}): each is root on this host"));
        }
    }
    // -H tcp://ADDR on the command line, or "hosts": ["tcp://..."] in daemon.json, without
    // tlsverify
    let tls = docker_cfg.contains("\"tlsverify\": true") || docker_cfg.contains("\"tlsverify\":true") || unit.contains("--tlsverify");
    let mut tcp: Vec<String> = Vec::new();
    for text in [&docker_cfg, &unit] {
        for (i, _) in text.match_indices("tcp://") {
            let addr: String = text[i + 6..].chars().take_while(|c| !c.is_whitespace() && *c != '"' && *c != ',').collect();
            tcp.push(addr);
        }
    }
    for a in tcp {
        let local = a.starts_with("127.") || a.starts_with("localhost") || a.starts_with("[::1]");
        if !tls && !local {
            bad.push(format!("dockerd listens on tcp://{a} without --tlsverify: anyone who reaches it runs containers as root here"));
        } else if !tls {
            bad.push(format!("dockerd listens on tcp://{a} without TLS: every local user (and any SSRF) is root here"));
        }
    }
    verdict(bad, Vec::new(), "a container engine's API is open beyond root", "", "the container engine's API is root's only (its socket, no TCP without TLS)")
}

// ------------------------------------------------------------------------------- kernel

/// Unprivileged user namespaces restricted: kernel exploits (CVE-2024-1086, in CISA's KEV and
/// ransomware) reach nf_tables through them.
pub fn userns_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel's settings belong to the container host");
    }
    let r = |p: &str| ctx.file(p).map(|s| s.trim().to_string());
    let max = r("/proc/sys/user/max_user_namespaces");
    let clone = r("/proc/sys/kernel/unprivileged_userns_clone");
    let aa = r("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    if max.as_deref() == Some("0") {
        return Finding::pass("user namespaces are off (user.max_user_namespaces = 0)");
    }
    if clone.as_deref() == Some("0") {
        return Finding::pass("unprivileged users can't create user namespaces (kernel.unprivileged_userns_clone = 0)");
    }
    if aa.as_deref() == Some("1") {
        return Finding::pass("AppArmor confines unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns = 1; Qualys found bypasses in 2025)");
    }
    Finding::warn("any user can create user namespaces, which opens kernel code (nf_tables, overlayfs) to them; restricting it breaks rootless containers, Flatpak and browser sandboxes, so decide per host")
        .items(vec![format!("user.max_user_namespaces = {}", max.unwrap_or_else(|| "?".into()))])
}

/// The kernel's own report on CPU vulnerabilities: nothing "Vulnerable", and no boot parameter
/// that turns the mitigations off.
pub fn cpu_mitigations_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel belongs to the container host");
    }
    let dir = "/sys/devices/system/cpu/vulnerabilities";
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let vm = !matches!(ctx.virt.as_str(), "" | "none");
    for n in ctx.list(dir) {
        let v = ctx.file(&format!("{dir}/{n}")).unwrap_or_default();
        let v = v.trim();
        if v.starts_with("Vulnerable") {
            let line = format!("{n}: {v}");
            // in a VM the fix is often the host's microcode or hypervisor
            if vm { warn.push(format!("{line} (a VM: the host's microcode or hypervisor may be what's missing)")) } else { bad.push(line) }
        }
    }
    const OFF: [&str; 11] = ["mitigations=off", "nopti", "pti=off", "nospectre_v1", "nospectre_v2", "spectre_v2=off", "nospec_store_bypass_disable", "mds=off", "l1tf=off", "retbleed=off", "tsx=on"];
    for t in ctx.file("/proc/cmdline").unwrap_or_default().split_whitespace() {
        if OFF.contains(&t) {
            bad.push(format!("the kernel booted with {t}"));
        }
    }
    verdict(bad, warn, "CPU vulnerabilities left open", "CPU vulnerabilities the host may need to fix", "the kernel reports every known CPU vulnerability mitigated or not affected")
}

/// The programs the kernel runs as root by itself: core_pattern's pipe, the hotplug helper,
/// poweroff_cmd. Each must be root's and nobody else's to change; a hotplug helper is a leftover
/// where systemd-udevd handles events.
pub fn usermode_helpers_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel's helpers belong to the container host");
    }
    let r = |p: &str| ctx.file(p).map(|s| s.trim().to_string()).unwrap_or_default();
    // why a helper program can be replaced, if it can
    let unsafe_prog = |what: &str, prog: &str| -> Option<String> {
        if prog.is_empty() {
            return None;
        }
        if ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|t| prog.starts_with(t)) {
            Some(format!("{what}: {prog} is in a temporary directory"))
        } else if !ctx.exists(prog) {
            Some(format!("{what}: {prog} doesn't exist (anyone who can create it there gets root)"))
        } else {
            root_safe(ctx, prog).err().map(|e| format!("{what}: {e}"))
        }
    };
    let mut bad = Vec::new();
    let core = r("/proc/sys/kernel/core_pattern");
    if let Some(p) = core.strip_prefix('|') {
        bad.extend(unsafe_prog("kernel.core_pattern", p.split_whitespace().next().unwrap_or("")));
    }
    for (what, v) in [("kernel.hotplug", r("/proc/sys/kernel/hotplug")), ("/sys/kernel/uevent_helper", r("/sys/kernel/uevent_helper"))] {
        if v.is_empty() {
            continue;
        }
        if ctx.exists("/run/systemd/system") {
            bad.push(format!("{what} = {v}: the kernel runs it as root on every device event, and systemd-udevd already handles them"));
        } else {
            bad.extend(unsafe_prog(what, &v));
        }
    }
    bad.extend(unsafe_prog("kernel.poweroff_cmd", r("/proc/sys/kernel/poweroff_cmd").split_whitespace().next().unwrap_or("")));
    verdict(bad, Vec::new(), "a program the kernel runs as root can be replaced", "", "core_pattern, hotplug and poweroff_cmd point at root's own programs")
}

// ------------------------------------------------------------------------------- boot

/// An EFI variable's value: 4 bytes of attributes, then the data.
fn efivar(ctx: &Ctx, name: &str) -> Option<u8> {
    let b = std::fs::read(ctx.root.p(&format!("/sys/firmware/efi/efivars/{name}"))).ok()?;
    b.get(4).copied()
}

/// Secure Boot on where the machine boots UEFI, and shim's validation not turned off.
pub fn secure_boot_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("firmware belongs to the container host");
    }
    if !ctx.exists("/sys/firmware/efi") {
        return Finding::na("this machine boots with BIOS (or legacy CSM): there is no Secure Boot");
    }
    // the global variable GUID (UEFI spec) and shim's MOK GUID
    let sb = efivar(ctx, "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    let mok_off = efivar(ctx, "MokSBStateRT-605dab50-e046-4300-abb6-3dd810dd8b23") == Some(1);
    match sb {
        Some(1) if mok_off => Finding::warn("Secure Boot is on in the firmware, but shim's validation is off (mokutil --disable-validation): unsigned boot loaders and kernels run"),
        Some(1) => Finding::pass("Secure Boot is on"),
        Some(_) => Finding::warn("Secure Boot is off: a bootkit (ESET's Bootkitty) or a patched kernel runs before anything can check it; turn it on in the firmware (custom kernels and DKMS modules then need a key enrolled with mokutil)"),
        None => Finding::warn("the firmware doesn't report Secure Boot (no SecureBoot variable)"),
    }
}

/// Single-user and emergency modes ask for root's password, no debug shell on tty9, no init=
/// shell on the command line, and on servers Ctrl-Alt-Del doesn't reboot.
pub fn rescue_auth_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.have("systemctl") || !ctx.exists("/run/systemd/system") {
        return Finding::na("systemd isn't running");
    }
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for u in ["emergency.service", "rescue.service"] {
        let text = ctx.cmd(&["systemctl", "cat", u]).out;
        if text.contains("SYSTEMD_SULOGIN_FORCE=1") {
            bad.push(format!("{u}: SYSTEMD_SULOGIN_FORCE=1 gives a root shell without a password when root is locked"));
        }
        let exec: Vec<&str> = text.lines().filter(|l| l.trim_start().starts_with("ExecStart=")).collect();
        if !exec.is_empty() && !exec.iter().any(|l| l.contains("sulogin")) {
            bad.push(format!("{u}: its ExecStart doesn't go through sulogin: {}", exec.last().unwrap_or(&"").trim()));
        }
    }
    if ctx.cmd(&["systemctl", "is-enabled", "debug-shell.service"]).out.trim() == "enabled" {
        bad.push("debug-shell.service is enabled: a root shell on tty9 with no password".into());
    }
    for t in ctx.file("/proc/cmdline").unwrap_or_default().split_whitespace() {
        if t.starts_with("systemd.debug_shell") || t.starts_with("init=/bin/") || t.starts_with("init=/usr/bin/") && (t.ends_with("sh") || t.ends_with("bash")) || t == "rd.break" {
            bad.push(format!("the kernel booted with {t}"));
        }
    }
    // a desktop boots graphical.target and has a display manager; Debian's default target is
    // graphical.target on servers too
    let desktop = ctx.cmd(&["systemctl", "get-default"]).out.trim() == "graphical.target" && (ctx.exists("/etc/systemd/system/display-manager.service") || ctx.exists("/etc/X11/default-display-manager"));
    let server = !desktop;
    let cad = ctx.cmd(&["systemctl", "is-enabled", "ctrl-alt-del.target"]).out;
    if server && cad.trim() != "masked" {
        warn.push("ctrl-alt-del.target isn't masked: Ctrl-Alt-Del on the console reboots the server".into());
    }
    verdict(bad, warn, "a root shell without a password is one boot away", "console reboot left on", "single-user and emergency modes ask for root's password; no debug shell")
}

// ---------------------------------------------------------------- software RAID (md arrays)

/// The md arrays here, or the finding for a system without any (or without one that keeps
/// copies, when `redundant`).
fn md_state(ctx: &Ctx, redundant: bool) -> Result<crate::sys::mdraid::State, Finding> {
    let st = crate::sys::mdraid::read(ctx);
    if st.arrays.is_empty() {
        return Err(Finding::na("no software RAID (md) arrays"));
    }
    if redundant && st.arrays.iter().all(|a| !a.redundant()) {
        return Err(Finding::na("no md array keeps redundant copies (raid0 or linear only)"));
    }
    Ok(st)
}

/// Every md array has all its members: none inactive, degraded or with a failed member; one
/// being rebuilt or resynced has no redundancy until it finishes; a check that found copies
/// that differ is reported.
pub fn md_health_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match md_state(ctx, false) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for a in &st.arrays {
        let failed: Vec<&str> = a.members.iter().filter(|m| m.role() == "faulty").map(|m| m.name.as_str()).collect();
        let what = format!("{} ({})", a.name, a.level);
        if a.trouble() {
            bad.push(format!("{what}: {}{}", a.health(), if failed.is_empty() { String::new() } else { format!(", {} failed", failed.join(", ")) }));
        } else if matches!(a.action.as_str(), "resync" | "recover" | "reshape") {
            warn.push(format!("{what}: {}, without full redundancy until it finishes", a.health()));
        } else if a.mismatch > 0 && matches!(a.action.as_str(), "idle" | "") {
            warn.push(format!("{what}: its last check found {} sectors whose copies differ (mismatch_cnt); a repair makes them agree (ctrlpanel raid repair {})", a.mismatch, a.name));
        }
    }
    let ok = format!("{} array{} with every member in place", st.arrays.len(), if st.arrays.len() == 1 { "" } else { "s" });
    verdict(bad, warn, "an array is degraded or failed: one more failed disk loses data", "an array is rebuilding or its copies differ", &ok)
}

/// Something watches the arrays: an `mdadm --monitor` runs, and its alerts go somewhere (mail
/// with a mail program to send it, a PROGRAM, or syslog).
pub fn md_monitor_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match md_state(ctx, true) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let sendmail = ctx.exists("/usr/sbin/sendmail");
    match &st.monitor {
        None => {
            let why = if ctx.family == Family::Rhel && !st.conf_exists {
                ": mdmonitor.service starts only once /etc/mdadm.conf exists, and there is none"
            } else if ctx.family == Family::Debian && st.mailaddr.is_empty() && st.program.is_empty() {
                ": its unit runs without --syslog, so it needs MAILADDR or PROGRAM in mdadm.conf, and there is neither"
            } else {
                ""
            };
            Finding::fail(format!("nothing watches the arrays (no mdadm --monitor runs){why}; a failed disk goes unnoticed until the next one fails"))
        }
        Some(cmd) if !st.alerts_go(sendmail) => Finding::warn(format!("{cmd} runs, but its alerts go nowhere: MAILADDR {} with no mail program at /usr/sbin/sendmail, no PROGRAM, no --syslog", if st.mailaddr.is_empty() { "unset".to_string() } else { st.mailaddr.clone() })),
        Some(cmd) => {
            let to: Vec<String> = [
                cmd.split_whitespace().any(|w| w == "--syslog" || w == "-y").then(|| "syslog".to_string()),
                (!st.mailaddr.is_empty() && sendmail).then(|| format!("mail to {}", st.mailaddr)),
                (!st.program.is_empty()).then(|| format!("program {}", st.program)),
            ]
            .into_iter()
            .flatten()
            .collect();
            Finding::pass(format!("{cmd} runs; alerts go to {}", to.join(", ")))
        }
    }
}

/// Start mdadm's monitor, with the configuration its unit needs first.
pub fn md_monitor_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<crate::engine::Plan, String> {
    let st = crate::sys::mdraid::read(ctx);
    if st.monitor.is_some() {
        return Err("the monitor runs; set MAILADDR (with a mail transfer agent) or PROGRAM in mdadm.conf, or run it with --syslog, for its alerts to go somewhere".into());
    }
    crate::sys::mdraid::monitor_plan(ctx, &st)
}

/// mdadm.conf names every array (by UUID), so each keeps its name at boot rather than becoming
/// md127, and tools that read the file know it.
pub fn md_conf_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match md_state(ctx, false) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let missing: Vec<String> = st.arrays.iter().filter(|a| !a.in_conf).map(|a| format!("{} ({})", a.name, if a.label.is_empty() { a.level.clone() } else { a.label.clone() })).collect();
    if missing.is_empty() {
        Finding::pass(format!("{} names every array", st.conf))
    } else {
        Finding::warn(format!("{} doesn't name {}: at boot it may be assembled under another name (md127), and what reads the file (mdadm --assemble --scan, the initramfs) doesn't know it", if st.conf_exists { st.conf.clone() } else { format!("{} doesn't exist and so", st.conf) }, missing.join(", ")))
    }
}

/// Record the arrays in mdadm.conf.
pub fn md_conf_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<crate::engine::Plan, String> {
    crate::sys::mdraid::conf_plan(ctx, &crate::sys::mdraid::read(ctx))
}

/// The arrays are checked on a schedule: a check reads every copy, which finds a disk's bad
/// blocks while the other copies can still rewrite them.
pub fn md_scrub_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match md_state(ctx, true) {
        Ok(s) => s,
        Err(f) => return f,
    };
    match &st.scrub {
        Some(s) => Finding::pass(format!("checked on a schedule: {s}")),
        None => Finding::warn("nothing checks the arrays on a schedule: a bad block on one disk is found only when the other copy is needed, which may be too late"),
    }
}

/// Schedule the periodic check.
pub fn md_scrub_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<crate::engine::Plan, String> {
    crate::sys::mdraid::scrub_plan(ctx, &crate::sys::mdraid::read(ctx))
}

// ---------------------------------------------------------------- btrfs

/// The mounted btrfs file systems, or the finding for a system without any.
fn btrfs_state(ctx: &Ctx) -> Result<crate::sys::btrfs::State, Finding> {
    let st = crate::sys::btrfs::read(ctx);
    if st.filesystems.is_empty() {
        return Err(Finding::na("no mounted btrfs file system"));
    }
    Ok(st)
}

/// No btrfs device has recorded errors, none is missing, and no scrub left errors it couldn't
/// repair. The counters are a persistent record (btrfs-device(8)): they stay until reset.
pub fn btrfs_errors_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match btrfs_state(ctx) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for f in &st.filesystems {
        let name = format!("{} ({})", f.name(), f.mount());
        for d in &f.devices {
            if d.missing {
                bad.push(format!("{name}: device {} is missing", if d.path.is_empty() { d.devid.to_string() } else { d.path.clone() }));
            }
        }
        if f.scrub.uncorrectable > 0 {
            bad.push(format!("{name}: its last scrub found {} errors it couldn't repair ({})", f.scrub.uncorrectable, f.scrub.summary));
        }
        let counts: Vec<String> = f.errors().into_iter().filter(|e| !e.ends_with(" is missing")).collect();
        if !counts.is_empty() {
            // read, write and flush errors are the disk failing; corruption and generation
            // errors may have been repaired from another copy
            let io = f.devices.iter().any(|d| d.errors.iter().any(|(k, n)| *n > 0 && (k.starts_with("write") || k.starts_with("read") || k.starts_with("flush"))));
            let line = format!("{name}: {}", counts.join("; "));
            if io { bad.push(line) } else { warn.push(line) }
        }
    }
    let ok = format!("{} btrfs file system{}, no device errors recorded", st.filesystems.len(), if st.filesystems.len() == 1 { "" } else { "s" });
    verdict(bad, warn, "a btrfs device fails or is missing: check its SMART data and replace it (btrfs replace)", "btrfs found corrupted blocks; a scrub repairs them where there is another copy, then reset the counters (Storage › Btrfs: z)", &ok)
}

/// No btrfs file system is about to fail writes for lack of space btrfs can allocate:
/// metadata or data nearly full with little unallocated (a rule of thumb, see
/// sys::btrfs::Fs::space_trouble).
pub fn btrfs_space_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match btrfs_state(ctx) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for f in &st.filesystems {
        if let Some((critical, what)) = f.space_trouble() {
            let line = format!("{} ({}): {what}", f.name(), f.mount());
            if critical { bad.push(line) } else { warn.push(line) }
        }
    }
    verdict(bad, warn, "a btrfs file system is out of space it can allocate: free space (delete files or old snapshots), then a balance (Storage › Btrfs: b) gives half-empty chunks back", "btrfs chunks are allocated but half empty", "every btrfs file system has room for new chunks")
}

/// Each btrfs file system was scrubbed within the last 35 days (btrfs-scrub(8): "the
/// recommended period is a month").
pub fn btrfs_scrub_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = match btrfs_state(ctx) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let now = crate::util::now_epoch();
    let mut warn = Vec::new();
    let mut unknown = 0;
    for f in &st.filesystems {
        let name = format!("{} ({})", f.name(), f.mount());
        match (f.scrub.status.as_str(), f.scrub_age_days(now)) {
            ("running", _) => {}
            ("never", _) => warn.push(format!("{name}: never scrubbed")),
            ("", _) => unknown += 1,
            (_, Some(d)) if d > 35 => warn.push(format!("{name}: last scrubbed {d} days ago ({})", f.scrub.started)),
            _ => {}
        }
    }
    if unknown == st.filesystems.len() {
        return Finding::info("the scrub status couldn't be read (it needs btrfs-progs and root)");
    }
    verdict(Vec::new(), warn, "", "a btrfs file system hasn't been scrubbed for over a month: bad blocks are found only when read", "every btrfs file system was scrubbed within the last 35 days")
}

/// Scrub, now, each btrfs file system that is due.
pub fn btrfs_scrub_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<crate::engine::Plan, String> {
    let st = crate::sys::btrfs::read(ctx);
    let now = crate::util::now_epoch();
    let mut plan = crate::engine::Plan::new("Scrub the btrfs file systems that are due", "security");
    for f in st.filesystems.iter().filter(|f| f.scrub.status == "never" || f.scrub_age_days(now).is_some_and(|d| d > 35)) {
        let p = crate::sys::btrfs::scrub_plan(f, true)?;
        plan.steps.extend(p.steps);
    }
    if plan.steps.is_empty() {
        return Err("no btrfs file system is due for a scrub".into());
    }
    plan.notes.push("scrubs run in the background at low I/O priority; for a monthly scrub, btrfsmaintenance's btrfs-scrub.timer (where the distribution packages it) or a scheduled job (Services › Scheduled) running btrfs scrub start -B".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------------ backups

/// What `crate::sys::backups` looks for, for findings that found nothing.
const BACKUP_LOOKED_FOR: &str = "looked for systemd timers and services and cron entries that run restic, borg, borgmatic, rsnapshot, duplicity, rdiff-backup, backupninja, rclone sync, kopia, btrbk, syncoid or proxmox-backup-client, or are named backup, and the bacula, bareos, UrBackup and Veeam agents";

/// The backup jobs here. A container without jobs of its own is N/A: backing it up is the
/// host's job, or its volumes'. One with jobs (a system container running restic, say) is
/// judged as a machine is.
fn backup_state(ctx: &Ctx) -> Result<crate::sys::backups::State, Finding> {
    let st = crate::sys::backups::read(ctx);
    if ctx.in_container && st.jobs.is_empty() {
        return Err(Finding::na("a container with no backup job of its own: backing it up is the host's job, or its volumes'"));
    }
    Ok(st)
}

/// A job backs this machine up by itself to somewhere else: a backup tool's job (snapshots
/// alone don't count) that is scheduled and configured, with a destination off this machine
/// or one it doesn't name; or an agent a backup server drives. NIST SP 800-53 CP-9, and
/// CP-9(3) for keeping the copy apart from the system.
pub fn backup_jobs_detect(ctx: &Ctx, _: &Check) -> Finding {
    use crate::sys::backups::Kind;
    let st = match backup_state(ctx) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let backups: Vec<&crate::sys::backups::Job> = st.jobs.iter().filter(|j| j.kind != Kind::Snapshot).collect();
    if backups.is_empty() {
        let snaps: Vec<String> = st.jobs.iter().filter(|j| j.scheduled && !j.idle).map(|j| j.name.clone()).collect();
        return if snaps.is_empty() {
            Finding::warn(format!("no backup job found ({BACKUP_LOOKED_FOR}); if something else backs this machine up (a hypervisor, a backup server that pulls), accept this finding"))
        } else {
            Finding::warn(format!("only local snapshots ({}): they share the disk they protect", snaps.join(", ")))
        };
    }
    let live: Vec<&&crate::sys::backups::Job> = backups.iter().filter(|j| j.scheduled && !j.idle).collect();
    if live.is_empty() {
        return Finding::warn("backup jobs exist, but none runs by itself").items(items(backups.iter().map(|j| format!("{}: {}", j.name, if j.idle { &j.note } else { &j.off })).collect()));
    }
    let listed = |v: &[&&crate::sys::backups::Job]| items(v.iter().map(|j| format!("{} ({}): {}", j.name, j.tool, j.where_to())).collect());
    if live.iter().all(|j| j.stays_here()) {
        return Finding::warn("every scheduled backup stays on this machine: a dead disk, theft or ransomware takes the copies too (unless that disk is taken elsewhere)").items(listed(&live));
    }
    Finding::pass(format!("{} scheduled backup job{}", live.len(), if live.len() == 1 { "" } else { "s" })).items(listed(&live))
}

/// The scheduled backup and snapshot jobs succeeded on their last run and aren't overdue
/// (no success for two runs' time): from systemd's UNIT_SUCCESS and UNIT_FAILURE_RESULT
/// journal messages (see `crate::sys::backups`). Jobs that do nothing for want of
/// configuration, and stopped agents, count as overdue.
pub fn backup_health_detect(ctx: &Ctx, _: &Check) -> Finding {
    use crate::sys::backups::Health;
    let st = match backup_state(ctx) {
        Ok(s) => s,
        Err(f) => return f,
    };
    let jobs: Vec<&crate::sys::backups::Job> = st.jobs.iter().filter(|j| j.scheduled).collect();
    if jobs.is_empty() {
        return Finding::na("no scheduled backup job (see stor-backup-jobs)");
    }
    if st.systemd && !st.journal && jobs.iter().any(|j| !j.service.is_empty()) {
        return Finding::info("a systemd job's results come from the journal, which needs root");
    }
    let now = crate::util::now_epoch();
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for j in jobs {
        match j.health(now) {
            (Health::Failing, why) => bad.push(format!("{}: {why}", j.name)),
            (Health::Overdue | Health::Off, why) => warn.push(format!("{}: {why}", j.name)),
            _ => {}
        }
    }
    verdict(bad, warn, "backup jobs failed their last run", "backup jobs are overdue or do nothing", "every scheduled backup job's last run succeeded, on time")
}

/// acct-ldap-tls: SSSD's LDAP domains and nslcd reach their server over TLS and check its
/// certificate.
pub fn ldap_tls_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = crate::sys::directory::read(ctx);
    if st.conf_exists && !st.conf_readable {
        return Finding::info("sssd.conf is root's only: run as root");
    }
    if !st.domains.iter().any(|d| d.enabled && d.id_provider == "ldap") && st.nslcd.is_none() {
        return Finding::na("no LDAP directory is configured (SSSD or nslcd)");
    }
    let (bad, warn) = crate::sys::directory::tls_problems(&st);
    verdict(bad, warn, "the directory is reached without verified TLS", "the directory's certificate is checked only when offered", "every LDAP directory is reached over TLS with its certificate checked")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86400;
    /// 2026-12-10, the day these were written: Kubernetes' key then had 19 days left.
    const NOW: u64 = 1_796_860_800;

    /// A key set's verdict: all expired, all expiring within 30 days, or fine.
    #[test]
    fn key_verdicts() {
        let k = |x: Option<u64>| ("F".to_string(), x);
        assert_eq!(key_verdict(&[], NOW), None);
        assert_eq!(key_verdict(&[k(None)], NOW), None);
        assert_eq!(key_verdict(&[k(Some(NOW - DAY)), k(Some(NOW - 9 * DAY))], NOW), Some((true, NOW - DAY)));
        assert_eq!(key_verdict(&[k(Some(NOW - DAY)), k(Some(NOW + 400 * DAY))], NOW), None, "one key still good for a year");
        assert_eq!(key_verdict(&[k(Some(NOW - DAY)), k(Some(NOW + 19 * DAY))], NOW), Some((false, NOW + 19 * DAY)));
        assert_eq!(key_verdict(&[k(Some(NOW + 19 * DAY)), k(None)], NOW), None, "a key that never expires");
        // Kubernetes' real key (pkgs.k8s.io, v1.37): expiring on 2026-12-10, expired on 2027-01-01
        let k8s = key_list(include_bytes!("../../tests/fixtures/keys/kubernetes-v1.37.asc"));
        assert_eq!(k8s.len(), 1);
        let (soon, when) = key_verdict(&k8s, NOW).unwrap();
        assert!(!soon && crate::sys::repocat::day(when) == "2026-12-29");
        assert!(key_verdict(&k8s, NOW + 22 * DAY).unwrap().0);
        // a test key GnuPG 2.4.4 made with its clock at 2020-01-01 to expire 2020-02-01
        // (`--faked-system-time`), as gpg --with-colons reported
        let old = key_list(include_bytes!("../../tests/fixtures/keys/expired-2020.asc"));
        assert_eq!(old, [("82914B94A8A8218EBD82F542D9271462693B3651".to_string(), Some(1_580_515_200))]);
        assert_eq!(key_verdict(&old, NOW), Some((true, 1_580_515_200)));
    }

    /// A key embedded in a deb822 Signed-By (blank lines written " .") reads back as the key.
    #[test]
    fn embedded_signed_by() {
        let key = crate::sys::pgp::tests_key();
        let mut field = String::from("Signed-By:");
        for (i, l) in key.lines().enumerate() {
            field.push_str(if i == 0 { " " } else { "\n " });
            field.push_str(if l.is_empty() { "." } else { l });
        }
        let text = format!("Types: deb\nURIs: https://example.invalid/apt\nSuites: stable\nComponents: main\n{field}\n\nTypes: deb\nURIs: https://other.invalid\nSuites: x\nComponents: main\nSigned-By: /etc/apt/keyrings/x.asc\n");
        let blocks = embedded_keys(&text);
        assert_eq!(blocks.len(), 1);
        assert_eq!(key_list(blocks[0].as_bytes()), key_list(key.as_bytes()));
        assert!(!key_list(key.as_bytes()).is_empty());
    }

    /// apt: the archive without Signed-By is fine, a third-party entry without it isn't; keys
    /// judged per entry; global key files from anything but the distribution's keyring packages.
    #[test]
    fn apt_repository_keys() {
        let srcs = vec![
            ("/etc/apt/sources.list".to_string(), "deb http://deb.debian.org/debian bookworm main\ndeb http://security.debian.org/debian-security bookworm-security main\ndeb https://vendor.invalid/apt stable main\n".to_string()),
            ("/etc/apt/sources.list.d/old.sources".to_string(), "Types: deb\nURIs: https://old.invalid/deb\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/old.asc\n".to_string()),
            ("/etc/apt/sources.list.d/k8s.list".to_string(), "deb [signed-by=/etc/apt/keyrings/k8s.asc] https://pkgs.k8s.io/core:/stable:/v1.37/deb/ /\n".to_string()),
            ("/etc/apt/sources.list.d/good.sources".to_string(), "Types: deb\nURIs: https://good.invalid/deb\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/good.asc\n\nTypes: deb\nURIs: https://off.invalid/deb\nSuites: stable\nComponents: main\nEnabled: no\nSigned-By: /etc/apt/keyrings/old.asc\n".to_string()),
        ];
        let keys = |p: &str| -> Vec<(String, Option<u64>)> {
            match p {
                "/etc/apt/keyrings/old.asc" => vec![("OLD".into(), Some(NOW - 30 * DAY))],
                "/etc/apt/keyrings/k8s.asc" => vec![("K8S".into(), Some(NOW + 19 * DAY))],
                "/etc/apt/keyrings/good.asc" => vec![("GOOD".into(), None)],
                _ => vec![],
            }
        };
        let global = vec![
            ("/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc".to_string(), Some("debian-archive-keyring".to_string()), vec![("DEB".to_string(), Some(NOW + 3000 * DAY))]),
            ("/etc/apt/trusted.gpg".to_string(), None, vec![("LEGACY".to_string(), None)]),
            ("/etc/apt/trusted.gpg.d/google-chrome.gpg".to_string(), Some("google-chrome-stable".to_string()), vec![("CHROME".to_string(), None)]),
            ("/etc/apt/trusted.gpg.d/empty.gpg".to_string(), None, vec![]),
        ];
        let (bad, warn) = apt_repo_keys(&srcs, &global, &keys, "bookworm", &[], NOW);
        assert_eq!(bad, ["/etc/apt/sources.list.d/old.sources: https://old.invalid/deb stable: every key it accepts has expired (the last on 2026-11-10), so apt refuses its updates"]);
        assert_eq!(warn.len(), 4, "{warn:#?}");
        assert!(warn[0].starts_with("/etc/apt/sources.list: https://vendor.invalid/apt stable: names no key"));
        assert!(warn[1].contains("k8s.list") && warn[1].ends_with("its signing key expires 2026-12-29"));
        assert!(warn[2].starts_with("/etc/apt/trusted.gpg (no package: added by hand or by apt-key): 1 key trusted for every repository"));
        assert!(warn[3].starts_with("/etc/apt/trusted.gpg.d/google-chrome.gpg (from the package google-chrome-stable)"));
        assert!(!warn.iter().chain(&bad).any(|w| w.contains("deb.debian.org") || w.contains("security.debian.org") || w.contains("good.invalid") || w.contains("off.invalid")));
        // a fingerprint in Signed-By selects from the global keys
        let fp = vec![("/etc/apt/sources.list.d/fp.list".to_string(), "deb [signed-by=legacy] https://fp.invalid/apt stable main\n".to_string())];
        let g2 = vec![("/etc/apt/trusted.gpg".to_string(), Some("x-archive-keyring".to_string()), vec![("LEGACY".to_string(), Some(NOW - DAY))])];
        assert_eq!(apt_repo_keys(&fp, &g2, &keys, "bookworm", &[], NOW).0.len(), 1);
    }

    /// An expiry finding about a file the catalog wrote names the refresh command; others don't.
    #[test]
    fn refresh_hint() {
        let managed = vec![("kubernetes", vec!["/etc/apt/sources.list.d/kubernetes.sources"]), ("grafana", vec!["/etc/yum.repos.d/grafana.repo"])];
        let got = refresh_hints(
            vec![
                "/etc/apt/sources.list.d/kubernetes.sources: https://pkgs.k8s.io/core:/stable:/v1.37/deb/ /: its signing key expires 2026-12-29".into(),
                "/etc/yum.repos.d/grafana.repo [grafana]: every key it names has expired (the last on 2027-08-22), so dnf refuses its packages".into(),
                "/etc/apt/sources.list.d/kubernetes.sources.bak: x: its signing key expires 2026-12-29".into(),
                "/etc/apt/sources.list.d/kubernetes.sources: x: names no key (Signed-By), so any key apt trusts can sign it".into(),
            ],
            &managed,
        );
        assert!(got[0].ends_with("`ctrlpanel pkg repo refresh kubernetes` (Packages › Catalog, K) fetches the vendor's renewed key"));
        assert!(got[1].contains("`ctrlpanel pkg repo refresh grafana`"));
        assert!(!got[2].contains("refresh") && !got[3].contains("ctrlpanel pkg"));
    }

    /// apt's names for the signed indexes it keeps, as apt 2.7 (Ubuntu 24.04) wrote them for
    /// Docker's, Kubernetes' (flat, "/"), Jenkins' (flat, "binary/") and NodeSource's
    /// repositories (an underscore in the path is quoted).
    #[test]
    fn apt_list_names() {
        assert_eq!(apt_list_base("https://download.docker.com/linux/ubuntu", "noble"), "/var/lib/apt/lists/download.docker.com_linux_ubuntu_dists_noble");
        assert_eq!(apt_list_base("https://pkgs.k8s.io/core:/stable:/v1.37/deb/", "/"), "/var/lib/apt/lists/pkgs.k8s.io_core:_stable:_v1.37_deb");
        assert_eq!(apt_list_base("https://pkg.jenkins.io/debian-stable", "binary/"), "/var/lib/apt/lists/pkg.jenkins.io_debian-stable_binary");
        assert_eq!(apt_list_base("https://deb.nodesource.com/node_24.x", "nodistro"), "/var/lib/apt/lists/deb.nodesource.com_node%5f24.x_dists_nodistro");
        assert_eq!(apt_list_base("https://user:secret@vendor.invalid/apt/", "stable"), "/var/lib/apt/lists/vendor.invalid_apt_dists_stable");
    }

    /// Signed-By added to one-line entries (with options or without, deb and deb-src, other
    /// lines untouched) and to the right deb822 stanza.
    #[test]
    fn signed_by_edits() {
        let t = "# comment\ndeb https://v.invalid/apt stable main\ndeb-src https://v.invalid/apt stable main\ndeb [arch=amd64] https://v.invalid/apt/ stable main\ndeb https://v.invalid/apt other main\ndeb [signed-by=/x.asc] https://v.invalid/apt stable main\n";
        let (new, n) = one_line_signed_by(t, "https://v.invalid/apt", "stable", "/etc/apt/keyrings/v.asc");
        assert_eq!(n, 3);
        assert_eq!(new, "# comment\ndeb [signed-by=/etc/apt/keyrings/v.asc] https://v.invalid/apt stable main\ndeb-src [signed-by=/etc/apt/keyrings/v.asc] https://v.invalid/apt stable main\ndeb [arch=amd64 signed-by=/etc/apt/keyrings/v.asc] https://v.invalid/apt/ stable main\ndeb https://v.invalid/apt other main\ndeb [signed-by=/x.asc] https://v.invalid/apt stable main\n");
        let d = "Types: deb\nURIs: https://a.invalid\nSuites: stable\nComponents: main\n\nTypes: deb\nURIs: https://v.invalid/apt\nSuites: stable\nComponents: main\n# a note\n";
        let (new, n) = deb822_signed_by(d, "https://v.invalid/apt/", "stable", "/etc/apt/keyrings/v.asc");
        assert_eq!(n, 1);
        assert_eq!(new, "Types: deb\nURIs: https://a.invalid\nSuites: stable\nComponents: main\n\nTypes: deb\nURIs: https://v.invalid/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/v.asc\n# a note\n");
        assert_eq!(deb822_signed_by(&new, "https://v.invalid/apt", "stable", "/y").1, 0, "once");
    }

    /// The signer of a real signed index found and its certificate moved: a test vendor whose
    /// key only certifies and signs with a subkey (tests/fixtures/apt: a Release clear-signed and
    /// detached-signed by GnuPG 2.4.4, both GOODSIG with gpgv), installed in trusted.gpg.d by
    /// hand. The entry gets Signed-By to a keyring of the vendor's certificate alone, the global
    /// file goes; another certificate in the same file keeps it; a package's file stays and is
    /// named; an entry apt has no index of keeps every global file.
    #[test]
    fn apt_keys_moved() {
        let key = include_bytes!("../../tests/fixtures/keys/subkey-renewed-2030.asc").to_vec();
        let inrelease = include_bytes!("../../tests/fixtures/apt/vendor-InRelease").to_vec();
        let detached = include_bytes!("../../tests/fixtures/apt/vendor-Release.gpg").to_vec();
        let signers = crate::sys::pgp::signers(&inrelease);
        assert_eq!(signers, ["5C92DF9299446A6114883E3BE4E5D25492254278"], "the signing subkey");
        assert_eq!(crate::sys::pgp::signers(&detached), signers);
        let lists = |p: &str| -> Option<Vec<u8>> {
            match p {
                "/var/lib/apt/lists/vendor.invalid_apt_dists_stable_InRelease" => Some(inrelease.clone()),
                "/var/lib/apt/lists/flat.invalid_repo_binary_Release.gpg" => Some(detached.clone()),
                _ => None,
            }
        };
        let none = |_: &str| false;
        let src = vec![
            ("/etc/apt/sources.list".to_string(), "deb http://deb.debian.org/debian bookworm main\n".to_string()),
            ("/etc/apt/sources.list.d/vendor.list".to_string(), "deb [arch=amd64] https://vendor.invalid/apt stable main\n".to_string()),
            ("/etc/apt/sources.list.d/flat.sources".to_string(), "Types: deb\nURIs: https://flat.invalid/repo\nSuites: binary/\n".to_string()),
        ];
        let global = vec![("/etc/apt/trusted.gpg.d/vendor.asc".to_string(), None, key.clone())];
        let m = apt_key_moves(&src, &global, &lists, &none, "bookworm", &[]);
        assert!(m.skipped.is_empty(), "{:?}", m.skipped);
        assert_eq!(m.removes, ["/etc/apt/trusted.gpg.d/vendor.asc"]);
        assert_eq!(m.writes.len(), 4, "two keyrings, two sources: {:#?}", m.writes);
        let (kpath, kring) = &m.writes[0];
        assert_eq!(kpath, "/etc/apt/keyrings/vendor-invalid.asc");
        assert_eq!(crate::sys::pgp::certificates(kring.as_bytes()).unwrap(), crate::sys::pgp::certificates(&key).unwrap(), "the same certificate, re-armored");
        assert_eq!((m.writes[1].0.as_str(), &m.writes[1].1), ("/etc/apt/keyrings/flat-invalid.asc", kring), "a keyring per host, here with the same key");
        assert_eq!(m.writes[2], ("/etc/apt/sources.list.d/vendor.list".to_string(), "deb [arch=amd64 signed-by=/etc/apt/keyrings/vendor-invalid.asc] https://vendor.invalid/apt stable main\n".to_string()));
        assert_eq!(m.writes[3], ("/etc/apt/sources.list.d/flat.sources".to_string(), "Types: deb\nURIs: https://flat.invalid/repo\nSuites: binary/\nSigned-By: /etc/apt/keyrings/flat-invalid.asc\n".to_string()), "the flat repository's detached Release.gpg");
        assert!(m.notes.iter().any(|n| n.contains("signed by 9109 393E 7325 1542 BF9E  1273 5689 E29F 7995 D5B3") || n.contains("9109 393E 7325 1542 BF9E 1273 5689 E29F 7995 D5B3")), "{:?}", m.notes);
        // the global file also holds another certificate: kept
        let mut both = key.clone();
        both.extend_from_slice(b"\n");
        both.extend_from_slice(crate::sys::pgp::tests_key().as_bytes());
        let m = apt_key_moves(&src[..2], &[("/etc/apt/trusted.gpg".to_string(), None, both)], &lists, &none, "bookworm", &[]);
        assert!(m.removes.is_empty() && m.notes.iter().any(|n| n.starts_with("keeps /etc/apt/trusted.gpg: it also holds")), "{:?}", m.notes);
        // a package's file: named in place, not removed
        let m = apt_key_moves(&src[..2], &[("/etc/apt/trusted.gpg.d/vendor.gpg".to_string(), Some("vendor-keyring".to_string()), key.clone())], &lists, &none, "bookworm", &[]);
        assert!(m.removes.is_empty());
        assert_eq!(m.writes, [("/etc/apt/sources.list.d/vendor.list".to_string(), "deb [arch=amd64 signed-by=/etc/apt/trusted.gpg.d/vendor.gpg] https://vendor.invalid/apt stable main\n".to_string())]);
        // an entry apt has no index of: left as it is, and every global file kept
        let mut more = src[..2].to_vec();
        more.push(("/etc/apt/sources.list.d/new.list".to_string(), "deb https://new.invalid/apt stable main\n".to_string()));
        let m = apt_key_moves(&more, &global, &lists, &none, "bookworm", &[]);
        assert!(m.removes.is_empty() && m.skipped.len() == 1 && m.skipped[0].contains("refresh the package lists"), "{m:?}");
        assert_eq!(m.writes.len(), 2, "the vendor's entry still moves");
        // an entry shaped like the archive (Tailscale's): moved once it is known to be foreign;
        // an index apt refused (apt 3 doesn't read /etc/apt/trusted.gpg) is read from partial/
        let shaped = vec![("/etc/apt/sources.list.d/ts.list".to_string(), "deb https://pkgs.tailscale.com/stable/debian bookworm main\n".to_string())];
        let legacy = vec![("/etc/apt/trusted.gpg".to_string(), None, key.clone())];
        let refused = |p: &str| (p == "/var/lib/apt/lists/partial/pkgs.tailscale.com_stable_debian_dists_bookworm_InRelease").then(|| inrelease.clone());
        assert!(apt_key_moves(&shaped, &legacy, &refused, &none, "bookworm", &[]).writes.is_empty(), "taken for the archive");
        let m = apt_key_moves(&shaped, &legacy, &refused, &none, "bookworm", &["https://pkgs.tailscale.com/stable/debian".to_string()]);
        assert_eq!(m.removes, ["/etc/apt/trusted.gpg"]);
        assert_eq!(m.writes[1].1, "deb [signed-by=/etc/apt/keyrings/pkgs-tailscale-com.asc] https://pkgs.tailscale.com/stable/debian bookworm main\n");
        // a keyring name taken by another file gets a number
        let taken = |p: &str| p == "/etc/apt/keyrings/vendor-invalid.asc";
        assert_eq!(apt_key_moves(&src[..2], &global, &lists, &taken, "bookworm", &[]).writes[0].0, "/etc/apt/keyrings/vendor-invalid-2.asc");
    }

    /// rpm's keys: read from rpm, judged against what repositories and packages name; a key named
    /// by nothing is listed, and taken out with the command rpm's version has, its copy kept for
    /// the rollback. A repository whose key isn't a local file makes every key possibly its own.
    #[test]
    fn rpm_imported_keys() {
        const DOCKER: &str = include_str!("../../tests/fixtures/keys/docker-ce-rpm.asc");
        const PGDG: &str = include_str!("../../tests/fixtures/keys/pgdg-rhel.asc");
        let q = "rpm -q gpg-pubkey --qf %{NAME}-%{VERSION}-%{RELEASE}\t%{VERSION}\t%{SUMMARY}\n";
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-rpmkeys-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for (p, c) in [
            ("/etc/yum.repos.d/docker-ce.repo", "[docker-ce-stable]\nbaseurl=https://download.docker.com/linux/fedora/$releasever/$basearch/stable\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/docker-ce.asc\n"),
            ("/etc/pki/rpm-gpg/docker-ce.asc", DOCKER),
            ("/etc/pki/rpm-gpg/RPM-GPG-KEY-vendor", PGDG),
        ] {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        let listing = "gpg-pubkey-621e9f35-58adea78\t621e9f35\tDocker Release (CE rpm) <docker@docker.com> public key\ngpg-pubkey-08b40d20-5e6f4b8e\t08b40d20\tPostgreSQL RPM Repository\n";
        let mut cmds = vec![(q, 0, listing), ("rpm -q --qf %{DESCRIPTION} gpg-pubkey-621e9f35-58adea78", 0, DOCKER), ("rpm -q --qf %{DESCRIPTION} gpg-pubkey-08b40d20-5e6f4b8e", 0, PGDG)];
        // the PGDG key file isn't a package's: the imported PGDG key is named by nothing
        cmds.push(("rpm -qf /etc/pki/rpm-gpg/RPM-GPG-KEY-vendor /etc/pki/rpm-gpg/docker-ce.asc", 1, "file /etc/pki/rpm-gpg/RPM-GPG-KEY-vendor is not owned by any package\nfile /etc/pki/rpm-gpg/docker-ce.asc is not owned by any package\n"));
        let ctx = Ctx::fake(root.clone(), Family::Rhel, &cmds);
        let keys = rpm_keys(&ctx);
        assert_eq!(keys.len(), 2);
        assert_eq!((keys[0].version.as_str(), keys[1].summary.as_str()), ("621e9f35", "PostgreSQL RPM Repository"));
        let id = |s: &str| s.to_string();
        let named = rpm_named(&ctx, &id, &[]).unwrap();
        let orphans = rpm_orphans(&keys, &named);
        assert_eq!(orphans.len(), 1);
        assert_eq!((orphans[0].0.nvr.as_str(), orphans[0].1.as_str()), ("gpg-pubkey-08b40d20-5e6f4b8e", "D4BF08AE67A0B4C7A1DBCCD240BCA2B408B40D20"));
        // a package owns the PGDG key file (the distribution's, say): named
        let mut owned = cmds.clone();
        owned.retain(|(c, _, _)| !c.starts_with("rpm -qf"));
        owned.push(("rpm -qf /etc/pki/rpm-gpg/RPM-GPG-KEY-vendor /etc/pki/rpm-gpg/docker-ce.asc", 1, "vendor-release-1-1.noarch\nfile /etc/pki/rpm-gpg/docker-ce.asc is not owned by any package\n"));
        let ctx2 = Ctx::fake(root.clone(), Family::Rhel, &owned);
        assert!(rpm_orphans(&keys, &rpm_named(&ctx2, &id, &[]).unwrap()).is_empty());
        // a repository with a key over the network: nothing can be called unnamed
        root.write_atomic("/etc/yum.repos.d/remote.repo", b"[remote]\nbaseurl=https://r.invalid\ngpgcheck=1\ngpgkey=https://r.invalid/key.asc\n", 0o644, None).unwrap();
        let ctx3 = Ctx::fake(root.clone(), Family::Rhel, &cmds);
        assert_eq!(rpm_named(&ctx3, &id, &[]), None);
        // taking one out: a copy first, then the command; the rollback imports the copy
        let steps = rpm_key_delete(&orphans[0].0, 4);
        assert_eq!(steps[1], crate::engine::Step::run_undo(&["rpm", "-e", "gpg-pubkey-08b40d20-5e6f4b8e"], &["rpmkeys", "--import", "/var/lib/ctrlpanel/rpm-keys/08b40d20.asc"]));
        assert!(matches!(&steps[0], crate::engine::Step::Write { path, content, .. } if path == "/var/lib/ctrlpanel/rpm-keys/08b40d20.asc" && content == PGDG));
        assert_eq!(rpm_key_delete(&orphans[0].0, 6)[1], crate::engine::Step::run_undo(&["rpmkeys", "--delete", "08b40d20"], &["rpmkeys", "--import", "/var/lib/ctrlpanel/rpm-keys/08b40d20.asc"]));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// .repo gpgkey values on one line, several, or on indented lines after it; dnf keys judged
    /// per repository, plain-HTTP keys flagged, variables expanded.
    #[test]
    fn dnf_repository_keys() {
        let text = "[a]\nname=A\nbaseurl=https://a.invalid\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/A-$releasever_major\n       file:///etc/pki/rpm-gpg/A2\nenabled=1\n\n[b]\nbaseurl=https://b.invalid\ngpgkey=http://b.invalid/key.asc\n\n[c]\nenabled=0\ngpgkey=file:///etc/pki/rpm-gpg/OLD\n\n[d]\ngpgcheck=0\ngpgkey=file:///etc/pki/rpm-gpg/OLD\n\n[e]\ngpgkey=file:///etc/pki/rpm-gpg/OLD, https://e.invalid/key\n";
        let secs = repo_gpgkeys(text);
        assert_eq!(secs[0], ("a".to_string(), true, false, vec!["file:///etc/pki/rpm-gpg/A-$releasever_major".to_string(), "file:///etc/pki/rpm-gpg/A2".to_string()]));
        assert!(!secs[2].1 && secs[3].2);
        let keys = |p: &str| -> Vec<(String, Option<u64>)> {
            match p {
                "/etc/pki/rpm-gpg/A-9" => vec![("A".into(), Some(NOW - DAY))],
                "/etc/pki/rpm-gpg/A2" => vec![("A2".into(), Some(NOW + 10 * DAY))],
                "/etc/pki/rpm-gpg/OLD" => vec![("OLD".into(), Some(NOW - 5 * DAY))],
                _ => vec![],
            }
        };
        let vars = |s: &str| s.replace("$releasever_major", "9");
        let (bad, warn) = dnf_repo_keys(&[("/etc/yum.repos.d/x.repo".to_string(), text.to_string())], &keys, &vars, NOW);
        assert_eq!(bad, ["/etc/yum.repos.d/x.repo [e]: every key it names has expired (the last on 2026-12-05), so dnf refuses its packages"]);
        assert_eq!(warn, ["/etc/yum.repos.d/x.repo [a]: its signing key expires 2026-12-20", "/etc/yum.repos.d/x.repo [b]: its key comes over plain HTTP (http://b.invalid/key.asc) and dnf imports it on first use"]);
    }

    /// dnf: [main] and repositories, enabled or not.
    #[test]
    fn dnf_signatures() {
        let conf = "[main]\ngpgcheck=False\ninstallonly_limit=3\n";
        let repos = vec![("/etc/yum.repos.d/x.repo".to_string(), "[good]\nbaseurl=x\ngpgcheck=1\n[bad]\nenabled=1\ngpgcheck=0\n[off]\nenabled=0\ngpgcheck=0\n".to_string())];
        let main = |t: &str| vec![("/etc/dnf/dnf.conf".to_string(), t.to_string())];
        assert_eq!(dnf_unsigned(&main(conf), &repos, &[], false), vec!["/etc/dnf/dnf.conf: gpgcheck=False", "/etc/yum.repos.d/x.repo [bad]: gpgcheck=0"]);
        assert!(dnf_unsigned(&main("[main]\ngpgcheck=1\n"), &[], &[], false).is_empty());
        // set nowhere: dnf's default is off, unless rpm itself insists
        let silent = vec![("/etc/yum.repos.d/y.repo".to_string(), "[y]\nbaseurl=x\n[z]\nbaseurl=x\nenabled=0\n".to_string())];
        assert_eq!(dnf_unsigned(&main("[main]\nbest=True\n"), &silent, &[], false).len(), 1);
        assert!(dnf_unsigned(&main("[main]\nbest=True\n"), &silent, &[], true).is_empty());
        assert!(dnf_unsigned(&main("[main]\ngpgcheck=True\n"), &silent, &[], false).is_empty());
        // Fedora 43: dnf.conf says nothing, the distribution's drop-in turns it on
        let fedora = vec![("/usr/share/dnf5/libdnf.conf.d/20-fedora-defaults.conf".to_string(), "[main]\nbest=False\npkg_gpgcheck=True\nskip_if_unavailable=True\n".to_string()), ("/etc/dnf/dnf.conf".to_string(), "# see `man dnf.conf`\n\n[main]\n".to_string())];
        assert!(dnf_unsigned(&fedora, &silent, &[], false).is_empty());
        // `dnf config-manager setopt y.gpgcheck=0` writes an override
        let over = vec![("/etc/dnf/repos.override.d/99-config_manager.repo".to_string(), "[y*]\ngpgcheck=0\n".to_string())];
        assert_eq!(dnf_unsigned(&fedora, &silent, &over, true), vec!["/etc/dnf/repos.override.d/99-config_manager.repo [y]: gpgcheck=0"]);
    }

    /// The files dnf 5 and dnf 4 read, from the tree.
    #[test]
    fn dnf_files_by_version() {
        use crate::security::{evaluate, Status};
        let check = crate::security::catalog::all().into_iter().find(|c| c.id == "upd-pkg-signatures").unwrap();
        let files = [("/etc/dnf/dnf.conf", "[main]\n"), ("/usr/share/dnf5/libdnf.conf.d/20-fedora-defaults.conf", "[main]\npkg_gpgcheck=True\n"), ("/etc/yum.repos.d/y.repo", "[y]\nbaseurl=x\n")];
        let root = crate::sys::startup::testutil::tree("dnf-files", &files);
        let run = |cmds: &[(&str, i32, &str)]| evaluate(&Ctx::fake(root.clone(), Family::Rhel, cmds), &check).status;
        assert_eq!(run(&[("dnf5 --version", 0, "")]), Status::Pass);
        assert_eq!(run(&[("dnf --version", 0, "")]), Status::Fail, "dnf 4 doesn't read dnf 5's drop-ins");
        root.write_atomic("/etc/dnf/libdnf5.conf.d/20-fedora-defaults.conf", b"[main]\nbest=True\n", 0o644, None).unwrap();
        assert_eq!(run(&[("dnf5 --version", 0, "")]), Status::Fail, "/etc's file hides the distribution's");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// apt: options and both source formats.
    #[test]
    fn apt_signatures() {
        let dump = "APT::Get::AllowUnauthenticated \"true\";\nAcquire::AllowInsecureRepositories \"0\";\nAPT::Install-Recommends \"1\";\n";
        let src = vec![
            ("/etc/apt/sources.list.d/a.list".to_string(), "deb [trusted=yes] http://x/ stable main\ndeb http://deb.debian.org/debian bookworm main\n".to_string()),
            ("/etc/apt/sources.list.d/b.sources".to_string(), "Types: deb\nURIs: http://y/\nSuites: s\nTrusted: yes\n".to_string()),
        ];
        let v = apt_unsigned(dump, &src);
        assert_eq!(v.len(), 3, "{v:?}");
        assert!(apt_unsigned("Acquire::AllowInsecureRepositories \"false\";\n", &[]).is_empty());
        let one = |f: &str, t: &str| apt_unsigned("", &[(f.to_string(), t.to_string())]).len();
        for v in ["yes", "true", "1", "on", "with", "enable", "TRUE"] {
            assert_eq!(one("a.list", &format!("deb [arch=amd64 Trusted={v} signed-by=/k] http://x/ s main # y\n")), 1, "{v}");
            assert_eq!(one("a.sources", &format!("Types: deb\nTRUSTED:  {v}\n")), 1, "{v}");
            assert_eq!(apt_unsigned(&format!("Acquire::AllowInsecureRepositories \"{v}\";\n"), &[]).len(), 1, "{v}");
        }
        assert_eq!(one("a.sources", "Types: deb\nAllow-Insecure:\n yes\nSuites: s\n"), 1);
        for t in ["deb [trusted=no] http://x/ s main\n", "deb http://trusted=yes.example/ s main\n", "# deb [trusted=yes] http://x/ s main\n", "deb [arch=amd64] http://x/ s main # trusted=yes\n"] {
            assert_eq!(one("a.list", t), 0, "{t}");
        }
        assert_eq!(one("a.sources", "Types: deb\nTrusted: no\nSuites: s\nSigned-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n yes\n"), 0);
    }

    /// pacman: Arch's own default passes; Never and Optional fail; TrustAll warns.
    #[test]
    fn pacman_signatures() {
        let (b, w) = pacman_unsigned("[options]\nSigLevel    = Required DatabaseOptional\nLocalFileSigLevel = Optional\n[core]\nInclude = /etc/pacman.d/mirrorlist\n");
        assert!(b.is_empty() && w.is_empty());
        let (b, w) = pacman_unsigned("[options]\nSigLevel = Never\n[custom]\nSigLevel = Optional TrustAll\n[x]\nSigLevel = Required TrustAll\n");
        assert_eq!(b.len(), 2);
        assert_eq!(w, vec!["pacman.conf [x]: SigLevel = Required TrustAll"]);
    }

    /// AuthorizedKeysFile tokens, and key options.
    #[test]
    fn ssh_key_files() {
        assert_eq!(key_files(".ssh/authorized_keys .ssh/authorized_keys2", "bob", "/home/bob"), vec!["/home/bob/.ssh/authorized_keys", "/home/bob/.ssh/authorized_keys2"]);
        assert_eq!(key_files("/etc/ssh/keys/%u %h/.k", "bob", "/home/bob/"), vec!["/etc/ssh/keys/bob", "/home/bob/.k"]);
        assert!(limited("restrict,command=\"/usr/bin/git-shell\" ssh-ed25519 AAAA x"));
        assert!(limited("command=\"rsync --server\" ssh-rsa AAAA"));
        assert!(!limited("ssh-ed25519 AAAA bob@laptop"));
        assert!(!limited("from=\"10.0.0.1\" ssh-ed25519 AAAA"));
    }

    /// Fedora's and AlmaLinux's own images: root's .bashrc builds PATH from $HOME and $PATH (not
    /// judged), and operator shares /root with root (root's keys are a warning about operator,
    /// not a failure). A literal empty or relative entry still fails.
    #[test]
    fn rhel_images() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-extra-rhel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let w = |p: &str, c: &str| {
            let p = dir.join(p.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, c).unwrap();
        };
        w("/root/.bashrc", "# .bashrc\nif ! [[ \"$PATH\" =~ \"$HOME/.local/bin:$HOME/bin:\" ]]; then\n    PATH=\"$HOME/.local/bin:$HOME/bin:$PATH\"\nfi\nexport PATH\n");
        w("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\noperator:x:11:0:operator:/root:/sbin/nologin\n");
        w("/root/.ssh/authorized_keys", "ssh-ed25519 AAAA admin@laptop\n");
        w("/etc/ssh/sshd_config", "");
        let ctx = Ctx::fake(crate::fsys::Root(dir.clone()), Family::Rhel, &[]);
        let c = super::super::catalog::all().into_iter().next().unwrap();
        assert_eq!(root_path_detect(&ctx, &c).status, super::super::Status::Pass);
        let k = ssh_keys_detect(&ctx, &c);
        assert_eq!(k.status, super::super::Status::Warn, "{:?}", k.items);
        assert!(k.items[0].contains("operator shares /root with root"));
        w("/root/.profile", "export PATH=/usr/bin::/usr/sbin\n");
        let p = root_path_detect(&ctx, &c);
        assert_eq!(p.status, super::super::Status::Fail);
        // run by a user other than root, the temporary tree is that user's, which is a finding too
        assert!(p.items.iter().any(|i| i.contains("an empty entry")), "{:?}", p.items);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Accounts in a fake tree: duplicate IDs, GID 0, weak hashes, trust files.
    #[test]
    fn accounts_in_a_tree() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-extra-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let w = |p: &str, c: &str| {
            let p = dir.join(p.trim_start_matches('/'));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, c).unwrap();
        };
        w("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsync:x:4:0:sync:/bin:/bin/sync\ntoor:x:0:0::/root:/bin/bash\nbob:abcdefghijklm:1000:1000::/home/bob:/bin/bash\nsvc:x:998:0::/var/svc:/usr/sbin/nologin\n");
        w("/etc/group", "root:x:0:\nwheel:x:0:bob\nbob:x:1000:\nbob2:x:1000:\n");
        w("/etc/shadow", "root:$y$j9T$abc:19000:0:99999:7:::\nbob:$1$salt$hash:19000::::::\nold:Ab3dEfGhIjKlM:19000::::::\nok:$6$s$h:19000::::::\n");
        w("/etc/login.defs", "ENCRYPT_METHOD MD5\nUID_MIN 1000\n");
        w("/etc/hosts.equiv", "+ +\n");
        w("/home/bob/.rhosts", "evil.example\n");
        let ctx = Ctx::fake(crate::fsys::Root(dir.clone()), Family::Debian, &[]);
        let c = super::super::catalog::all().into_iter().next().unwrap();
        let u = unique_ids_detect(&ctx, &c);
        assert_eq!(u.status, super::super::Status::Fail);
        let txt = u.items.join("\n");
        assert!(txt.contains("UID 0 shared by root, toor") && txt.contains("svc: primary group GID 0") && txt.contains("group wheel has GID 0") && txt.contains("GID 1000 shared by bob, bob2"), "{txt}");
        assert!(!txt.contains("sync:"), "sync may have GID 0");
        let h = password_hashes_detect(&ctx, &c);
        let txt = h.items.join("\n");
        assert!(txt.contains("bob has its password hash in /etc/passwd") && txt.contains("bob: a MD5 hash") && txt.contains("old: a DES crypt hash") && txt.contains("ENCRYPT_METHOD MD5"), "{txt}");
        assert!(!txt.contains("root:") && !txt.contains("ok:"));
        let t = trust_files_detect(&ctx, &c);
        assert_eq!(t.status, super::super::Status::Fail);
        assert!(t.items.join("\n").contains("/etc/hosts.equiv trusts hosts"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
