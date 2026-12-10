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
//! | ssh-keys-audit | /etc/passwd, `sshd -T` (authorizedkeysfile, authorizedkeyscommand), each account's key files | none (ATT&CK T1098.004) |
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
fn items(v: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = v.iter().take(12).cloned().collect();
    if v.len() > 12 {
        out.push(format!("... and {} more", v.len() - 12));
    }
    out
}

/// Fail on `bad`, warn on `warn`, else pass with `ok`.
fn verdict(bad: Vec<String>, warn: Vec<String>, fail_msg: &str, warn_msg: &str, ok: &str) -> Finding {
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
/// repository with gpgcheck off.
pub fn dnf_unsigned(dnf_conf: &str, repos: &[(String, String)]) -> Vec<String> {
    let mut bad = Vec::new();
    for (sec, kv) in ini(dnf_conf) {
        if sec == "main" {
            for (k, v) in &kv {
                if matches!(k.as_str(), "gpgcheck" | "pkg_gpgcheck" | "localpkg_gpgcheck") && off(v) {
                    bad.push(format!("/etc/dnf/dnf.conf: {k}={v}"));
                }
            }
        }
    }
    for (file, text) in repos {
        for (sec, kv) in ini(text) {
            let get = |k: &str| kv.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
            let enabled = get("enabled").is_none_or(|v| !off(v));
            if enabled && (get("gpgcheck").is_some_and(off) || get("pkg_gpgcheck").is_some_and(off)) {
                bad.push(format!("{file} [{sec}]: gpgcheck=0"));
            }
        }
    }
    bad
}

/// apt: `apt-config dump` options that accept unsigned or insecure repositories, and sources
/// marked trusted (one-line [trusted=yes] or deb822 Trusted: yes) or allow-insecure.
pub fn apt_unsigned(dump: &str, sources: &[(String, String)]) -> Vec<String> {
    let mut bad: Vec<String> = dump
        .lines()
        .filter(|l| ["APT::Get::AllowUnauthenticated ", "Acquire::AllowInsecureRepositories ", "Acquire::AllowDowngradeToInsecureRepositories "].iter().any(|k| l.starts_with(k)))
        .filter(|l| l.contains("\"true\"") || l.contains("\"1\"") || l.contains("\"yes\""))
        .map(|l| format!("apt-config: {}", l.trim_end_matches(';')))
        .collect();
    for (file, text) in sources {
        for l in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            let low = l.to_lowercase();
            let one_line = low.starts_with("deb") && (low.contains("trusted=yes") || low.contains("allow-insecure=yes"));
            let deb822 = (low.starts_with("trusted:") || low.starts_with("allow-insecure:")) && low.ends_with("yes");
            if one_line || deb822 {
                bad.push(format!("{file}: {}", crate::util::sanitize(l)));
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
            let conf = ctx.file("/etc/dnf/dnf.conf").or_else(|| ctx.file("/etc/yum.conf")).unwrap_or_default();
            (dnf_unsigned(&conf, &files("/etc/yum.repos.d", ".repo")), Vec::new())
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

// ------------------------------------------------------------------------------- SSH keys

/// An authorized_keys line's options that limit what the key can do: restrict, or a forced
/// command.
fn limited(line: &str) -> bool {
    let opts = if line.starts_with("ssh-") || line.starts_with("ecdsa-") || line.starts_with("sk-") { "" } else { line.split_whitespace().next().unwrap_or("") };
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
/// the deprecated authorized_keys2; keys setting environment=; an AuthorizedKeysCommand that
/// isn't root's alone.
pub fn ssh_keys_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.have("sshd") && !ctx.exists("/etc/ssh/sshd_config") {
        return Finding::na("no OpenSSH server");
    }
    let t = if ctx.have("sshd") { ctx.cmd(&["sshd", "-T"]).out } else { String::new() };
    let opt = |k: &str| t.lines().find_map(|l| l.strip_prefix(&format!("{k} "))).map(str::to_string);
    let akf = opt("authorizedkeysfile").unwrap_or_else(|| ".ssh/authorized_keys .ssh/authorized_keys2".into());
    let uid_min: u32 = ctx.file("/etc/login.defs").unwrap_or_default().lines().find_map(|l| l.trim().strip_prefix("UID_MIN")).and_then(|v| v.trim().parse().ok()).unwrap_or(1000);
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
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
        }
    }
    if let Some(cmd) = opt("authorizedkeyscommand").filter(|c| c != "none") {
        let prog = cmd.split_whitespace().next().unwrap_or("").to_string();
        if let Err(e) = root_safe(ctx, &prog) {
            bad.push(format!("AuthorizedKeysCommand {prog}: {e}"));
        }
    }
    verdict(bad, warn, "SSH keys let someone in where nobody should log in", "SSH key files worth a look", "no keys on system or no-login accounts; key files as expected")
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
    if paths.is_empty() {
        return Finding::pass("no PATH set for root outside the shell's defaults");
    }
    verdict(bad, Vec::new(), "root's PATH has a directory others can write, or the current directory", "", &format!("{} PATH setting(s) for root, every directory root's own", paths.len()))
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
    verdict(bad, warn, "files that trust hosts or run programs without a password", "credential files", "no .rhosts, .shosts, hosts.equiv or piped .forward")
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

#[cfg(test)]
mod tests {
    use super::*;

    /// dnf: [main] and repositories, enabled or not.
    #[test]
    fn dnf_signatures() {
        let conf = "[main]\ngpgcheck=False\ninstallonly_limit=3\n";
        let repos = vec![("/etc/yum.repos.d/x.repo".to_string(), "[good]\nbaseurl=x\ngpgcheck=1\n[bad]\nenabled=1\ngpgcheck=0\n[off]\nenabled=0\ngpgcheck=0\n".to_string())];
        assert_eq!(dnf_unsigned(conf, &repos), vec!["/etc/dnf/dnf.conf: gpgcheck=False", "/etc/yum.repos.d/x.repo [bad]: gpgcheck=0"]);
        assert!(dnf_unsigned("[main]\ngpgcheck=1\n", &[]).is_empty());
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
        assert!(p.items[0].contains("an empty entry"));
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
