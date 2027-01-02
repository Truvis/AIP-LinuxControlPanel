// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What the dynamic linker is told to load besides a program's own libraries, and what it
//! actually loaded (ATT&CK T1574.006, Dynamic Linker Hijacking).
//!
//! | Source | Read by | Reference |
//! |---|---|---|
//! | /etc/ld.so.preload | glibc's ld.so, for every program including setuid ones; names are separated by whitespace or `:`, and `#` starts a comment | ld.so(8); glibc elf/rtld.c |
//! | LD_PRELOAD, LD_AUDIT, LD_LIBRARY_PATH | ld.so, with restrictions in secure-execution mode (setuid and file-capability programs) | ld.so(8) |
//! | /etc/ld.so.conf and its includes | ldconfig, which builds the library search cache | ldconfig(8) |
//! | /etc/environment, pam_env.conf, ~/.pam_environment | pam_env at login | pam_env.conf(5) |
//! | shell startup files | login and interactive shells | bash(1), zsh(1), fish(1) |
//! | Environment=, EnvironmentFile= in units; DefaultEnvironment=, ManagerEnvironment= | systemd | systemd.exec(5), systemd-system.conf(5) |
//! | environment.d | the systemd user manager | environment.d(5) |
//! | ~/.ssh/environment | sshd, with PermitUserEnvironment only | sshd(8) |
//! | sudoers env_keep, setenv, SETENV | sudo | sudoers(5) |
//!
//! What is running comes from /proc: each process's initial environment (proc_pid_environ(5):
//! setenv() after the program started doesn't show) and its memory map (proc_pid_maps(5)).
//! Both need root for other users' processes.
//!
//! A preloaded library that hooks libc can hide itself from programs that read files and
//! directories through libc, this one included. So /etc/ld.so.preload, this program's own
//! memory map and the /proc listing are also read with direct system calls, which such a
//! library can't intercept, and any difference is reported. A kernel rootkit can hide from
//! both views; see [`crate::sys::modules`] for what can be checked there.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::fsys::Root;
use crate::util::sanitize;

/// The loader variables looked for: LD_PRELOAD and LD_AUDIT load libraries into a program,
/// LD_LIBRARY_PATH changes where libraries are searched for first.
pub const VARS: [&str; 3] = ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"];
/// glibc's system-wide preload list.
pub const PRELOAD_FILE: &str = "/etc/ld.so.preload";

/// How much a finding matters. The derived order follows the variants, so Alert sorts first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Points at something another user could have planted, or something is hiding: act on it.
    Alert,
    /// Worth a look; often legitimate (memory allocators, profilers, security agents).
    Review,
    /// For the inventory.
    Info,
}

impl Level {
    /// The label in the command-line output and the panel.
    pub fn label(self) -> &'static str {
        match self {
            Level::Alert => "alert",
            Level::Review => "review",
            Level::Info => "info",
        }
    }
}

/// One thing found. `kind` is a short fixed word for filtering; `place` says where (a file and
/// line, or processes), `what` is the setting or path, `note` explains it.
#[derive(Clone, Debug, Serialize)]
pub struct Hit {
    /// How much it matters.
    pub level: Level,
    /// A short fixed word: preload file, setting, process, mapping, hidden, search path, sudo...
    pub kind: &'static str,
    /// Where it was found.
    pub place: String,
    /// The setting, path or value found.
    pub what: String,
    /// Why it matters and what to do.
    pub note: String,
}

impl Hit {
    /// A finding. Every text field is sanitized: each can quote a file or a process's
    /// environment.
    pub fn new(level: Level, kind: &'static str, place: impl AsRef<str>, what: impl AsRef<str>, note: impl AsRef<str>) -> Hit {
        Hit { level, kind, place: sanitize(place.as_ref()), what: sanitize(what.as_ref()), note: sanitize(note.as_ref()) }
    }
}

/// Everything, worst first.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Scan {
    /// The findings, worst first.
    pub hits: Vec<Hit>,
    /// Processes looked at, and how many of them couldn't be read (not root).
    pub processes: usize,
    /// How many of those couldn't be read (another user's, without root).
    pub unreadable: usize,
}

// ------------------------------------------------------------------------------- parsing

/// Library names in /etc/ld.so.preload, the way glibc's ld.so reads them: `#` to the end of
/// the line is a comment, and names are separated by spaces, tabs, newlines or colons.
pub fn parse_preload(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.split([':', ' ', '\t']).filter(|w| !w.is_empty()).map(str::to_string).collect::<Vec<_>>())
        .collect()
}

/// The loader variable a line sets or mentions, matched as a whole word, so MY_LD_PRELOAD and
/// LD_PRELOAD_PATH don't count. The variables are case sensitive.
pub fn ld_var(line: &str) -> Option<&'static str> {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    VARS.into_iter().find(|v| line.match_indices(v).any(|(i, _)| !word(line[..i].chars().next_back()) && !word(line[i + v.len()..].chars().next())))
}

/// What follows the variable name in a line, for judging the paths in it.
fn value_after<'a>(line: &'a str, var: &str) -> &'a str {
    line.find(var).map(|i| &line[i + var.len()..]).unwrap_or("").trim_start_matches(['=', ' ', '\t', '"', '\''])
}

/// The paths in a setting's value: the words that start with / or contain .so, split at every
/// separator a shell, a unit file or sudoers might use.
fn paths_in(value: &str) -> Vec<String> {
    value.split([':', ' ', '\t', ';', '"', '\'', ',', '=']).map(str::trim).filter(|w| w.starts_with('/') || w.contains(".so")).map(str::to_string).collect()
}

/// Directories where any user, or the user at hand, can write: a library has no business
/// there.
const TEMP_DIRS: [&str; 5] = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/"];

/// Whether a path is inside one of them.
fn in_temp(p: &str) -> bool {
    TEMP_DIRS.iter().any(|d| p.starts_with(d))
}

/// What is wrong with a library or directory a setting points at, if anything. `system`: a
/// setting that applies to other users (or to root), so a file that isn't root's is a problem.
fn judge_path(root: &Root, p: &str, system: bool) -> Option<(Level, String)> {
    if p.contains('$') || !p.starts_with('/') {
        return None; // $LIB, $PLATFORM, $ORIGIN tokens; bare names are looked up in the trusted path
    }
    if in_temp(p) {
        return Some((Level::Alert, format!("{p} is in a temporary directory")));
    }
    let Some(m) = root.stat(p) else { return Some((Level::Review, format!("{p} doesn't exist"))) };
    if m.mode & 0o002 != 0 {
        return Some((Level::Alert, format!("{p} can be changed by any user")));
    }
    // A setting that reaches other users (or root) must point at root's files.
    if system && m.uid != 0 {
        return Some((Level::Alert, format!("{p} belongs to uid {}, not root", m.uid)));
    }
    // A world-writable parent lets anyone put another file in its place (the sticky bit isn't
    // taken into account).
    let parent = p.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/");
    if let Some(pm) = root.stat(parent)
        && pm.mode & 0o002 != 0
    {
        return Some((Level::Alert, format!("{parent} can be written by any user, so {p} can be replaced")));
    }
    None
}

/// The level for a loader variable whose value has these problems: LD_PRELOAD and LD_AUDIT
/// are worth a look anywhere, LD_LIBRARY_PATH is common and only shown, and a path another
/// user could have planted makes either an alert. A missing file changes nothing.
fn level_for(var: &str, problems: &[(Level, String)]) -> Level {
    if problems.iter().any(|(l, _)| *l == Level::Alert) {
        Level::Alert
    } else if var == "LD_LIBRARY_PATH" {
        Level::Info
    } else {
        Level::Review
    }
}

/// Every problem with the paths in a value.
fn problems(root: &Root, value: &str, system: bool) -> Vec<(Level, String)> {
    paths_in(value).iter().filter_map(|p| judge_path(root, p, system)).collect()
}

/// What is wrong with a value's paths, for a note: alerts first, three at most and how many more.
fn noted(found: &[(Level, String)]) -> String {
    let (alerts, others): (Vec<_>, Vec<_>) = found.iter().partition(|(l, _)| *l == Level::Alert);
    let mut n: String = alerts.iter().chain(&others).take(3).map(|(_, w)| format!("{w}. ")).collect();
    if found.len() > 3 {
        n.push_str(&format!("(and {} more) ", found.len() - 3));
    }
    n
}

// ------------------------------------------------------------------------------- /etc/ld.so.preload

/// The explanation that goes with every library found in /etc/ld.so.preload.
const PRELOAD_NOTE: &str = "glibc's ld.so loads these into every dynamically linked program, setuid ones included. Legitimate uses are rare (some security agents and memory allocators); TeamTNT, Rocke, Hildegard and HiddenWasp used this file to hide processes and files (ATT&CK T1574.006). musl ignores the file.";

/// /etc/ld.so.preload, read through libc and with direct system calls.
pub fn preload_file(root: &Root) -> Vec<Hit> {
    let mut v = Vec::new();
    let via_libc = root.read(PRELOAD_FILE).ok();
    let via_kernel = raw::read_file(&root.p(PRELOAD_FILE));
    // A libc hook that hides the file's lines (or the whole file) makes the two reads differ.
    if via_libc != via_kernel {
        let n = |b: &Option<Vec<u8>>| b.as_ref().map_or("no file".to_string(), |b| format!("{} bytes", b.len()));
        v.push(Hit::new(
            Level::Alert,
            "hidden",
            PRELOAD_FILE,
            format!("through libc: {}; through the kernel: {}", n(&via_libc), n(&via_kernel)),
            "Reading the file through libc gives a different answer than asking the kernel directly. A preloaded library is hooking file reads in this program to hide itself: a userland rootkit.",
        ));
    }
    // The kernel's copy is the one to trust.
    let text = String::from_utf8_lossy(via_kernel.as_deref().or(via_libc.as_deref()).unwrap_or_default()).into_owned();
    for lib in parse_preload(&text) {
        // any entry is an alert: the file is that rare and that powerful
        let why = judge_path(root, &lib, true).map(|(_, w)| format!("{w}. ")).unwrap_or_default();
        v.push(Hit::new(Level::Alert, "preload file", PRELOAD_FILE, &lib, format!("{why}{PRELOAD_NOTE}")));
    }
    if let Some(m) = root.stat(PRELOAD_FILE)
        // Not root's, or writable by group or others.
        && (m.uid != 0 || m.mode & 0o022 != 0)
    {
        v.push(Hit::new(Level::Alert, "preload file", PRELOAD_FILE, format!("owner uid {}, mode {:04o}", m.uid, m.mode), "Anyone who can write this file runs code in every program on the system, root's included."));
    }
    v
}

/// Turn /etc/ld.so.preload off by renaming it, which rollback renames back.
pub fn off_plan(root: &Root) -> Result<crate::engine::Plan, String> {
    use crate::engine::{Plan, Step};
    if !root.exists(PRELOAD_FILE) {
        return Err(format!("{PRELOAD_FILE} doesn't exist"));
    }
    let off = format!("{PRELOAD_FILE}.ctrlpanel-off");
    if root.exists(&off) {
        return Err(format!("{off} already exists; move it aside first"));
    }
    Ok(Plan::new(format!("Turn off {PRELOAD_FILE}"), "kernel")
        .step(Step::Rename { from: PRELOAD_FILE.into(), to: off })
        .note("programs started from now on no longer load these libraries; running programs keep them until they restart")
        .note("a library that hides itself stays in programs that are already running: reboot afterwards to be sure"))
}

// ------------------------------------------------------------------------------- settings in files

/// System-wide files that set environment variables, each with who reads it.
const SYSTEM_FILES: [(&str, &str); 18] = [
    ("/etc/environment", "pam_env sets this at every login, and the systemd user manager reads it too"),
    ("/etc/security/pam_env.conf", "pam_env sets this at every login"),
    ("/etc/profile", "login shells (sh, bash) set this for everything started from them"),
    ("/etc/bash.bashrc", "interactive bash shells set this"),
    ("/etc/bashrc", "interactive bash shells set this"),
    ("/etc/zshenv", "every zsh sets this, scripts included"),
    ("/etc/zprofile", "zsh login shells set this"),
    ("/etc/zshrc", "interactive zsh shells set this"),
    ("/etc/zlogin", "zsh login shells set this"),
    ("/etc/zsh/zshenv", "every zsh sets this, scripts included"),
    ("/etc/zsh/zprofile", "zsh login shells set this"),
    ("/etc/zsh/zshrc", "interactive zsh shells set this"),
    ("/etc/zsh/zlogin", "zsh login shells set this"),
    ("/etc/fish/config.fish", "every fish shell sets this"),
    ("/etc/csh.cshrc", "every csh and tcsh sets this"),
    ("/etc/csh.login", "csh and tcsh login shells set this"),
    ("/etc/systemd/system.conf", "systemd passes DefaultEnvironment= to every service and uses ManagerEnvironment= itself"),
    ("/etc/systemd/user.conf", "the systemd user manager passes DefaultEnvironment= to every user service"),
];

/// System-wide directories of such files.
const SYSTEM_DIRS: [(&str, &str); 11] = [
    ("/etc/profile.d", "login shells source these"),
    ("/etc/fish/conf.d", "every fish shell sources these"),
    ("/etc/environment.d", "the systemd user manager passes these to every user service"),
    ("/run/environment.d", "the systemd user manager passes these to every user service"),
    ("/usr/local/lib/environment.d", "the systemd user manager passes these to every user service"),
    ("/usr/lib/environment.d", "the systemd user manager passes these to every user service"),
    ("/etc/systemd/system.conf.d", "systemd passes DefaultEnvironment= to every service"),
    ("/run/systemd/system.conf.d", "systemd passes DefaultEnvironment= to every service"),
    ("/usr/lib/systemd/system.conf.d", "systemd passes DefaultEnvironment= to every service"),
    ("/etc/systemd/user.conf.d", "the systemd user manager passes DefaultEnvironment= to every user service"),
    ("/usr/lib/systemd/user.conf.d", "the systemd user manager passes DefaultEnvironment= to every user service"),
];

/// systemd unit directories, system and user: unit files and their .d drop-ins.
pub const UNIT_DIRS: [&str; 8] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
];

/// Per-user files that set environment variables, relative to the home directory.
const HOME_FILES: [(&str, &str); 11] = [
    (".profile", "this user's login shells set this"),
    (".bash_profile", "this user's bash login shells set this"),
    (".bash_login", "this user's bash login shells set this"),
    (".bashrc", "this user's interactive bash shells set this"),
    (".zshenv", "every zsh this user runs sets this"),
    (".zprofile", "this user's zsh login shells set this"),
    (".zshrc", "this user's interactive zsh shells set this"),
    (".zlogin", "this user's zsh login shells set this"),
    (".config/fish/config.fish", "every fish shell this user runs sets this"),
    (".pam_environment", "pam_env reads this only when it is configured with user_readenv=1"),
    (".ssh/environment", "sshd sets this for this user's SSH sessions only with PermitUserEnvironment yes"),
];

/// Per-user directories of such files.
const HOME_DIRS: [(&str, &str); 3] = [
    (".config/fish/conf.d", "every fish shell this user runs sources these"),
    (".config/environment.d", "this user's systemd user manager passes these to their services"),
    (".config/systemd/user", "this user's systemd user manager starts these"),
];

/// Same directory reached two ways (merged /usr: /lib is a link to /usr/lib).
fn canonical(root: &Root, dir: &str) -> Option<std::path::PathBuf> {
    std::fs::canonicalize(root.p(dir)).ok()
}

/// Every line of `text` that mentions a loader variable, as hits. Returns the files a unit
/// names in EnvironmentFile= so their contents can be checked too.
fn scan_text(root: &Root, hits: &mut Vec<Hit>, path: &str, text: &str, system: bool, note: &str) -> Vec<String> {
    let mut env_files = Vec::new();
    let mut joined = String::new();
    for (i, raw) in text.lines().enumerate() {
        // neither a shell nor systemd continues a comment line
        if raw.trim_start().starts_with('#') {
            continue;
        }
        // systemd and shells continue a line ending in a backslash
        if let Some(head) = raw.strip_suffix('\\') {
            joined.push_str(head);
            joined.push(' ');
            continue;
        }
        joined.push_str(raw);
        let line = std::mem::take(&mut joined);
        let t = line.trim();
        if t.starts_with(';') || t.is_empty() {
            continue;
        }
        // EnvironmentFile=-/path: the - means a missing file is fine (systemd.exec(5)); only absolute
        // paths are followed.
        if let Some(files) = t.strip_prefix("EnvironmentFile=") {
            env_files.extend(files.split_whitespace().map(|f| f.trim_start_matches('-').to_string()).filter(|f| f.starts_with('/')));
        }
        if let Some(var) = ld_var(t) {
            let found = problems(root, value_after(t, var), system);
            hits.push(Hit::new(level_for(var, &found), "setting", format!("{path}:{}", i + 1), t, noted(&found) + note));
        }
    }
    env_files
}

/// The largest file of a user's that is looked through; a start file has a few KB.
const THEIRS_LARGEST: u64 = 4 << 20;

/// `scan_text` on a file, if it can be read.
fn scan_file(root: &Root, hits: &mut Vec<Hit>, path: &str, system: bool, note: &str) -> Vec<String> {
    if let Some(m) = root.stat(path).filter(|m| !system && !m.is_dir && m.len > THEIRS_LARGEST) {
        hits.push(Hit::new(Level::Review, "setting", path, format!("{} MB large, and not looked through", m.len >> 20), "Nobody's start file is this large: what it sets isn't known."));
        return vec![];
    }
    match root.read_string(path) {
        Some(text) => scan_text(root, hits, path, &text, system, note),
        None => vec![],
    }
}

/// Unit files and their drop-ins in one unit directory.
fn scan_units(root: &Root, hits: &mut Vec<Hit>, dir: &str, system: bool, env_files: &mut Vec<String>) {
    for n in root.list(dir) {
        let p = format!("{dir}/{n}");
        let Some(m) = root.stat(&p) else { continue };
        if m.is_dir {
            if n.ends_with(".d") {
                for f in root.list(&p).into_iter().filter(|f| f.ends_with(".conf")) {
                    env_files.extend(scan_file(root, hits, &format!("{p}/{f}"), system, "systemd sets this for the service's processes"));
                }
            }
        // Anything over 1 MiB isn't a unit file: skip it.
        } else if m.len < 1 << 20 {
            env_files.extend(scan_file(root, hits, &p, system, "systemd sets this for the service's processes"));
        }
    }
}

/// Home directories worth looking in: root's, everything under /home, and the homes of
/// regular accounts that live elsewhere.
pub fn homes(root: &Root) -> Vec<String> {
    let mut v: BTreeSet<String> = BTreeSet::new();
    v.insert("/root".into());
    for n in root.list("/home") {
        v.insert(format!("/home/{n}"));
    }
    for l in root.read_string("/etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        // Regular accounts: uids 1000 to 65533 (65534 is nobody), with a real home directory.
        if f.len() > 5 && f[2].parse::<u32>().is_ok_and(|u| (1000..65534).contains(&u)) && f[5].starts_with('/') && f[5] != "/" {
            v.insert(f[5].to_string());
        }
    }
    v.into_iter().filter(|h| root.stat(h).is_some_and(|m| m.is_dir)).collect()
}

/// Loader variables set in configuration: login and shell files, systemd units and manager
/// settings, environment.d, users' dotfiles, sudoers. `manager_env` is the output of
/// `systemctl show-environment` (what systemd passes to services right now, including
/// variables set with `systemctl set-environment`, which are in no file).
pub fn settings(root: &Root, manager_env: Option<&str>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut env_files = Vec::new();
    // system = true for everything outside users' homes: those settings reach other users.
    for (p, note) in SYSTEM_FILES {
        env_files.extend(scan_file(root, &mut hits, p, true, note));
    }
    for (d, note) in SYSTEM_DIRS {
        for n in root.list(d).into_iter().filter(|n| !n.starts_with('.')) {
            scan_file(root, &mut hits, &format!("{d}/{n}"), true, note);
        }
    }
    // /lib/systemd/system and /usr/lib/systemd/system are one directory on a merged /usr: read it
    // once.
    let mut seen = Vec::new();
    for d in UNIT_DIRS {
        let Some(c) = canonical(root, d) else { continue };
        if seen.contains(&c) {
            continue;
        }
        seen.push(c);
        scan_units(root, &mut hits, d, true, &mut env_files);
    }
    // A user's own files reach only that user, except root's, which count as system-wide.
    for h in homes(root) {
        for (f, note) in HOME_FILES {
            scan_file(root, &mut hits, &format!("{h}/{f}"), h == "/root", note);
        }
        for (d, note) in HOME_DIRS {
            let dir = format!("{h}/{d}");
            if d.ends_with("systemd/user") {
                scan_units(root, &mut hits, &dir, h == "/root", &mut env_files);
            } else {
                for n in root.list(&dir).into_iter().filter(|n| !n.starts_with('.')) {
                    scan_file(root, &mut hits, &format!("{dir}/{n}"), h == "/root", note);
                }
            }
        }
    }
    env_files.sort();
    env_files.dedup();
    for f in env_files {
        scan_file(root, &mut hits, &f, true, "a systemd unit reads this file with EnvironmentFile= and sets it for the service's processes");
    }
    if let Some(env) = manager_env {
        for l in env.lines() {
            if let Some(var) = ld_var(l)
                && l.starts_with(var)
            {
                let found = problems(root, value_after(l, var), true);
                hits.push(Hit::new(
                    // At least Review (min, as Alert sorts lowest): this reaches every service.
                    level_for(var, &found).min(Level::Review),
                    "setting",
                    "systemd manager environment",
                    l,
                    "systemd passes this to every service it starts from now on. It comes from DefaultEnvironment= or from `systemctl set-environment`, which leaves nothing in any file and lasts until reboot.",
                ));
            }
        }
    }
    hits.extend(sudo(root));
    hits
}

/// sudoers settings that let a caller's LD_PRELOAD reach the command sudo runs. sudo removes
/// LD_* by default (env_reset, and its built-in env_delete list); `env_keep` naming them
/// keeps them, and `setenv` or a SETENV: tag let the caller set any variable (sudoers(5)).
pub fn sudo(root: &Root) -> Vec<Hit> {
    let mut v = Vec::new();
    for l in crate::security::sudoers::Sudoers::of_root(root).unwrap_or_default().lines {
        let (place, t) = (l.place(), l.text.as_str());
        // Defaults lines count global or with a qualifier (Defaults:user, Defaults>runas,
        // Defaults!command, Defaults@host).
        match l.defaults() {
            Some((_, o)) if o.iter().any(|o| crate::security::sudoers::keeps_loader(o).is_some()) => {
                v.push(Hit::new(Level::Alert, "sudo", &place, t, "sudo keeps the caller's loader variables for the command it runs: anyone allowed to run any command through sudo can run their own code as the target user, usually root."));
            }
            Some((_, o)) if o.iter().any(|o| o == "setenv") => {
                v.push(Hit::new(Level::Alert, "sudo", &place, t, "With setenv, sudo users may set any variable, LD_PRELOAD included, for the commands they run: that is code execution as the target user."));
            }
            None if l.tag("SETENV") => {
                v.push(Hit::new(Level::Review, "sudo", &place, t, "SETENV lets these users set any variable, LD_PRELOAD included, for these commands. Harmless when they may run any command anyway; a way to root when the rule allows only certain commands."));
            }
            _ => {}
        }
    }
    v
}

// ------------------------------------------------------------------------------- library search path

/// Directories from /etc/ld.so.conf and the files it includes, with the file each came from.
pub fn search_dirs(root: &Root) -> Vec<(String, String)> {
    fn walk(root: &Root, file: &str, depth: u32, out: &mut Vec<(String, String)>, files: &mut Vec<String>) {
        // Stop include loops and runaway nesting.
        if depth > 5 || files.iter().any(|f| f == file) {
            return;
        }
        files.push(file.to_string());
        let Some(text) = root.read_string(file) else { return };
        let base = file.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
        for l in text.lines() {
            let l = l.split('#').next().unwrap_or("").trim();
            // include PATTERN...: relative to the including file's directory, with the matches read in
            // sorted order, as ldconfig does.
            if let Some(pat) = l.strip_prefix("include").filter(|r| r.starts_with([' ', '\t'])) {
                for pat in pat.split_whitespace() {
                    let pat = if pat.starts_with('/') { pat.to_string() } else { format!("{base}/{pat}") };
                    let (dir, glob) = pat.rsplit_once('/').unwrap_or(("/", pat.as_str()));
                    let mut names: Vec<String> = root.list(dir).into_iter().filter(|n| crate::security::glob_match(glob, n)).collect();
                    names.sort();
                    for n in names {
                        walk(root, &format!("{dir}/{n}"), depth + 1, out, files);
                    }
                }
            // hwcap lines (old glibc) name hardware capabilities, not directories.
            } else if l.starts_with("hwcap") || l.is_empty() {
                continue;
            } else {
                // One or more directories per line; an old =TYPE suffix (dir=libc5) is dropped.
                for d in l.split([' ', '\t', ',', ':']).filter(|d| !d.is_empty()) {
                    let d = d.split('=').next().unwrap_or(d);
                    out.push((d.trim_end_matches('/').to_string(), file.to_string()));
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(root, "/etc/ld.so.conf", 0, &mut out, &mut Vec::new());
    out
}

/// The search path, with anything another user could plant a library in.
pub fn search_path(root: &Root) -> Vec<Hit> {
    let mut v = Vec::new();
    let mut files = BTreeSet::new();
    for (dir, file) in search_dirs(root) {
        files.insert(file.clone());
        match judge_path(root, &dir, true) {
            Some((l, why)) if l == Level::Alert => v.push(Hit::new(l, "search path", &file, &dir, format!("{why}. ldconfig puts libraries from here in the cache every program searches, so whoever can write here can replace a library that root's programs load."))),
            Some((_, why)) => v.push(Hit::new(Level::Info, "search path", &file, &dir, format!("{why}; listed in the library search path"))),
            None => v.push(Hit::new(Level::Info, "search path", &file, &dir, "a library search directory (ldconfig adds it to the cache after the trusted /lib and /usr/lib)")),
        }
    }
    for f in files {
        if let Some(m) = root.stat(&f)
            && (m.uid != 0 || m.mode & 0o022 != 0)
        {
            v.push(Hit::new(Level::Alert, "search path", &f, format!("owner uid {}, mode {:04o}", m.uid, m.mode), "Whoever can write this file decides where every program looks for libraries."));
        }
    }
    v
}

// ------------------------------------------------------------------------------- running processes

/// AT_SECURE from /proc/PID/auxv: the kernel started the program in secure-execution mode.
pub(crate) fn secure_exec(auxv: &[u8]) -> bool {
    // auxv is (type, value) pairs of native words; AT_SECURE is type 23 (getauxval(3)).
    const AT_SECURE: u64 = 23;
    let w = std::mem::size_of::<usize>();
    auxv.chunks_exact(2 * w).any(|p| {
        let n = |b: &[u8]| if w == 8 { u64::from_ne_bytes(b.try_into().unwrap_or([0; 8])) } else { u32::from_ne_bytes(b[..4].try_into().unwrap_or([0; 4])) as u64 };
        n(&p[..w]) == AT_SECURE && n(&p[w..]) != 0
    })
}

/// (permissions, path) of one /proc/PID/maps line. The path may contain spaces.
pub(crate) fn map_line(l: &str) -> (&str, &str) {
    let mut rest = l;
    let mut perms = "";
    // Five fields (address, permissions, offset, device, inode) come before the path.
    for i in 0..5 {
        rest = rest.trim_start();
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if i == 1 {
            perms = &rest[..end];
        }
        rest = &rest[end..];
    }
    (perms, rest.trim())
}

/// Whether a library named in a preload list shows in a memory map. The map has the real file,
/// so a name that is a symlink (libz.so.1 -> libz.so.1.3) is resolved first; a bare name is
/// matched by file name.
fn mapped(root: &Root, lib: &str, maps: &[&str]) -> Option<String> {
    let real = if lib.starts_with('/') {
        std::fs::canonicalize(root.p(lib)).ok().and_then(|p| p.strip_prefix(&root.0).ok().map(|r| format!("/{}", r.display())))
    } else {
        None
    };
    let base = lib.rsplit('/').next().unwrap_or(lib);
    maps.iter()
        .map(|m| m.trim_end_matches(" (deleted)"))
        .find(|m| real.as_deref() == Some(*m) || *m == lib || m.ends_with(&format!("/{base}")))
        .map(str::to_string)
}

/// The mount point holding `path` when that mount is noexec, from a mountinfo (proc_pid_mountinfo(5):
/// the mount point is field 5, its own options field 6, octal escapes such as \040 for a space).
/// The longest mount point that contains the path wins.
fn noexec_mount(mountinfo: &str, path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let unescape = |s: &str| s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
    mountinfo
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            Some((unescape(f.get(4)?), f.get(5)?.split(',').any(|o| o == "noexec")))
        })
        .filter(|(m, _)| m == "/" || path == m || path.starts_with(&format!("{m}/")))
        .max_by_key(|(m, _)| m.len())
        .filter(|(_, noexec)| *noexec)
        .map(|(m, _)| m)
}

/// Who a process is, for the messages.
struct ProcInfo {
    /// Its process id.
    pid: u32,
    /// Its command name.
    comm: String,
    /// The uid it runs as.
    uid: u32,
}

/// "comm (pid, uid N)".
fn label(p: &ProcInfo) -> String {
    format!("{} ({}, uid {})", p.comm, p.pid, p.uid)
}

/// Executable mappings worth a look in one process. `stale` counts libraries an update
/// replaced on disk while the process kept the old copy.
fn odd_mappings(root: &Root, maps: &str, stale: &mut bool) -> Vec<(Level, String, String)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for l in maps.lines() {
        let (perms, path) = map_line(l);
        if !perms.contains('x') || path.is_empty() || path.starts_with('[') || !seen.insert(path.to_string()) {
            continue;
        }
        let (file, deleted) = match path.strip_suffix(" (deleted)") {
            Some(f) => (f, true),
            None => (path, false),
        };
        if let Some(name) = file.strip_prefix("/memfd:") {
            if name.starts_with("doublemapper") {
                continue; // the .NET runtime maps its JIT code twice through a memfd (W^X)
            }
            out.push((Level::Review, path.to_string(), "runs code from an anonymous in-memory file (memfd_create). JIT compilers do this; so does fileless malware.".to_string()));
        } else if in_temp(file) {
            out.push((Level::Alert, path.to_string(), "runs code from a temporary directory".to_string()));
        // Deleted while a file of that name exists again: an update replaced the library and the
        // process keeps the old copy, which is normal until it restarts.
        } else if deleted {
            if root.exists(file) {
                *stale = true;
            } else {
                out.push((Level::Review, path.to_string(), "runs code from a file that was deleted after it was loaded".to_string()));
            }
        }
    }
    out
}

/// The environment and memory map of every process.
pub fn processes(root: &Root) -> Scan {
    let mut scan = Scan::default();
    // (variable, value) -> processes, and whether each one has the libraries mapped
    let mut groups: BTreeMap<(String, String), Vec<(ProcInfo, String)>> = BTreeMap::new();
    let mut stale = Vec::new();
    for name in root.list("/proc") {
        let Ok(pid) = name.parse::<u32>() else { continue };
        let base = format!("/proc/{pid}");
        let status = root.read_string(&format!("{base}/status")).unwrap_or_default();
        // The effective uid, the second number on the Uid: line: what the process runs as.
        let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().nth(1)?.parse().ok()).unwrap_or(u32::MAX);
        let comm = root.read_string(&format!("{base}/comm")).unwrap_or_default().trim().to_string();
        let info = || ProcInfo { pid, comm: comm.clone(), uid };
        scan.processes += 1;
        // No environment: another user's process (without root), or one that just exited, in which
        // case /proc/PID is gone too and it isn't counted.
        let Ok(env) = root.read(&format!("{base}/environ")) else {
            if root.exists(&base) {
                scan.unreadable += 1;
            }
            continue;
        };
        let maps = root.read_string(&format!("{base}/maps")).unwrap_or_default();
        let secure = secure_exec(&root.read(&format!("{base}/auxv")).unwrap_or_default());
        for kv in env.split(|&b| b == 0) {
            let kv = String::from_utf8_lossy(kv);
            let Some((k, val)) = kv.split_once('=') else { continue };
            if !VARS.contains(&k) || val.is_empty() {
                continue;
            }
            // Was it actually loaded? LD_LIBRARY_PATH leaves no trace in the map. A preload or audit
            // library should appear there; a program in secure-execution mode (setuid, file
            // capabilities) ignores these variables, apart from a narrow exception (ld.so(8)).
            let state = if k == "LD_LIBRARY_PATH" {
                if secure { "ignored: secure-execution mode".to_string() } else { String::new() }
            } else {
                let libs: Vec<&str> = val.split([':', ' ']).filter(|s| !s.is_empty()).collect();
                // Loaded means its code is mapped executable. ld.so maps a library's first segment
                // read-only before the code; where the mount is noexec (Docker's /dev/shm) it then
                // fails ("cannot be preloaded (failed to map segment from shared object):
                // ignored") and leaves only that read-only mapping behind.
                let lines: Vec<(&str, &str)> = maps.lines().map(map_line).filter(|(_, p)| p.starts_with('/')).collect();
                let code: Vec<&str> = lines.iter().filter(|(perms, _)| perms.contains('x')).map(|(_, p)| *p).collect();
                let any: Vec<&str> = lines.iter().map(|(_, p)| *p).collect();
                let n = libs.iter().filter(|l| mapped(root, l, &code).is_some()).count();
                let refused = libs.iter().filter(|l| mapped(root, l, &code).is_none() && mapped(root, l, &any).is_some()).count();
                // glibc 2.43 (Fedora 44) unmaps what it mapped when the code can't be: then only the
                // mount says why
                let unloaded: Vec<&str> = libs.iter().copied().filter(|l| mapped(root, l, &code).is_none()).collect();
                let mounts = root.read_string(&format!("{base}/mountinfo")).unwrap_or_default();
                let noexec = unloaded.iter().find_map(|l| noexec_mount(&mounts, l).map(|m| (*l, m)));
                let missing = unloaded.iter().find(|l| l.starts_with('/') && !root.exists(l));
                match (n, secure) {
                    (n, _) if n == libs.len() => "loaded".to_string(),
                    (0, _) if refused > 0 => "not loaded: ld.so mapped the file but couldn't map its code (a noexec mount refuses it)".to_string(),
                    (0, true) => "not loaded: secure-execution mode (setuid or file capabilities) ignores it".to_string(),
                    (0, false) if noexec.is_some() => {
                        let (l, m) = noexec.unwrap_or_default();
                        format!("not loaded: {l} is on {m}, mounted noexec, where ld.so can't map its code")
                    }
                    (0, false) if missing.is_some() => format!("not loaded: {} doesn't exist", missing.copied().unwrap_or_default()),
                    (0, false) => "not loaded (the program isn't dynamically linked, or ld.so refused the file)".to_string(),
                    (n, _) => format!("{n} of {} loaded", libs.len()),
                }
            };
            groups.entry((k.to_string(), val.to_string())).or_default().push((info(), state));
        }
        let mut st = false;
        for (level, path, why) in odd_mappings(root, &maps, &mut st) {
            scan.hits.push(Hit::new(level, "mapping", label(&info()), &path, why));
        }
        if st {
            stale.push(info());
        }
    }
    // One finding per (variable, value), naming up to four of the processes that have it.
    for ((var, value), procs) in groups {
        // Judged as system-wide when any of them runs as root.
        let system = procs.iter().any(|(p, _)| p.uid == 0);
        let found = problems(root, &value, system);
        let mut names: Vec<String> = procs.iter().take(4).map(|(p, _)| label(p)).collect();
        if procs.len() > 4 {
            names.push(format!("and {} more", procs.len() - 4));
        }
        let mut states: Vec<&str> = procs.iter().map(|(_, s)| s.as_str()).filter(|s| !s.is_empty()).collect();
        states.sort();
        states.dedup();
        let mut note = noted(&found);
        if !states.is_empty() {
            note.push_str(&format!("{}. ", states.join("; ")));
        }
        note.push_str(if var == "LD_LIBRARY_PATH" {
            "Searched before the system library directories."
        } else {
            "The process was started with this in its environment (proc_pid_environ(5) shows the environment at start)."
        });
        let place = format!("{} process{}: {}", procs.len(), if procs.len() == 1 { "" } else { "es" }, names.join(", "));
        scan.hits.push(Hit::new(level_for(&var, &found), "process", place, format!("{var}={value}"), note));
    }
    if !stale.is_empty() {
        let names: Vec<String> = stale.iter().take(6).map(label).collect();
        scan.hits.push(Hit::new(
            Level::Info,
            "mapping",
            format!("{} processes", stale.len()),
            names.join(", "),
            "These still run code from libraries an update has since replaced on disk; restart them to load the new versions.",
        ));
    }
    scan
}

// ------------------------------------------------------------------------------- cross-views

/// PIDs in the kernel's /proc listing that libc's listing left out. A process created between
/// the reads could look hidden, so libc is asked three times around the kernel listing and a
/// PID counts only if it is still there and still missing.
pub fn hidden_pids(libc: &[BTreeSet<u32>], kernel: &BTreeSet<u32>, alive: impl Fn(u32) -> bool) -> Vec<u32> {
    kernel.iter().copied().filter(|p| libc.iter().all(|l| !l.contains(p)) && alive(*p)).collect()
}

/// The numeric names in a directory listing: the pids in /proc.
fn pids(names: impl IntoIterator<Item = String>) -> BTreeSet<u32> {
    names.into_iter().filter_map(|n| n.parse().ok()).collect()
}

/// This program's own view: is a preloaded library in it, and do libc and the kernel agree on
/// what is in /proc and in its own memory map.
pub fn self_check(root: &Root) -> Vec<Hit> {
    let mut v = Vec::new();
    let proc = root.p("/proc");
    // libc's listing before and after the kernel's, and once more (see hidden_pids).
    let l1 = pids(root.list("/proc"));
    let kernel = raw::list_dir(&proc).map(pids);
    let l2 = pids(root.list("/proc"));
    if let Some(kernel) = kernel {
        let l3 = pids(root.list("/proc"));
        for pid in hidden_pids(&[l1, l2, l3], &kernel, |p| raw::exists(&proc.join(p.to_string()))) {
            let comm = raw::read_file(&proc.join(format!("{pid}/comm"))).map(|b| String::from_utf8_lossy(&b).trim().to_string()).unwrap_or_default();
            v.push(Hit::new(Level::Alert, "hidden", format!("process {pid} {comm}"), "listed by the kernel, missing from libc's /proc listing", "Something in this program filters directory listings: a preloaded library hiding a process (libprocesshider and its relatives). Look at that process's executable and environment."));
        }
    }
    // This program's own memory map: only meaningful on the real system.
    if root.is_real() {
        let via_libc = std::fs::read("/proc/self/maps").ok();
        let via_kernel = raw::read_file(std::path::Path::new("/proc/self/maps"));
        let libs = |b: &Option<Vec<u8>>| -> BTreeSet<String> {
            String::from_utf8_lossy(b.as_deref().unwrap_or_default()).lines().map(|l| map_line(l).1.to_string()).filter(|p| p.starts_with('/')).collect()
        };
        let (a, b) = (libs(&via_libc), libs(&via_kernel));
        // In the kernel's copy, not in libc's: hidden.
        for p in b.difference(&a) {
            v.push(Hit::new(Level::Alert, "hidden", "this program", p, "Mapped in this program, but its memory map read through libc leaves it out: a library hiding itself."));
        }
        // The libraries preloaded into everything (the file, read directly) and into this process
        // (LD_PRELOAD): one of them in this program's map means its libc reads can't be trusted.
        let mut preloaded = parse_preload(&String::from_utf8_lossy(&raw::read_file(&root.p(PRELOAD_FILE)).unwrap_or_default()));
        preloaded.extend(std::env::var("LD_PRELOAD").unwrap_or_default().split([':', ' ']).filter(|s| !s.is_empty()).map(str::to_string));
        let paths: Vec<&str> = b.iter().map(String::as_str).collect();
        for lib in preloaded {
            if let Some(p) = mapped(root, &lib, &paths) {
                v.push(Hit::new(Level::Alert, "self", "this program", &p, format!("{lib} is preloaded into this program too, so what it shows through libc may be filtered. The direct reads here can't be; for a full picture, also look from a statically linked tool or from another machine.")));
            }
        }
    }
    v
}

/// Everything on this page, worst first.
pub fn scan(root: &Root, manager_env: Option<&str>) -> Scan {
    // The process scan first: its hits are moved into the combined list.
    let mut s = processes(root);
    let mut hits = self_check(root);
    hits.extend(preload_file(root));
    hits.extend(settings(root, manager_env));
    hits.extend(std::mem::take(&mut s.hits));
    hits.extend(search_path(root));
    hits.sort_by_key(|a| a.level);
    s.hits = hits;
    s
}

// ------------------------------------------------------------------------------- direct system calls

/// File and directory reads that go straight to the kernel. A library preloaded into this
/// program can replace libc's open(), read() and readdir(), but not these.
pub mod raw {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    /// A system call with up to four arguments, made directly; the result is the kernel's return
    /// value (a negative errno on failure). x86_64: the syscall instruction, with the number in
    /// rax and the arguments in rdi, rsi, rdx and r10.
    #[cfg(target_arch = "x86_64")]
    unsafe fn syscall4(n: libc::c_long, a: usize, b: usize, c: usize, d: usize) -> isize {
        let ret: isize;
        // SAFETY: the caller passes arguments that are valid for system call `n`; the kernel
        // clobbers rcx and r11 and may write to memory the arguments point at.
        unsafe {
            core::arch::asm!("syscall", inlateout("rax") n as isize => ret, in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, lateout("rcx") _, lateout("r11") _, options(nostack));
        }
        ret
    }

    /// The same on arm64: svc 0, with the number in x8 and the arguments in x0 to x3.
    #[cfg(target_arch = "aarch64")]
    unsafe fn syscall4(n: libc::c_long, a: usize, b: usize, c: usize, d: usize) -> isize {
        let ret: isize;
        // SAFETY: as above; on arm64 the number goes in x8 and the result comes back in x0.
        unsafe {
            core::arch::asm!("svc 0", in("x8") n, inlateout("x0") a as isize => ret, in("x1") b, in("x2") c, in("x3") d, options(nostack));
        }
        ret
    }

    /// Elsewhere, libc's syscall() wrapper, which a preloaded library could replace.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn syscall4(n: libc::c_long, a: usize, b: usize, c: usize, d: usize) -> isize {
        // SAFETY: as above. libc's syscall() wrapper is the fallback on other architectures.
        unsafe { libc::syscall(n, a, b, c, d) as isize }
    }

    /// openat(AT_FDCWD, path, flags | O_CLOEXEC); the descriptor, or None.
    fn open(path: &Path, flags: libc::c_int) -> Option<usize> {
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: a NUL-terminated path that outlives the call.
        let fd = unsafe { syscall4(libc::SYS_openat, libc::AT_FDCWD as isize as usize, c.as_ptr() as usize, (flags | libc::O_CLOEXEC) as usize, 0) };
        (fd >= 0).then_some(fd as usize)
    }

    /// close(2).
    fn close(fd: usize) {
        // SAFETY: closes a descriptor this module opened.
        unsafe { syscall4(libc::SYS_close, fd, 0, 0, 0) };
    }

    /// A whole file through read(2), up to 64 MiB; None if it can't be opened or read.
    pub fn read_file(path: &Path) -> Option<Vec<u8>> {
        let fd = open(path, libc::O_RDONLY)?;
        let (mut out, mut buf) = (Vec::new(), vec![0u8; 65536]);
        loop {
            // SAFETY: the buffer is valid for buf.len() bytes.
            let n = unsafe { syscall4(libc::SYS_read, fd, buf.as_mut_ptr() as usize, buf.len(), 0) };
            // Interrupted by a signal before anything was read: try again.
            if n == -(libc::EINTR as isize) {
                continue;
            }
            if n < 0 {
                close(fd);
                return None;
            }
            if n == 0 || out.len() > 64 << 20 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        close(fd);
        Some(out)
    }

    /// Entry names from getdents64, `.` and `..` included.
    pub fn list_dir(path: &Path) -> Option<Vec<String>> {
        let fd = open(path, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let (mut names, mut buf) = (Vec::new(), vec![0u8; 32768]);
        loop {
            // SAFETY: the buffer is valid for buf.len() bytes.
            let n = unsafe { syscall4(libc::SYS_getdents64, fd, buf.as_mut_ptr() as usize, buf.len(), 0) };
            if n < 0 {
                close(fd);
                return None;
            }
            if n == 0 {
                break;
            }
            // struct linux_dirent64: u64 d_ino, i64 d_off, u16 d_reclen, u8 d_type, char d_name[]
            // Each record is a 19-byte header and the name; d_reclen is the whole record, padded.
            let mut off = 0;
            while off + 19 <= n as usize {
                let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                if reclen < 19 || off + reclen > n as usize {
                    break;
                }
                let name = &buf[off + 19..off + reclen];
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                names.push(String::from_utf8_lossy(&name[..end]).into_owned());
                off += reclen;
            }
        }
        close(fd);
        Some(names)
    }

    /// Whether a path exists: opening it with O_PATH needs no permission on the file itself.
    pub fn exists(path: &Path) -> bool {
        open(path, libc::O_PATH).map(close).is_some()
    }
}

/// Every source against temporary trees, and the direct reads against the real /proc.
#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary root holding these files, unique to this test and process.
    fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-preload-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// Whether the tests run as root: files they create belong to whoever runs them.
    fn as_root() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// (level, what) of the hits of one kind.
    fn levels<'a>(hits: &'a [Hit], kind: &str) -> Vec<(Level, &'a str)> {
        hits.iter().filter(|h| h.kind == kind).map(|h| (h.level, h.what.as_str())).collect()
    }

    /// Comments and every separator ld.so accepts; a real-world entry is an alert, and a file of
    /// comments has no entries.
    #[test]
    fn preload_file_is_read_the_way_ld_so_reads_it() {
        // glibc elf/rtld.c: `#` comments, separators ": \t\n"
        assert_eq!(parse_preload("/a.so /b.so\n# /c.so\n/d.so:/e.so\t/f.so # /g.so\n"), ["/a.so", "/b.so", "/d.so", "/e.so", "/f.so"]);
        assert!(parse_preload("# only a comment\n\n").is_empty());
        // TeamTNT's libprocesshider build (AT&T Alien Labs): /usr/local/lib/systemhealt.so
        let root = tree("file", &[(PRELOAD_FILE, "/usr/local/lib/systemhealt.so\n"), ("/usr/local/lib/systemhealt.so", "")]);
        let hits = preload_file(&root);
        let found = levels(&hits, "preload file");
        // the test files are owned by whoever runs the tests, so a non-root run also says so
        assert!(found.iter().any(|(l, w)| *l == Level::Alert && *w == "/usr/local/lib/systemhealt.so"), "{hits:?}");
        assert!(!hits.iter().any(|h| h.kind == "hidden"), "libc and the kernel agree on a clean system: {hits:?}");
        let empty = tree("file-empty", &[(PRELOAD_FILE, "# nothing\n")]);
        assert!(preload_file(&empty).iter().all(|h| h.kind != "preload file" || h.what.starts_with("owner")));
    }

    /// Whole words only, in each shell's syntax and in unit files; case matters.
    #[test]
    fn loader_variables_match_whole_words_only() {
        for (l, want) in [
            ("export LD_PRELOAD=/x.so", Some("LD_PRELOAD")),
            ("set -gx LD_PRELOAD /x.so", Some("LD_PRELOAD")),
            ("setenv LD_AUDIT /x.so", Some("LD_AUDIT")),
            ("Environment=\"LD_PRELOAD=/usr/lib/libjemalloc.so.2\"", Some("LD_PRELOAD")),
            ("LD_LIBRARY_PATH DEFAULT=/opt/x/lib", Some("LD_LIBRARY_PATH")),
            ("MY_LD_PRELOAD=1", None),
            ("LD_PRELOAD_PATH=1", None),
            ("ld_preload=/x.so", None),
        ] {
            assert_eq!(ld_var(l), want, "{l}");
        }
    }

    /// A line that names very many libraries (anybody's ~/.profile, a process's environment) is
    /// judged whole, in time that grows with it, and its note names a few of them, the worst first.
    #[test]
    fn a_line_of_many_libraries() {
        let long = format!("export LD_PRELOAD={}/tmp/evil.so\n", (0..150_000).map(|i| format!("/no{i}:")).collect::<String>());
        let root = tree("many", &[("/root/.profile", &long)]);
        let from = crate::sys::conns::worked();
        let hits = settings(&root, None);
        let took = crate::sys::conns::worked() - from;
        assert!(took.as_secs() < 30, "{took:?}");
        assert!(hits.len() == 1 && hits[0].level == Level::Alert && hits[0].note.starts_with("/tmp/evil.so is in a temporary directory. ") && hits[0].note.contains("and 149998 more") && hits[0].note.len() < 1000, "{}", crate::util::ellipsize(&hits[0].note, 300));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A user's start file of any size (a hole costs nobody anything) isn't read into memory, and
    /// is said not to be.
    #[test]
    fn a_huge_start_file_is_not_read() {
        let root = tree("huge", &[("/home/u/.bashrc", "")]);
        std::fs::File::options().write(true).open(root.p("/home/u/.bashrc")).unwrap().set_len(200 << 20).unwrap();
        let hits = settings(&root, None);
        assert!(hits.len() == 1 && hits[0].level == Level::Review && hits[0].what.starts_with("200 MB large"), "{hits:?}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Each kind of settings file at its level; EnvironmentFile= targets followed; continued lines
    /// joined; sudo's skipped names and comments honoured; the manager environment read.
    #[test]
    fn settings_in_shells_units_and_sudoers() {
        let root = tree(
            "settings",
            &[
                ("/etc/profile.d/zz-hook.sh", "# set LD_PRELOAD here\nexport  LD_PRELOAD=/dev/shm/.x/libhook.so\n"),
                ("/etc/profile.d/after-comment.sh", "# a note \\\nexport LD_PRELOAD=/dev/shm/.x/libhook.so\n"),
                ("/etc/profile.d/cuda.sh", "export LD_LIBRARY_PATH=/opt/cuda/lib64:$LD_LIBRARY_PATH\n"),
                ("/etc/fish/conf.d/x.fish", "set -gx LD_AUDIT /tmp/a.so\n"),
                ("/etc/environment", "PATH=/usr/bin\nLANG=C\n"),
                ("/usr/lib/systemd/system/redis.service", "[Service]\nEnvironment=\"LD_PRELOAD=/usr/lib/libjemalloc.so.2\"\nExecStart=/usr/bin/redis-server\n"),
                ("/usr/lib/libjemalloc.so.2", ""),
                ("/etc/systemd/system/web.service.d/override.conf", "[Service]\nEnvironmentFile=-/etc/default/web\n"),
                ("/etc/default/web", "LD_PRELOAD=/var/tmp/w.so\n"),
                ("/etc/systemd/system/long.service", "[Service]\nExecStart=/usr/bin/env \\\n  LD_PRELOAD=/opt/x.so /usr/bin/true\n"),
                ("/etc/sudoers", "Defaults env_reset\nDefaults env_keep += \"LD_PRELOAD\"\n#includedir /etc/sudoers.d\n"),
                ("/etc/sudoers.d/ops", "ops ALL=(root) SETENV: /usr/bin/systemctl restart web\n"),
                ("/etc/sudoers.d/README.txt", "Defaults setenv\n"),
                ("/home/ann/.bashrc", "alias ll='ls -l'\nexport LD_PRELOAD=$HOME/.local/lib/x.so\n"),
                ("/etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\n"),
            ],
        );
        let hits = settings(&root, Some("LANG=C.UTF-8\nLD_PRELOAD=/run/user/0/x.so\nPATH=/usr/bin\n"));
        // files in a test tree belong to whoever runs the tests; as anyone but root, a
        // system-wide setting pointing at one of them is an alert for that reason alone
        let owned = if as_root() { Level::Review } else { Level::Alert };
        let at = |place: &str| hits.iter().find(|h| h.place.starts_with(place)).unwrap_or_else(|| panic!("nothing at {place}: {hits:#?}"));
        assert_eq!(at("/etc/profile.d/zz-hook.sh:2").level, Level::Alert, "temporary directory");
        assert_eq!(at("/etc/profile.d/after-comment.sh:2").level, Level::Alert, "a comment's backslash continues nothing");
        assert_eq!(at("/etc/profile.d/cuda.sh:1").level, Level::Info, "LD_LIBRARY_PATH is shown, not flagged");
        assert_eq!(at("/etc/fish/conf.d/x.fish:1").level, Level::Alert);
        assert_eq!(at("/usr/lib/systemd/system/redis.service:2").level, owned, "an allocator in a unit is worth a look, not an alarm");
        assert_eq!(at("/etc/default/web:1").level, Level::Alert, "EnvironmentFile= targets are read too");
        assert_eq!(at("/etc/systemd/system/long.service:3").what, "ExecStart=/usr/bin/env    LD_PRELOAD=/opt/x.so /usr/bin/true", "continued lines are joined");
        assert_eq!(at("/etc/sudoers:2").level, Level::Alert);
        assert_eq!(at("/etc/sudoers.d/ops:1").level, Level::Review);
        assert!(!hits.iter().any(|h| h.place.starts_with("/etc/sudoers.d/README.txt")), "sudo skips names with a dot");
        assert!(!hits.iter().any(|h| h.place.starts_with("/etc/profile.d/zz-hook.sh:1")), "comments are skipped");
        assert_eq!(at("/home/ann/.bashrc:2").level, Level::Review);
        assert_eq!(at("systemd manager environment").level, Level::Alert);
        assert!(!hits.iter().any(|h| h.place.starts_with("/etc/environment")));
    }

    /// Includes are followed in sorted order (*.conf only, by the glob), and a world-writable
    /// directory in the path is an alert.
    #[test]
    fn search_path_follows_includes_and_flags_writable_directories() {
        let root = tree(
            "ldconf",
            &[
                ("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n# comment\n"),
                ("/etc/ld.so.conf.d/libc.conf", "/usr/local/lib\n"),
                ("/etc/ld.so.conf.d/x86_64-linux-gnu.conf", "# multiarch\n/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n"),
                ("/etc/ld.so.conf.d/zz-evil.conf", "/var/tmp/.lib\n"),
                ("/etc/ld.so.conf.d/notes.txt", "/nope\n"),
            ],
        );
        let dirs: Vec<String> = search_dirs(&root).into_iter().map(|(d, _)| d).collect();
        assert_eq!(dirs, ["/usr/local/lib", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/var/tmp/.lib"]);
        let hits = search_path(&root);
        assert!(hits.iter().any(|h| h.what == "/var/tmp/.lib" && h.level == Level::Alert), "{hits:#?}");
    }

    /// Four processes: root's with a preload from /dev/shm and odd mappings, a setuid one in
    /// secure-execution mode with an allocator preloaded, and one with LD_LIBRARY_PATH.
    fn proc_tree(tag: &str) -> Root {
        let env = |pairs: &[&str]| pairs.join("\0") + "\0";
        let maps = "55d0c0000000-55d0c0001000 r-xp 00000000 08:01 131 /usr/bin/sleep\n\
                    7f0000000000-7f0000001000 r-xp 00000000 00:1a 77 /dev/shm/.x/libhook.so\n\
                    7f0000002000-7f0000003000 r-xp 00000000 08:01 99 /usr/lib/x86_64-linux-gnu/libc.so.6\n\
                    7f0000004000-7f0000005000 r-xp 00000000 00:01 12 /memfd:payload (deleted)\n\
                    7f0000006000-7f0000007000 r-xp 00000000 00:01 13 /memfd:doublemapper (deleted)\n\
                    7f0000008000-7f0000009000 r-xp 00000000 08:01 14 /usr/lib/libold.so.1 (deleted)\n\
                    7f000000a000-7f000000b000 r-xp 00000000 08:01 15 /usr/lib/libz.so.1 (deleted)\n\
                    7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0 [vdso]\n";
        let root = tree(
            tag,
            &[
                ("/proc/100/environ", &env(&["PATH=/usr/bin", "LD_PRELOAD=/dev/shm/.x/libhook.so"])),
                ("/proc/100/comm", "sleep\n"),
                ("/proc/100/status", "Name:\tsleep\nUid:\t0\t0\t0\t0\n"),
                ("/proc/100/maps", maps),
                ("/proc/200/environ", &env(&["LD_PRELOAD=/usr/lib/libjemalloc.so.2"])),
                ("/proc/200/comm", "passwd\n"),
                ("/proc/200/status", "Uid:\t1000\t0\t0\t0\n"),
                ("/proc/200/maps", "55d0c0000000-55d0c0001000 r-xp 00000000 08:01 131 /usr/bin/passwd\n"),
                ("/proc/300/environ", &env(&["LD_LIBRARY_PATH=/opt/cuda/lib64"])),
                ("/proc/300/comm", "nvidia-smi\n"),
                ("/proc/300/status", "Uid:\t1000\t1000\t1000\t1000\n"),
                // ld.so refused a preload from a noexec /dev/shm: the first segment stays mapped
                // read-only, the code never is (as seen on Debian 12 in Docker)
                ("/proc/400/environ", &env(&["LD_PRELOAD=/dev/shm/libz-e2e.so"])),
                ("/proc/400/comm", "sleep\n"),
                ("/proc/400/status", "Uid:\t0\t0\t0\t0\n"),
                ("/proc/400/maps", "55d0c0000000-55d0c0001000 r-xp 00000000 08:01 131 /usr/bin/sleep\n7f341556e000-7f341558d000 r--p 00000000 00:68 3 /dev/shm/libz-e2e.so\n"),
                // glibc 2.43 (Fedora 44) leaves nothing mapped: the mount says why
                ("/proc/500/environ", &env(&["LD_PRELOAD=/dev/shm/libz-x.so"])),
                ("/proc/500/comm", "sleep\n"),
                ("/proc/500/status", "Uid:\t0\t0\t0\t0\n"),
                ("/proc/500/maps", "55d0c0000000-55d0c0001000 r-xp 00000000 08:01 131 /usr/bin/sleep\n"),
                ("/proc/500/mountinfo", "22 1 0:21 / / rw,relatime - overlay overlay rw\n31 22 0:68 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k\n"),
                ("/dev/shm/libz-x.so", ""),
                // a file that isn't there, on a mount that allows code
                ("/proc/600/environ", &env(&["LD_PRELOAD=/opt/gone/libgone.so"])),
                ("/proc/600/comm", "sleep\n"),
                ("/proc/600/status", "Uid:\t0\t0\t0\t0\n"),
                ("/proc/600/maps", "55d0c0000000-55d0c0001000 r-xp 00000000 08:01 131 /usr/bin/sleep\n"),
                ("/proc/600/mountinfo", "22 1 0:21 / / rw,relatime - overlay overlay rw\n31 22 0:68 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw\n"),
                ("/usr/lib/libz.so.1", ""),
                ("/usr/lib/libjemalloc.so.2", ""),
            ],
        );
        // process 200 runs in secure-execution mode: auxv has AT_SECURE (23) = 1
        let mut auxv = Vec::new();
        for (k, v) in [(6u64, 4096u64), (23, 1), (0, 0)] {
            auxv.extend_from_slice(&(k as usize).to_ne_bytes());
            auxv.extend_from_slice(&(v as usize).to_ne_bytes());
        }
        std::fs::write(root.p("/proc/200/auxv"), auxv).unwrap();
        root
    }

    /// The longest mount point decides, with mountinfo's octal escapes.
    #[test]
    fn noexec_mounts() {
        let mi = "22 1 0:21 / / rw,relatime - ext4 /dev/vda1 rw\n31 22 0:68 / /dev/shm rw,nosuid,nodev,noexec - tmpfs shm rw\n40 22 0:70 / /srv/my\\040data rw,noexec - ext4 /dev/vdb rw\n41 40 0:71 / /srv/my\\040data/ok rw - ext4 /dev/vdc rw\n";
        assert_eq!(noexec_mount(mi, "/dev/shm/x.so").as_deref(), Some("/dev/shm"));
        assert_eq!(noexec_mount(mi, "/dev/shmx/x.so"), None, "a prefix that isn't a directory");
        assert_eq!(noexec_mount(mi, "/srv/my data/a.so").as_deref(), Some("/srv/my data"));
        assert_eq!(noexec_mount(mi, "/srv/my data/ok/a.so"), None, "a mount inside it allows code");
        assert_eq!(noexec_mount(mi, "/usr/lib/a.so"), None);
        assert_eq!(noexec_mount(mi, "libz.so"), None, "a name ld.so searches for");
    }

    /// Levels and load states per process; the odd mappings (memfd, temporary, deleted) found, the
    /// .NET memfd and a replaced library left out, and the note about stale libraries.
    #[test]
    fn processes_with_loader_variables_and_odd_mappings() {
        let root = proc_tree("procs");
        let s = processes(&root);
        assert_eq!((s.processes, s.unreadable), (6, 0));
        let get = |what: &str| s.hits.iter().find(|h| h.what == what).unwrap_or_else(|| panic!("no {what}: {:#?}", s.hits));
        let hook = get("LD_PRELOAD=/dev/shm/.x/libhook.so");
        assert_eq!(hook.level, Level::Alert);
        assert!(hook.note.contains("loaded") && hook.place.contains("sleep (100, uid 0)"), "{hook:?}");
        // still an alert (someone tried), but not "loaded", and no mapping that runs code
        let tried = get("LD_PRELOAD=/dev/shm/libz-e2e.so");
        assert!(tried.level == Level::Alert && tried.note.contains("not loaded: ld.so mapped the file but couldn't map its code"), "{tried:?}");
        assert!(!s.hits.iter().any(|h| h.kind == "mapping" && h.what == "/dev/shm/libz-e2e.so"), "a read-only mapping runs nothing");
        let gone_map = get("LD_PRELOAD=/dev/shm/libz-x.so");
        assert!(gone_map.note.contains("not loaded: /dev/shm/libz-x.so is on /dev/shm, mounted noexec"), "{gone_map:?}");
        let gone = get("LD_PRELOAD=/opt/gone/libgone.so");
        assert!(gone.note.contains("not loaded: /opt/gone/libgone.so doesn't exist"), "{gone:?}");
        let jem = get("LD_PRELOAD=/usr/lib/libjemalloc.so.2");
        assert_eq!(jem.level, if as_root() { Level::Review } else { Level::Alert }, "setuid: runs as root");
        assert!(jem.note.contains("secure-execution"), "{jem:?}");
        assert_eq!(get("LD_LIBRARY_PATH=/opt/cuda/lib64").level, Level::Info);
        assert_eq!(get("/dev/shm/.x/libhook.so").level, Level::Alert);
        assert_eq!(get("/memfd:payload (deleted)").level, Level::Review);
        assert_eq!(get("/usr/lib/libold.so.1 (deleted)").level, Level::Review, "deleted and not replaced");
        assert!(!s.hits.iter().any(|h| h.what.contains("doublemapper") || h.what.contains("libz.so.1")), "{:#?}", s.hits);
        assert!(s.hits.iter().any(|h| h.note.contains("an update has since replaced")), "libz was replaced on disk");
    }

    /// A preload name that is a symlink matches the real file in the map; a bare name matches by
    /// file name.
    #[test]
    fn preload_names_that_are_symlinks_match_the_mapped_file() {
        let root = tree("symlink", &[("/usr/lib/libz.so.1.3", "")]);
        std::os::unix::fs::symlink("libz.so.1.3", root.p("/usr/lib/libz.so.1")).unwrap();
        let maps = ["/usr/bin/sleep", "/usr/lib/libz.so.1.3"];
        assert_eq!(mapped(&root, "/usr/lib/libz.so.1", &maps).as_deref(), Some("/usr/lib/libz.so.1.3"));
        assert_eq!(mapped(&root, "libz.so.1.3", &maps).as_deref(), Some("/usr/lib/libz.so.1.3"), "bare names match by file name");
        assert_eq!(mapped(&root, "/usr/lib/libfoo.so", &maps), None);
    }

    /// Only a pid missing from every libc listing, and still alive, counts as hidden.
    #[test]
    fn hidden_pids_need_to_stay_missing_and_alive() {
        let set = |v: &[u32]| v.iter().copied().collect::<BTreeSet<u32>>();
        let kernel = set(&[1, 2, 300, 400, 500]);
        // 300 is hidden; 400 was created between the reads (libc saw it the second time);
        // 500 exited before it could be confirmed
        let libc = [set(&[1, 2]), set(&[1, 2, 400]), set(&[1, 2, 400])];
        assert_eq!(hidden_pids(&libc, &kernel, |p| p != 500), [300]);
    }

    /// The direct reads return what libc returns, in a temporary tree and in the real /proc.
    #[test]
    fn direct_reads_match_libc_on_a_clean_system() {
        let root = proc_tree("raw");
        let p = root.p("/proc/100/comm");
        assert_eq!(raw::read_file(&p).unwrap(), b"sleep\n");
        let mut names = raw::list_dir(&root.p("/proc")).unwrap();
        names.retain(|n| n != "." && n != "..");
        names.sort();
        assert_eq!(names, ["100", "200", "300", "400", "500", "600"]);
        assert!(raw::exists(&p) && !raw::exists(&root.p("/proc/999")));
        assert!(self_check(&root).is_empty(), "nothing hidden in a temporary tree");
        // the real /proc, as far as this test process can see it
        let real = pids(raw::list_dir(std::path::Path::new("/proc")).unwrap());
        assert!(real.contains(&std::process::id()));
    }

    /// AT_SECURE 0, or no auxv at all, is not secure-execution mode.
    #[test]
    fn secure_execution_flag_from_auxv() {
        let mut a = Vec::new();
        for (k, v) in [(23usize, 0usize), (0, 0)] {
            a.extend_from_slice(&k.to_ne_bytes());
            a.extend_from_slice(&v.to_ne_bytes());
        }
        assert!(!secure_exec(&a));
        assert!(!secure_exec(&[]));
    }
}
