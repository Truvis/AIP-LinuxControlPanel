// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Security controls, one page each: auditd, AppArmor, SELinux, fail2ban and AIDE. For each the
//! panel says whether it is here and doing its job, offers to install it when it isn't, and,
//! when it is, shows its rules and lets them be changed through the usual previewed, reversible
//! plans.
//!
//! | Tool | What is read | What can be changed | Reference |
//! |---|---|---|---|
//! | auditd | `auditctl -s`, `auditctl -l`, /etc/audit/rules.d, the distribution's sample rule sets | install and start; add a sample rule set (or the STIG set) to rules.d and load it with augenrules; remove a rules.d file | auditctl(8), augenrules(8), audit-userspace rules/README-rules |
//! | AppArmor | /sys/module/apparmor, /sys/kernel/security/apparmor/profiles | install the userspace tools; its profiles: Controls › AppArmor | apparmor(7) |
//! | SELinux | /sys/fs/selinux/enforce, /etc/selinux/config | its policy: Controls › SELinux | selinux(8) |
//! | fail2ban | `fail2ban-client status`, each jail's status, the jail sections of jail.conf and jail.d | install with the sshd jail on; turn a jail on or off (jail.d/60-ctrlpanel-JAIL.local); unban an address | jail.conf(5), fail2ban-client(1) |
//! | AIDE | the database, aide.conf's selection lines, the scheduled check and its last result | install and initialise; update the database; check now | aide(1), aide.conf(5), aideinit(8) |
//!
//! augenrules exits 0 when the rules are locked (immutable mode) and when it only reports that
//! rules changed, so the panel reads `auditctl -s` itself before it writes anything
//! (audit-userspace init.d/augenrules.in).

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{Plan, Step, owned};
use crate::security::{self, Ctx, catalog, is_enabled, unit_states};
use crate::sys::packages;
use crate::util::sanitize;

/// A control the panel knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Tool {
    Auditd,
    AppArmor,
    Selinux,
    Fail2ban,
    Aide,
}

impl Tool {
    /// Every tool, in the order the overview lists them.
    pub const ALL: [Tool; 5] = [Tool::Auditd, Tool::AppArmor, Tool::Selinux, Tool::Fail2ban, Tool::Aide];

    /// The id used on the command line.
    pub fn id(self) -> &'static str {
        match self {
            Tool::Auditd => "auditd",
            Tool::AppArmor => "apparmor",
            Tool::Selinux => "selinux",
            Tool::Fail2ban => "fail2ban",
            Tool::Aide => "aide",
        }
    }

    /// Its name for people.
    pub fn name(self) -> &'static str {
        match self {
            Tool::Auditd => "auditd",
            Tool::AppArmor => "AppArmor",
            Tool::Selinux => "SELinux",
            Tool::Fail2ban => "fail2ban",
            Tool::Aide => "AIDE",
        }
    }

    /// What it does, in a line.
    pub fn what(self) -> &'static str {
        match self {
            Tool::Auditd => "records security events (logins, privilege use, changes to key files) in the kernel's audit log",
            Tool::AppArmor => "confines programs to the files and capabilities their profiles allow",
            Tool::Selinux => "labels every file and process and allows only what the policy permits",
            Tool::Fail2ban => "bans addresses that keep failing to log in (SSH, web and mail logins)",
            Tool::Aide => "records the state of system files and reports what changed since",
        }
    }

    /// The hardening checks about it.
    pub fn checks(self) -> &'static [&'static str] {
        match self {
            Tool::Auditd => &["log-auditd", "log-audit-rules", "log-auditd-config", "log-audit-immutable"],
            Tool::AppArmor | Tool::Selinux => &["kernel-mac"],
            Tool::Fail2ban => &[],
            Tool::Aide => &["int-aide"],
        }
    }

    /// From its command-line id.
    pub fn parse(s: &str) -> Option<Tool> {
        Tool::ALL.into_iter().find(|t| t.id() == s || (s == "audit" && *t == Tool::Auditd))
    }
}

/// How a control stands, for the overview's colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Health {
    /// Installed and doing its job.
    Good,
    /// Installed, but stopped, without rules, or only partly set up.
    Partial,
    /// Not installed.
    Missing,
    /// Not for this machine: the container host's, or another family's.
    NotHere,
}

/// One row of the overview.
#[derive(Clone, Debug, Serialize)]
pub struct Overview {
    pub tool: Tool,
    pub health: Health,
    /// Installed (its programs are here).
    pub installed: bool,
    /// Its state in a few words: "running, auditing on", "not installed".
    pub state: String,
    /// Its rules in a few words: "42 rules loaded", "3 jails, 2 addresses banned".
    pub rules: String,
    /// Whether it starts at boot: "enabled", "disabled", or empty.
    pub boot: String,
}

/// The unit's (enabled, active) state, or None where systemd can't tell.
fn unit(ctx: &Ctx, name: &str) -> Option<(String, String)> {
    unit_states(ctx, &[name]).into_iter().next().map(|u| (u.enabled, u.active))
}

/// "enabled" / "disabled" (static and the like as they are).
fn boot_word(u: &Option<(String, String)>) -> String {
    match u {
        Some((e, _)) if is_enabled(e) => "enabled".into(),
        Some((e, _)) if e.is_empty() => String::new(),
        Some((e, _)) => e.clone(),
        None => String::new(),
    }
}

// ------------------------------------------------------------------------------- auditd

/// `auditctl -s` as key -> value ("enabled" -> "1", "lost" -> "0"...).
pub fn parse_audit_status(out: &str) -> Vec<(String, String)> {
    out.lines().filter_map(|l| l.trim().split_once(' ')).map(|(k, v)| (k.to_string(), v.trim().to_string())).collect()
}

/// Whether the rules are locked until reboot (`enabled 2`, set by -e 2).
pub fn audit_locked(ctx: &Ctx) -> bool {
    parse_audit_status(&ctx.cmd(&["auditctl", "-s"]).out).iter().any(|(k, v)| k == "enabled" && v == "2")
}

/// Whether a rule line turns system-call auditing off for every task ("-a task,never", which
/// auditctl -l prints as "-a never,task"): Fedora's own rules.d/audit.rules ships it, and with it
/// loaded no system-call rule records anything.
pub fn never_task(rule: &str) -> bool {
    let r: String = rule.split_whitespace().collect::<Vec<_>>().join(" ");
    r == "-a never,task" || r == "-a task,never"
}

/// The loaded rules (`auditctl -l`): None when they can't be read (not root, no auditd).
fn loaded_rules(ctx: &Ctx) -> Option<Vec<String>> {
    let o = ctx.cmd(&["auditctl", "-l"]);
    o.ok().then(|| o.out.lines().map(str::trim).filter(|l| !l.is_empty() && *l != "No rules").map(String::from).collect())
}

fn auditd_row(ctx: &Ctx) -> Overview {
    let installed = ctx.have("auditctl") || ctx.installed().contains(ctx.family.audit_package());
    let mut o = Overview { tool: Tool::Auditd, health: Health::Missing, installed, state: "not installed".into(), rules: String::new(), boot: String::new() };
    if ctx.in_container {
        o.health = Health::NotHere;
        o.state = "the container host's: a container shares its kernel's audit system".into();
        return o;
    }
    if !installed {
        return o;
    }
    let u = unit(ctx, "auditd.service");
    o.boot = boot_word(&u);
    let running = u.as_ref().is_some_and(|(_, a)| a == "active");
    let st = parse_audit_status(&ctx.cmd(&["auditctl", "-s"]).out);
    let enabled = st.iter().find(|(k, _)| k == "enabled").map(|(_, v)| v.as_str()).unwrap_or("");
    o.state = match (running, enabled) {
        (true, "2") => "running, auditing on, rules locked until reboot".into(),
        (true, "1") => "running, auditing on".into(),
        (true, "0") => "running, but auditing is off in the kernel".into(),
        (true, _) => "running".into(),
        (false, _) => "installed, not running".into(),
    };
    let rules = loaded_rules(ctx);
    o.rules = match &rules {
        Some(r) => format!("{} rule{} loaded", r.len(), if r.len() == 1 { "" } else { "s" }),
        None if !ctx.is_root => "run as root to read the rules".into(),
        None => "rules couldn't be read".into(),
    };
    o.health = if running && enabled != "0" && rules.as_ref().is_some_and(|r| !r.is_empty()) { Health::Good } else { Health::Partial };
    if rules.as_ref().is_some_and(|r| r.iter().any(|l| never_task(l))) {
        o.health = Health::Partial;
        o.state = format!("{}, but \"-a task,never\" turns system-call auditing off", o.state);
    }
    o
}

/// Where the distributions keep audit-userspace's sample rule files: audit 4 (Fedora 42 on,
/// Arch), audit 3 on the RHEL family (/usr/share/audit/sample-rules, RHEL 9 Security hardening
/// guide), and Debian's documentation directory.
pub const SAMPLE_DIRS: [&str; 3] = ["/usr/share/audit-rules", "/usr/share/audit/sample-rules", "/usr/share/doc/auditd/examples/rules"];

/// Where augenrules reads rule files from.
pub const RULES_D: &str = "/etc/audit/rules.d";

/// An audit rules file: in rules.d, or one of the samples.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RuleFile {
    /// The file name (30-stig.rules).
    pub name: String,
    /// Its path.
    pub path: String,
    /// How many rule lines it holds (not comments or blank lines).
    pub rules: usize,
    /// What its header comment says it is for.
    pub about: String,
    /// For a sample: a file of that name is in rules.d.
    pub added: bool,
}

/// The first comment lines of a rules file that say something, joined: the samples open with
/// what they are for and what they depend on.
pub fn rules_about(text: &str) -> String {
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() {
            if !out.is_empty() {
                break;
            }
            continue;
        }
        let Some(c) = t.strip_prefix('#') else { break };
        let c = c.trim_start_matches('#').trim();
        if c.is_empty() || c.chars().all(|ch| "#-=*".contains(ch)) {
            continue;
        }
        out.push(c.to_string());
        if out.len() >= 4 {
            break;
        }
    }
    sanitize(&out.join(" "))
}

/// Rule lines in a rules file: not blank, not comments.
pub fn rule_count(text: &str) -> usize {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

/// The .rules files of `dir`, by name.
fn rule_files_in(ctx: &Ctx, dir: &str) -> Vec<RuleFile> {
    let mut names: Vec<String> = ctx.list(dir).into_iter().filter(|n| n.ends_with(".rules")).collect();
    names.sort();
    names
        .into_iter()
        .map(|n| {
            let path = format!("{dir}/{n}");
            let text = ctx.file(&path).unwrap_or_default();
            RuleFile { rules: rule_count(&text), about: rules_about(&text), name: sanitize(&n), path: sanitize(&path), added: false }
        })
        .collect()
}

/// What auditd's page shows.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AuditPage {
    /// `auditctl -s`.
    pub status: Vec<(String, String)>,
    /// Why `auditctl -s` said nothing, when it didn't: not installed, not root, a container, or
    /// auditctl's own error.
    pub status_note: String,
    /// The loaded rules with what each records (`auditctl -l`, or audit.rules without root).
    pub rules: Vec<(String, String)>,
    /// Where those were read.
    pub rules_from: String,
    /// The files in rules.d.
    pub files: Vec<RuleFile>,
    /// The sample directory found, and its files.
    pub sample_dir: String,
    pub samples: Vec<RuleFile>,
    /// Why there are no samples, when the reason is known (a minimized Debian or Ubuntu leaves
    /// /usr/share/doc out).
    pub samples_note: String,
    /// The loaded rules grouped by what they are for.
    pub groups: Vec<AuditGroup>,
    /// The rules.d files with "-a task,never" in them.
    pub never_in: Vec<String>,
    /// The kernel command line has audit=1, so processes started before auditd are recorded too
    /// (None: it couldn't be read).
    pub boot_audit: Option<bool>,
    /// The rules.d files that hold no rules but rules commented out or a recipe for them (the
    /// STIG set's 31-privileged.rules).
    pub idle_files: Vec<String>,
    /// The default file of single rules (sys::auditrules::CUSTOM), when it exists.
    pub custom: Option<String>,
}

/// Debian's sample directory, under /usr/share/doc.
const DEBIAN_SAMPLES: &str = "/usr/share/doc/auditd/examples/rules";

/// The panel's dpkg drop-in that brings the samples back. dpkg reads dpkg.cfg.d in name order
/// and the last matching filter wins, so it must sort after the exclude it overrides (minimized
/// images name theirs "excludes"; checked on Ubuntu 24.04: a drop-in named 00-... changes
/// nothing, zz-... restores all 36 files).
pub const SAMPLE_INCLUDE: &str = "/etc/dpkg/dpkg.cfg.d/zz-ctrlpanel-audit-samples";

/// The dpkg configuration file that keeps /usr/share/doc out, when one does and Debian's
/// samples are missing because of it.
pub fn samples_excluded(ctx: &Ctx) -> Option<String> {
    if ctx.family != Family::Debian || ctx.list(DEBIAN_SAMPLES).iter().any(|n| n.ends_with(".rules")) {
        return None;
    }
    let mut names = ctx.list("/etc/dpkg/dpkg.cfg.d");
    names.sort();
    names.into_iter().map(|n| format!("/etc/dpkg/dpkg.cfg.d/{n}")).find(|f| {
        ctx.file(f).is_some_and(|t| t.lines().any(|l| matches!(l.trim(), "path-exclude=/usr/share/doc/*" | "path-exclude /usr/share/doc/*")))
    })
}

/// Bring Debian's sample rule sets back where dpkg leaves /usr/share/doc out: a path-include
/// for them, then auditd reinstalled so dpkg unpacks them.
pub fn get_samples_plan(ctx: &Ctx) -> Result<Plan, String> {
    let Some(f) = samples_excluded(ctx) else { return Err("the sample rule sets aren't held back by dpkg here".into()) };
    let mut plan = Plan::new("Get auditd's sample rule sets back", "controls").step(Step::Write { path: SAMPLE_INCLUDE.into(), content: "# Managed by ctrlpanel: unpack auditd's sample rule sets, which an exclude for /usr/share/doc\n# leaves out. It sorts after that exclude, so it wins.\npath-include=/usr/share/doc/auditd/examples/*\n".into(), mode: 0o644 });
    plan.steps.push(Step::Run { argv: owned(&["apt-get", "install", "--reinstall", "-y", "auditd"]), undo: None });
    plan.steps.push(Step::check(&["sh", "-c", &format!("ls {DEBIAN_SAMPLES}/*.rules >/dev/null")]));
    plan.notes.push(format!("{f} leaves /usr/share/doc out, as minimized images do; only auditd's examples come back"));
    Ok(plan)
}

/// Read auditd's page.
pub fn audit_page(ctx: &Ctx) -> AuditPage {
    let running = unit(ctx, "auditd.service").map(|(_, a)| a == "active");
    let a = crate::sys::logging::audit(ctx, running);
    let files = rule_files_in(ctx, RULES_D);
    let sample_dir = SAMPLE_DIRS.iter().find(|d| !ctx.list(d).is_empty()).map(|d| d.to_string()).unwrap_or_default();
    let mut samples = if sample_dir.is_empty() { Vec::new() } else { rule_files_in(ctx, &sample_dir) };
    for s in &mut samples {
        s.added = files.iter().any(|f| f.name == s.name);
    }
    let samples_note = match samples_excluded(ctx) {
        Some(f) => format!("the sample rule sets are left out: {f} keeps /usr/share/doc out of installed packages (g gets them back)"),
        None if samples.is_empty() && ctx.have("auditctl") => "this auditd package ships no sample rule sets".into(),
        None => String::new(),
    };
    let st = ctx.cmd(&["auditctl", "-s"]);
    let status = parse_audit_status(&st.out);
    let status_note = if !status.is_empty() {
        String::new()
    } else if !ctx.have("auditctl") {
        "auditctl isn't installed (it comes with auditd)".into()
    } else if !ctx.is_root {
        "the state needs root to read (auditctl -s)".into()
    } else if ctx.in_container {
        // the audit netlink socket isn't namespaced: a container's auditctl is refused (EPERM or
        // ECONNREFUSED), and the host's auditd is the one that records
        "a container can't ask the kernel: auditing belongs to the host".into()
    } else {
        format!("auditctl -s: {}", st.reason())
    };
    let texts: Vec<(String, String)> = files.iter().map(|f| (f.name.clone(), ctx.file(&f.path).unwrap_or_default())).collect();
    let off = status.iter().any(|(k, v)| k == "enabled" && v == "0");
    let groups = audit_groups(&a.rules, &texts, off);
    let never_in = files.iter().zip(&texts).filter(|(_, (_, t))| t.lines().any(never_task)).map(|(f, _)| f.path.clone()).collect();
    let boot_audit = ctx.file("/proc/cmdline").map(|c| c.split_whitespace().any(|w| w == "audit=1"));
    let idle_files = texts.iter().filter(|(_, t)| idle_rules(t)).map(|(n, _)| n.clone()).collect();
    let custom = ctx.file(crate::sys::auditrules::CUSTOM);
    AuditPage { status, status_note, rules: a.rules, rules_from: a.rules_from, files, sample_dir, samples, samples_note, groups, never_in, boot_audit, idle_files, custom }
}

/// A rules file with no rule, only rules commented out or a recipe for them ("-a always" or
/// "-w" in a comment). A file of settings only (99-finalize.rules's "#-e 2") isn't one.
fn idle_rules(text: &str) -> bool {
    rule_count(text) == 0 && text.lines().map(str::trim).filter(|l| l.starts_with('#')).any(|l| l.contains("-a always") || l.trim_start_matches('#').trim_start().starts_with("-w "))
}

// ------------------------------------------------------------------------------- auditd, in words

/// What a rule key is for: the keys of audit-userspace's sample rule sets (rules/*.rules, whose
/// comments say what each catches) and of the CIS benchmark's rules (as the Ansible Lockdown
/// RHEL9-CIS role writes them, templates/audit/99_auditd.rules.j2): (key, what it records, more).
const AUDIT_KEYS: &[(&str, &str, &str)] = &[
    ("time-change", "Clock and time zone changes", "the clock set (adjtimex, settimeofday, clock_settime) or /etc/localtime changed"),
    ("system-locale", "Host name and network identity", "the host or domain name set, or /etc/issue, /etc/hosts, /etc/hostname or the network configuration changed"),
    ("identity", "Users, groups and passwords", "the account files changed: passwd, group, shadow, gshadow, opasswd (and PAM's, in the CIS set)"),
    ("user-modify", "User accounts", "/etc/passwd or /etc/shadow written"),
    ("group-modify", "Groups", "/etc/group or /etc/gshadow written"),
    ("usermod", "Accounts changed with usermod", "usermod run"),
    ("MAC-policy", "SELinux or AppArmor policy", "the mandatory access control policy changed"),
    ("logins", "Login records", "the records of logins and failed logins changed (lastlog, faillock, tallylog)"),
    ("session", "Session records", "the records of who logged in changed (utmp, wtmp, btmp)"),
    ("perm_mod", "Permission and owner changes", "permissions, owners or extended attributes changed (chmod, chown, setxattr)"),
    ("perm_chng", "Permission tools run", "chcon, setfacl or chacl run"),
    ("access", "Refused file access", "opening or truncating a file refused (EACCES or EPERM): someone tried what they may not"),
    ("unsuccessful-access", "Refused file access", "opening a file refused"),
    ("successful-access", "File access", "files opened: a great many events"),
    ("unsuccessful-create", "Refused file creation", "creating a file refused"),
    ("successful-create", "File creation", "files created"),
    ("unsuccessful-modification", "Refused file changes", "opening a file to write, or truncating it, refused"),
    ("successful-modification", "File changes", "files opened to write, or truncated"),
    ("unsuccessful-delete", "Refused deletions", "deleting or renaming a file refused"),
    ("successful-delete", "Deletions", "files deleted or renamed"),
    ("unsuccessful-perm-change", "Refused permission changes", "changing permissions refused"),
    ("successful-perm-change", "Permission changes", "permissions changed"),
    ("unsuccessful-owner-change", "Refused owner changes", "changing an owner refused"),
    ("successful-owner-change", "Owner changes", "owners changed"),
    ("export", "Mounts", "file systems mounted (the STIG's name: media mounted to carry data off)"),
    ("mounts", "Mounts", "file systems mounted"),
    ("delete", "Deletions and renames", "files deleted or renamed, whether it worked or not"),
    ("actions", "sudo configuration", "/etc/sudoers or /etc/sudoers.d changed"),
    ("scope", "sudo configuration", "/etc/sudoers or /etc/sudoers.d changed"),
    ("sudo_log_file", "sudo's log", "sudo's own log file written"),
    ("user_emulation", "Commands run as another user", "programs run with another user's id than the caller's (sudo, su)"),
    ("privileged", "Privileged programs run", "setuid, setgid and file-capability programs run"),
    ("maybe-escalation", "Possible privilege escalation", "systemd-run and pkexec run: they start programs for someone else"),
    ("special-config-changes", "Configuration through privileged tools", "passwd, mount, crontab, at, newgrp and the like run, or sudoers and landlock changed"),
    ("access-audit-trail", "Audit log read", "the audit logs read"),
    ("module-load", "Kernel modules loaded", "init_module, finit_module"),
    ("module-unload", "Kernel modules removed", "delete_module"),
    ("modules", "Kernel modules", "modules loaded or removed"),
    ("kernel_modules", "Kernel modules", "modules loaded or removed, or kmod run"),
    ("power-abuse", "Admins in users' home directories", "root opening files under /home that a user owns"),
    ("code-injection", "Code written into processes", "ptrace writing another process's code"),
    ("data-injection", "Data written into processes", "ptrace writing another process's data"),
    ("register-injection", "Process registers written", "ptrace writing another process's user area"),
    ("tracing", "Processes traced", "ptrace used"),
    ("container-create", "Containers created", "clone with new namespaces"),
    ("container-config", "Namespaces changed", "unshare and setns"),
    ("software-installer", "Software installers run", "package managers and language installers run (dnf, yum, pip, npm, gem...)"),
    ("external-access", "Network connections", "accept and connect"),
    ("32bit-abi", "32-bit system calls", "the 32-bit system call interface used on a 64-bit system"),
    ("einval-retcode", "Calls refused as invalid", "system calls that failed with EINVAL"),
];

/// The loaded rules that share a purpose: the rules with the same key.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AuditGroup {
    /// The key they share (empty without one).
    pub key: String,
    /// What they record, in a few words.
    pub name: String,
    /// More on what that is.
    pub about: String,
    /// What they watch: files, programs, system calls.
    pub targets: String,
    /// When they record: refused only, by people who logged in...
    pub when: String,
    /// Indexes into AuditPage::rules.
    pub rules: Vec<usize>,
    /// The rules.d files that hold them.
    pub files: Vec<String>,
    /// They record nothing now: "-a task,never" is loaded, or auditing is off.
    pub dead: bool,
    /// The group is "-a task,never" itself.
    pub off: bool,
    /// The group is "-a never,exit" exclusions.
    pub exclusions: bool,
}

/// A rule taken apart: the list and action, key, system calls, watched paths with their
/// permission letters, and the other fields.
#[derive(Debug, Default)]
struct RuleParts {
    action: String,
    key: String,
    calls: Vec<String>,
    paths: Vec<(String, String)>,
    fields: Vec<String>,
}

fn rule_parts(rule: &str) -> RuleParts {
    let t: Vec<&str> = rule.split_whitespace().collect();
    let mut p = RuleParts::default();
    let mut watch = (String::new(), String::new());
    let mut i = 0;
    while i < t.len() {
        let next = t.get(i + 1).copied().unwrap_or("");
        match t[i] {
            "-a" | "-A" => p.action = next.to_string(),
            "-k" => p.key = next.to_string(),
            "-S" => p.calls.extend(next.split(',').map(String::from)),
            "-w" => watch.0 = next.to_string(),
            "-p" => watch.1 = next.to_string(),
            "-F" | "-C" => {
                if let Some(k) = next.strip_prefix("key=") {
                    p.key = k.to_string();
                } else if let Some(v) = next.strip_prefix("path=").or_else(|| next.strip_prefix("dir=")) {
                    watch.0 = v.to_string();
                } else if let Some(v) = next.strip_prefix("perm=") {
                    watch.1 = v.to_string();
                } else if !next.starts_with("arch=") {
                    p.fields.push(format!("{}{next}", if t[i] == "-C" { "C:" } else { "" }));
                }
            }
            _ => {
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    if !watch.0.is_empty() {
        p.paths.push(watch);
    }
    p
}

/// "writes, attribute changes" for the letters of -p or perm=.
fn perm_words(p: &str) -> String {
    if p.is_empty() {
        return "any access".into();
    }
    p.chars()
        .filter_map(|c| match c {
            'r' => Some("reads"),
            'w' => Some("writes"),
            'x' => Some("runs"),
            'a' => Some("attribute changes"),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// A list cut to `n` entries, "+K more" after.
fn some_of(v: &[String], n: usize) -> String {
    if v.len() <= n {
        v.join(", ")
    } else {
        format!("{}, +{} more", v[..n].join(", "), v.len() - n)
    }
}

/// The errors a rule records ("-F exit=-EACCES"): "refused (EACCES, EPERM)".
fn errs_words(errs: &[String]) -> Option<String> {
    if errs.is_empty() {
        None
    } else if errs.iter().all(|e| matches!(e.as_str(), "EACCES" | "EPERM")) {
        Some(format!("refused ({})", errs.join(", ")))
    } else {
        Some(format!("failed with {}", errs.join(", ")))
    }
}

/// When a rule records, from its fields, in words: "refused (EACCES), by people who logged in".
fn when_words(fields: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let errs: Vec<String> = fields.iter().filter_map(|f| f.strip_prefix("exit=-")).map(String::from).collect();
    out.extend(errs_words(&errs));
    if fields.iter().any(|f| f == "success=0") {
        out.push("failed".into());
    }
    if fields.iter().any(|f| f == "success=1") {
        out.push("worked".into());
    }
    let unset = |f: &&String| matches!(f.as_str(), "auid!=unset" | "auid!=-1" | "auid!=4294967295");
    if let Some(min) = fields.iter().find_map(|f| f.strip_prefix("auid>=")) {
        out.push(format!("by people who logged in (login uid {min} and up)"));
    } else if fields.iter().any(|f| unset(&f)) {
        out.push("from a login session".into());
    }
    if fields.iter().any(|f| f == "euid=0" || f == "uid=0") {
        out.push("as root".into());
    }
    if fields.iter().any(|f| f == "C:euid!=uid" || f == "C:uid!=euid") {
        out.push("as another user than the caller".into());
    }
    if fields.iter().any(|f| f == "C:auid!=obj_uid") {
        out.push("on files the user doesn't own".into());
    }
    out
}

/// A key as words, for one the panel doesn't know: "maybe-escalation" -> "Maybe escalation".
fn key_words(k: &str) -> String {
    let s = k.replace(['-', '_'], " ");
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

/// Whether a rules file sets `key` (key=K or -k K on a line that isn't a comment).
fn file_has_key(text: &str, key: &str) -> bool {
    text.lines().map(str::trim).filter(|l| !l.starts_with('#')).any(|l| {
        let t: Vec<&str> = l.split_whitespace().collect();
        t.iter().any(|w| w.strip_prefix("key=") == Some(key)) || t.windows(2).any(|w| w[0] == "-k" && w[1] == key)
    })
}

/// The loaded rules grouped by what they record: one group per key, "-a task,never" first,
/// exclusions ("-a never,exit") last. `texts` are the rules.d files (name, text), to say where
/// each group comes from; `off` is auditing off in the kernel.
pub fn audit_groups(rules: &[(String, String)], texts: &[(String, String)], off: bool) -> Vec<AuditGroup> {
    let task_never = rules.iter().any(|(r, _)| never_task(r));
    let mut order: Vec<String> = Vec::new();
    let mut by: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
    for (i, (r, _)) in rules.iter().enumerate() {
        let p = rule_parts(r);
        let id = if never_task(r) {
            "\u{1}off".to_string()
        } else if p.action.starts_with("never") || p.action.ends_with("never") {
            "\u{3}never".to_string()
        } else if p.key.is_empty() {
            "\u{2}".to_string()
        } else {
            p.key.clone()
        };
        if !by.contains_key(&id) {
            order.push(id.clone());
        }
        by.entry(id).or_default().push(i);
    }
    order.sort_by_key(|id| match id.chars().next() {
        Some('\u{1}') => 0,
        Some('\u{3}') => 2,
        _ => 1,
    });
    order
        .into_iter()
        .map(|id| {
            let idx = by.remove(&id).unwrap_or_default();
            let parts: Vec<RuleParts> = idx.iter().map(|i| rule_parts(&rules[*i].0)).collect();
            let mut g = AuditGroup { rules: idx, ..Default::default() };
            // what is watched: paths by permission, programs, and the system calls of the rules
            // without a path (with one, auditctl -l lists every call the permission covers)
            let mut by_perm: Vec<(String, Vec<String>)> = Vec::new();
            let mut calls: Vec<String> = Vec::new();
            let mut when: Vec<String> = Vec::new();
            let mut errs: Vec<String> = Vec::new();
            for p in &parts {
                for e in p.fields.iter().filter_map(|f| f.strip_prefix("exit=-")) {
                    if !errs.iter().any(|x| x == e) {
                        errs.push(e.to_string());
                    }
                }
                for (path, perm) in &p.paths {
                    let w = perm_words(perm);
                    match by_perm.iter_mut().find(|(x, _)| *x == w) {
                        Some((_, v)) if !v.contains(path) => v.push(path.clone()),
                        Some(_) => {}
                        None => by_perm.push((w, vec![path.clone()])),
                    }
                }
                if p.paths.is_empty() {
                    for c in &p.calls {
                        if !calls.contains(c) {
                            calls.push(c.clone());
                        }
                    }
                }
                for w in when_words(&p.fields.iter().filter(|f| !f.starts_with("exit=")).cloned().collect::<Vec<_>>()) {
                    if !when.contains(&w) {
                        when.push(w);
                    }
                }
            }
            let mut targets: Vec<String> = Vec::new();
            if calls.iter().any(|c| c == "all") {
                targets.push("every system call".into());
            } else if !calls.is_empty() {
                targets.push(format!("system calls {}", some_of(&calls, 6)));
            }
            for (w, paths) in &by_perm {
                targets.push(format!("{w} of {}", some_of(paths, 4)));
            }
            g.targets = targets.join("; ");
            if let Some(e) = errs_words(&errs) {
                when.insert(0, e);
            }
            g.when = when.join(", ");
            match id.as_str() {
                "\u{1}off" => {
                    g.off = true;
                    g.name = "System-call recording turned off".into();
                    g.about = "\"-a task,never\": processes started after it loads get no system-call auditing, so every system-call rule and file watch records nothing for them (auditctl(8): the task list is read when a process starts)".into();
                    g.targets = "every process started after it loads".into();
                    g.files = texts.iter().filter(|(_, t)| t.lines().any(never_task)).map(|(n, _)| n.clone()).collect();
                }
                "\u{3}never" => {
                    g.exclusions = true;
                    g.name = "Left out on purpose".into();
                    g.about = "\"never\" rules: what they match is not recorded, whatever comes after them".into();
                }
                "\u{2}" => {
                    g.name = "Rules without a key".into();
                    g.about = "rules with no -k, so ausearch -k can't find what they record".into();
                }
                k => {
                    g.key = k.to_string();
                    match AUDIT_KEYS.iter().find(|(x, _, _)| *x == k) {
                        Some((_, n, a)) => {
                            g.name = n.to_string();
                            g.about = a.to_string();
                        }
                        None => g.name = key_words(k),
                    }
                    g.files = texts.iter().filter(|(_, t)| file_has_key(t, k)).map(|(n, _)| n.clone()).collect();
                }
            }
            g.dead = !g.off && !g.exclusions && (task_never || off);
            g
        })
        .collect()
}

/// How a line of auditd's summary reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Tone {
    Good,
    Note,
    Warn,
    Bad,
}

/// auditd's state in words, for the top of its page: (tone, label, text). The fields of
/// `auditctl -s` are explained in auditctl(8) (-e, -f, -b, -r, --loginuid-immutable).
pub fn audit_summary(page: &AuditPage) -> Vec<(Tone, String, String)> {
    let st = |k: &str| page.status.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
    let mut v: Vec<(Tone, String, String)> = Vec::new();
    let mut add = |t: Tone, l: &str, s: String| v.push((t, l.to_string(), s));
    match st("enabled").as_deref() {
        // "on" beside "nothing" would contradict itself
        Some("1") if page.groups.iter().any(|g| g.off) => add(Tone::Warn, "Auditing", "switched on in the kernel, but a rule stops it (Recording, below)".into()),
        Some("2") if page.groups.iter().any(|g| g.off) => add(Tone::Bad, "Auditing", "switched on in the kernel, but a rule stops it (Recording, below), and the rules are locked until reboot (-e 2)".into()),
        Some("1") => add(Tone::Good, "Auditing", "on: the kernel records what the rules below select".into()),
        Some("2") => add(Tone::Good, "Auditing", "on, and the rules are locked until reboot (-e 2): none can be added or removed before then".into()),
        Some("0") => add(Tone::Bad, "Auditing", "off in the kernel: nothing below is recorded".into()),
        _ if page.status_note.is_empty() => add(Tone::Note, "Auditing", "unknown: the state needs root to read (auditctl -s)".into()),
        _ => add(Tone::Note, "Auditing", format!("unknown: {}", page.status_note)),
    }
    let rules = page.groups.iter().filter(|g| !g.off && !g.exclusions).map(|g| g.rules.len()).sum::<usize>();
    if let Some(g) = page.groups.iter().find(|g| g.off) {
        let from = if page.never_in.is_empty() { String::new() } else { format!(" ({})", page.never_in.join(", ")) };
        add(Tone::Bad, "Recording", format!("nothing: \"-a task,never\"{from} stops all {rules} rules below for every process started after it loaded{}", if g.files.is_empty() && page.never_in.is_empty() { String::new() } else { " · e turns recording back on".into() }));
    } else if rules == 0 && !page.rules_from.is_empty() {
        add(Tone::Warn, "Recording", "no rules loaded: only the events the kernel and programs send on their own (logins, sudo, SELinux) are recorded · s lists sample rule sets, S adds the STIG set".into());
    } else if rules > 0 {
        let named = page.groups.iter().filter(|g| !g.off && !g.exclusions).count();
        add(Tone::Good, "Recording", format!("{rules} rules for {named} purposes, listed below"));
    }
    match st("lost").and_then(|l| l.parse::<u64>().ok()) {
        Some(0) => add(Tone::Good, "Lost", "no records lost since boot".into()),
        Some(n) => add(Tone::Bad, "Lost", format!("{n} records dropped since boot: the queue filled (backlog limit {}) or the rate limit was hit", st("backlog_limit").unwrap_or_else(|| "?".into()))),
        None => {}
    }
    if let (Some(b), Some(l)) = (st("backlog"), st("backlog_limit")) {
        add(Tone::Note, "Queue", format!("{b} of {l} records waiting for auditd"));
    }
    match st("failure").as_deref() {
        Some("0") => add(Tone::Warn, "If it fails", "say nothing (-f 0): lost records go unnoticed".into()),
        Some("1") => add(Tone::Note, "If it fails", "a message in the kernel log (-f 1, the default)".into()),
        Some("2") => add(Tone::Note, "If it fails", "the kernel panics (-f 2): no record is ever lost, but the system stops".into()),
        _ => {}
    }
    if let Some(r) = st("rate_limit").filter(|r| r != "0") {
        add(Tone::Note, "Rate limit", format!("at most {r} records a second; more are lost"));
    }
    if let Some(l) = st("loginuid_immutable") {
        if l.starts_with('0') {
            add(Tone::Note, "Login IDs", "root can change a process's login id (--loginuid-immutable fixes it at login)".into());
        } else {
            add(Tone::Good, "Login IDs", "fixed at login (--loginuid-immutable)".into());
        }
    }
    if page.boot_audit == Some(false) && st("enabled").is_some() {
        add(Tone::Note, "Early boot", "not recorded: processes started before auditd stay unaudited without audit=1 on the kernel command line".into());
    }
    let empty = &page.idle_files;
    if !empty.is_empty() {
        let priv_ = empty.iter().any(|n| n.contains("privileged"));
        add(Tone::Warn, "Empty files", format!("{} hold{} no rules, only commented ones{}", empty.join(", "), if empty.len() == 1 { "s" } else { "" }, if priv_ { ": the privileged sample only says how to generate its rules · p generates them" } else { "" }));
    }
    v
}

/// The STIG configuration as the samples' README gives it: "copy rules 10-base-config, 30-stig,
/// 31-privileged, and 99-finalize" (audit-userspace rules/README-rules).
pub const STIG_SET: [&str; 4] = ["10-base-config.rules", "30-stig.rules", "31-privileged.rules", "99-finalize.rules"];

/// What to know before adding a sample: the ones that turn auditing off, stop the boot on an
/// error, or lock the rules.
pub fn sample_warning(name: &str, text: &str) -> Option<String> {
    let locks = text.lines().any(|l| l.trim() == "-e 2");
    if name.starts_with("10-no-audit") {
        Some("turns auditing off (-e 0 and a rule that records nothing): only for machines that must not audit".into())
    } else if locks {
        Some("locks the rules until reboot (-e 2): later changes, the panel's rollback included, need a reboot to take effect".into())
    } else if name.starts_with("99-finalize") {
        Some("its -e 2 line is commented out here: the rules stay changeable; uncomment it (E) to lock them until reboot".into())
    } else if name.starts_with("30-") {
        Some("a main policy: the samples are not meant to be used all at once, and its header says which others it needs".into())
    } else {
        None
    }
}

/// Add sample rule files to rules.d and load the rules. Refused while the rules are locked, and
/// for a file already there.
pub fn add_samples_plan(ctx: &Ctx, page: &AuditPage, names: &[&str]) -> Result<Plan, String> {
    if ctx.in_container {
        return Err("a container shares its host's audit system: add rules on the host".into());
    }
    if audit_locked(ctx) {
        return Err("the audit rules are locked until reboot (-e 2): nothing can be loaded before then".into());
    }
    let mut plan = Plan::new(if names.len() == 1 { format!("Add the {} audit rules", names[0]) } else { format!("Add audit rule files {}", names.join(", ")) }, "controls");
    for n in names {
        let s = page.samples.iter().find(|s| s.name == *n).ok_or_else(|| format!("no sample named {n} in {}", if page.sample_dir.is_empty() { "the system" } else { &page.sample_dir }))?;
        if page.files.iter().any(|f| f.name == *n) {
            return Err(format!("{RULES_D}/{n} is already there"));
        }
        let text = ctx.file(&s.path).ok_or_else(|| format!("{} can't be read", s.path))?;
        if let Some(w) = sample_warning(n, &text) {
            plan.notes.push(format!("{n}: {w}"));
        }
        plan.steps.push(Step::Write { path: format!("{RULES_D}/{n}"), content: text, mode: 0o640 });
    }
    // a task,never rule anywhere in rules.d makes system-call rules record nothing
    if let Some(f) = page.files.iter().find(|f| ctx.file(&f.path).is_some_and(|t| t.lines().any(never_task))) {
        plan.notes.push(format!("{} has \"-a task,never\" (Fedora's default), which turns system-call auditing off: the system-call rules added here record nothing until it is removed (e on auditd's page, or ctrlpanel controls auditd syscalls-on)", f.path));
    }
    // augenrules merges rules.d in name order and loads the result; it runs again after a
    // rollback, so the rules go back to what they were
    plan.steps.push(Step::run(&["augenrules", "--load"]));
    plan.after.push(owned(&["augenrules", "--load"]));
    plan.notes.push("augenrules merges every file in /etc/audit/rules.d in name order (augenrules(8)); rules that match busy paths add audit log volume".into());
    Ok(plan)
}

/// Take a file out of rules.d and load the rest.
pub fn remove_rules_plan(ctx: &Ctx, file: &RuleFile) -> Result<Plan, String> {
    if audit_locked(ctx) {
        return Err("the audit rules are locked until reboot (-e 2): removing a file changes nothing before then".into());
    }
    let mut plan = Plan::new(format!("Remove audit rules file {}", file.name), "controls").step(Step::Remove { path: file.path.clone() });
    plan.steps.push(Step::run(&["augenrules", "--load"]));
    plan.after.push(owned(&["augenrules", "--load"]));
    Ok(plan)
}

/// Turn system-call recording back on: comment out "-a task,never" in the rules.d files that
/// have it (Fedora's audit.rules is the 10-no-audit sample, which ships it), then load the rules.
/// The task list is read when a process starts (auditctl(8)), so processes already running stay
/// unrecorded until they restart.
pub fn syscalls_on_plan(ctx: &Ctx, page: &AuditPage) -> Result<Plan, String> {
    if ctx.in_container {
        return Err("a container shares its host's audit system: change its rules on the host".into());
    }
    if page.never_in.is_empty() {
        return Err(if page.groups.iter().any(|g| g.off) { "\"-a task,never\" is loaded but no file in /etc/audit/rules.d has it: it was loaded by hand, and goes at the next reload or boot".into() } else { "system-call recording isn't turned off here".into() });
    }
    let mut plan = Plan::new("Turn system-call recording back on", "controls");
    for path in &page.never_in {
        let text = ctx.file(path).ok_or_else(|| format!("{path} can't be read"))?;
        let mut out = String::new();
        for l in text.lines() {
            if never_task(l) {
                out.push_str("## Turned off by ctrlpanel: \"-a task,never\" stops every system-call rule and file watch.\n#");
            }
            out.push_str(l);
            out.push('\n');
        }
        plan.steps.push(Step::Write { path: path.clone(), content: out, mode: 0o640 });
    }
    plan.steps.push(Step::run(&["augenrules", "--load"]));
    plan.after.push(owned(&["augenrules", "--load"]));
    if audit_locked(ctx) {
        plan.notes.push("the rules are locked until reboot (-e 2): the change takes effect at the next boot".into());
    } else {
        plan.notes.push("processes already running stay unrecorded until they restart (the task list is read when a process starts, auditctl(8)); a reboot records everything".into());
    }
    let n = page.groups.iter().filter(|g| g.dead).map(|g| g.rules.len()).sum::<usize>();
    if n > 0 {
        plan.notes.push(format!("{n} loaded rules start recording: the audit log grows with them"));
    }
    Ok(plan)
}

/// Where the privileged-program rules go: the STIG set's file, which ships as instructions.
pub const PRIVILEGED_RULES: &str = "/etc/audit/rules.d/31-privileged.rules";

/// The directories searched for setuid, setgid and file-capability programs: the sample's
/// (/bin, /sbin, /usr/bin, /usr/sbin) and where helpers live (/usr/libexec, /usr/lib).
const PRIVILEGED_DIRS: [&str; 8] = ["/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/lib", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"];

/// The rules for the privileged programs found, as 31-privileged.rules's comments say to
/// generate them (setuid programs and those with file capabilities, run by people who logged
/// in), with setgid programs too and both system-call ABIs.
pub fn privileged_rules(programs: &[String], uid_min: &str) -> String {
    let mut out = String::from("## Use of privileged commands (unsuccessful and successful)\n## Generated by ctrlpanel from the setuid, setgid and file-capability programs found;\n## generate them again (p on auditd's page) after installing software.\n");
    for p in programs {
        for arch in ["b32", "b64"] {
            out.push_str(&format!("-a always,exit -F arch={arch} -F path={p} -F perm=x -F auid>={uid_min} -F auid!=unset -F key=privileged\n"));
        }
    }
    out
}

/// Write 31-privileged.rules from the privileged programs on this system, and load it.
pub fn privileged_rules_plan(ctx: &Ctx) -> Result<Plan, String> {
    if ctx.in_container {
        return Err("a container shares its host's audit system: add rules on the host".into());
    }
    if audit_locked(ctx) {
        return Err("the audit rules are locked until reboot (-e 2): nothing can be loaded before then".into());
    }
    let dirs: Vec<&str> = PRIVILEGED_DIRS.iter().copied().filter(|d| ctx.exists(d)).collect();
    let mut argv = vec!["find"];
    argv.extend(&dirs);
    argv.extend(["-xdev", "-type", "f", "-perm", "/6000"]);
    let mut programs: Vec<String> = ctx.cmd(&argv).out.lines().map(str::trim).filter(|l| l.starts_with('/')).map(String::from).collect();
    let mut caps = false;
    if ctx.have("getcap") {
        caps = true;
        let mut argv = vec!["getcap", "-r"];
        argv.extend(&dirs);
        // "/usr/bin/ping cap_net_raw=ep" (libcap 2.4x); older ones print "path = caps"
        programs.extend(ctx.cmd(&argv).out.lines().filter_map(|l| l.split_whitespace().next()).filter(|p| p.starts_with('/')).map(String::from));
    }
    programs.retain(|p| !p.contains(char::is_whitespace) && !p.contains('"'));
    programs.sort();
    programs.dedup();
    if programs.is_empty() {
        return Err("no setuid, setgid or file-capability programs were found".into());
    }
    let uid_min = ctx.file("/etc/login.defs").and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("UID_MIN").map(|v| v.trim().to_string()))).filter(|v| v.parse::<u32>().is_ok()).unwrap_or_else(|| "1000".into());
    let (content, _) = crate::sys::auditrules::without_loaded(ctx, PRIVILEGED_RULES.rsplit('/').next().unwrap_or(PRIVILEGED_RULES), &privileged_rules(&programs, &uid_min));
    let mut plan = Plan::new(format!("Record the {} privileged programs being run", programs.len()), "controls").step(Step::Write { path: PRIVILEGED_RULES.into(), content, mode: 0o640 });
    plan.steps.push(Step::run(&["augenrules", "--load"]));
    plan.after.push(owned(&["augenrules", "--load"]));
    plan.notes.push(format!("{}: {}", programs.len(), some_of(&programs, 12)));
    if !caps {
        plan.notes.push("getcap isn't installed, so programs with file capabilities aren't included".into());
    }
    if ctx.file(PRIVILEGED_RULES).is_some() {
        plan.notes.push(format!("{PRIVILEGED_RULES} is replaced; a rollback puts it back"));
    }
    Ok(plan)
}

// ------------------------------------------------------------------------------- AppArmor, SELinux

fn apparmor_row(ctx: &Ctx) -> Overview {
    let kernel = ctx.file("/sys/module/apparmor/parameters/enabled").is_some_and(|v| v.trim() == "Y");
    let tools = ctx.have("apparmor_parser");
    let mut o = Overview { tool: Tool::AppArmor, health: Health::Missing, installed: tools, state: String::new(), rules: String::new(), boot: String::new() };
    if ctx.in_container {
        o.health = Health::NotHere;
        o.state = "the container host's: profiles are loaded into its kernel".into();
        return o;
    }
    if ctx.family == Family::Rhel && !kernel {
        o.health = Health::NotHere;
        o.state = "not used on the RHEL family (SELinux is)".into();
        return o;
    }
    let u = unit(ctx, "apparmor.service");
    o.boot = boot_word(&u);
    let profiles = ctx.file("/sys/kernel/security/apparmor/profiles");
    let (enforce, complain) = profiles.as_deref().map_or((0, 0), |t| (t.lines().filter(|l| l.ends_with("(enforce)")).count(), t.lines().filter(|l| l.ends_with("(complain)")).count()));
    o.rules = match &profiles {
        Some(_) => format!("{enforce} profiles enforced, {complain} complaining"),
        None if kernel && !ctx.is_root => "run as root to count the profiles".into(),
        None => String::new(),
    };
    (o.health, o.state) = match (kernel, tools) {
        (false, _) => (Health::Missing, "off in the kernel: Controls › AppArmor › LSMs adds it to lsm= for the next boot".into()),
        (true, false) => (Health::Missing, "on in the kernel, but the tools that load profiles aren't installed".into()),
        (true, true) if enforce > 0 => (Health::Good, "on".into()),
        (true, true) => (Health::Partial, "on, but no profile is enforced".into()),
    };
    o
}

fn selinux_row(ctx: &Ctx) -> Overview {
    let mut o = Overview { tool: Tool::Selinux, health: Health::Missing, installed: ctx.exists("/etc/selinux/config"), state: String::new(), rules: String::new(), boot: String::new() };
    if ctx.in_container {
        o.health = Health::NotHere;
        o.state = "the container host's".into();
        return o;
    }
    let config = ctx.file("/etc/selinux/config").unwrap_or_default();
    let key = |k: &str| config.lines().find_map(|l| l.trim().strip_prefix(k)?.strip_prefix('=').map(|v| v.trim().to_string())).unwrap_or_default();
    o.boot = key("SELINUX");
    let policy = key("SELINUXTYPE");
    match ctx.file("/sys/fs/selinux/enforce").map(|v| v.trim().to_string()) {
        Some(v) if v == "1" => (o.health, o.state) = (Health::Good, "enforcing".into()),
        Some(_) => (o.health, o.state) = (Health::Partial, "permissive: denials are logged, not enforced".into()),
        None if ctx.family != Family::Rhel => (o.health, o.state) = (Health::NotHere, "not used on this family (AppArmor is)".into()),
        None => (o.health, o.state) = (Health::Missing, "disabled".into()),
    }
    if !policy.is_empty() {
        o.rules = format!("policy {policy}");
    }
    o
}

/// Install AppArmor's tools and start the service that loads the profiles at boot.
pub fn apparmor_install_plan(ctx: &Ctx) -> Result<Plan, String> {
    if ctx.in_container {
        return Err("a container shares its host's AppArmor: install it on the host".into());
    }
    let pkgs: &[&str] = match ctx.family {
        Family::Debian => &["apparmor", "apparmor-utils"],
        Family::Arch => &["apparmor"],
        _ => return Err("the RHEL family uses SELinux (Controls › SELinux)".into()),
    };
    let mut plan = install_steps(ctx, pkgs, "Install AppArmor")?;
    // (stopping it would leave the profiles loaded: only what starts at boot is put back)
    let undo: &[&str] = if crate::sys::systemd::now(ctx, "apparmor.service").enabled { &["true"] } else { &["systemctl", "disable", "apparmor.service"] };
    plan.steps.push(Step::run_undo(&["systemctl", "enable", "--now", "apparmor.service"], undo));
    if ctx.file("/sys/module/apparmor/parameters/enabled").is_none_or(|v| v.trim() != "Y") {
        plan.notes.push("AppArmor is off in this kernel: add it to lsm= in Controls › AppArmor › LSMs and reboot before profiles can load".into());
    }
    Ok(plan)
}

/// A plan that installs `pkgs`, undone by removing those that weren't there before.
fn install_steps(ctx: &Ctx, pkgs: &[&str], title: &str) -> Result<Plan, String> {
    let inst = packages::install_argv(ctx.family, pkgs).ok_or("no supported package manager")?;
    let new: Vec<&str> = pkgs.iter().copied().filter(|p| !ctx.installed().contains(*p)).collect();
    let rm = if new.is_empty() { owned(&["true"]) } else { packages::remove_argv(ctx.family, &new).ok_or("no supported package manager")? };
    Ok(Plan::new(title, "controls").step(Step::Run { argv: inst, undo: Some(rm) }))
}

// ------------------------------------------------------------------------------- fail2ban

/// One jail as `fail2ban-client status JAIL` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Jail {
    pub name: String,
    pub failed_now: u64,
    pub failed_total: u64,
    pub banned_now: u64,
    pub banned_total: u64,
    /// The addresses banned now.
    pub banned: Vec<String>,
    /// What it reads: its log files, or its journal matches.
    pub watches: String,
}

/// The jail names from `fail2ban-client status` ("`- Jail list:\tsshd, nginx-http-auth").
pub fn parse_jail_list(out: &str) -> Vec<String> {
    out.lines()
        .find_map(|l| l.split_once("Jail list:").map(|(_, r)| r.split(',').map(|j| sanitize(j.trim())).filter(|j| !j.is_empty()).collect()))
        .unwrap_or_default()
}

/// `fail2ban-client status JAIL`: the counters, the banned addresses, and the files or journal
/// matches it reads (fail2ban/client/beautifier.py).
pub fn parse_jail(name: &str, out: &str) -> Jail {
    let mut j = Jail { name: sanitize(name), ..Jail::default() };
    for l in out.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.trim_start_matches(['|', '`', '-', ' ']).trim();
        let v = v.trim();
        let n = || v.parse::<u64>().unwrap_or(0);
        match k {
            "Currently failed" => j.failed_now = n(),
            "Total failed" => j.failed_total = n(),
            "Currently banned" => j.banned_now = n(),
            "Total banned" => j.banned_total = n(),
            "Banned IP list" => j.banned = v.split_whitespace().map(sanitize).collect(),
            "File list" | "Journal matches" => j.watches = sanitize(v),
            _ => {}
        }
    }
    j
}

/// The jail sections fail2ban's configuration defines, in the order it reads its files
/// (jail.conf, jail.d/*.conf, jail.local, jail.d/*.local: jail.conf(5)), with whether the last
/// word on each says enabled.
pub fn parse_jail_sections(files: &[(String, String)]) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    for (_, text) in files {
        let mut cur: Option<usize> = None;
        for l in text.lines() {
            let t = l.trim();
            if t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            if let Some(name) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                let name = name.trim();
                cur = if matches!(name, "DEFAULT" | "INCLUDES" | "Definition" | "Init") {
                    None
                } else {
                    Some(out.iter().position(|(n, _)| n == name).unwrap_or_else(|| {
                        out.push((sanitize(name), false));
                        out.len() - 1
                    }))
                };
            } else if let (Some(i), Some((k, v))) = (cur, t.split_once('='))
                && k.trim() == "enabled"
            {
                out[i].1 = matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1" | "on");
            }
        }
    }
    out
}

/// fail2ban's configuration files, in the order it reads them.
fn jail_files(ctx: &Ctx) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut add = |p: String| {
        if let Some(t) = ctx.file(&p) {
            v.push((p, t));
        }
    };
    add("/etc/fail2ban/jail.conf".into());
    let mut d = ctx.list("/etc/fail2ban/jail.d");
    d.sort();
    for n in d.iter().filter(|n| n.ends_with(".conf")) {
        add(format!("/etc/fail2ban/jail.d/{n}"));
    }
    add("/etc/fail2ban/jail.local".into());
    for n in d.iter().filter(|n| n.ends_with(".local")) {
        add(format!("/etc/fail2ban/jail.d/{n}"));
    }
    v
}

/// What fail2ban's page shows.
#[derive(Clone, Debug, Default, Serialize)]
pub struct F2b {
    pub installed: bool,
    pub running: bool,
    /// The jails running now, with their counters.
    pub jails: Vec<Jail>,
    /// Every jail section the configuration defines, and whether it is turned on.
    pub sections: Vec<(String, bool)>,
    /// Why the running jails couldn't be read, if they couldn't.
    pub error: String,
}

/// Read fail2ban's page.
pub fn fail2ban(ctx: &Ctx) -> F2b {
    let installed = ctx.have("fail2ban-client");
    let running = unit(ctx, "fail2ban.service").is_some_and(|(_, a)| a == "active");
    let mut f = F2b { installed, running, sections: parse_jail_sections(&jail_files(ctx)), ..F2b::default() };
    if !installed || !running {
        return f;
    }
    let o = ctx.cmd(&["fail2ban-client", "status"]);
    if !o.ok() {
        f.error = if ctx.is_root { o.reason() } else { "run as root to read the jails (fail2ban's socket is root's)".into() };
        return f;
    }
    f.jails = parse_jail_list(&o.out).into_iter().map(|j| parse_jail(&j, &ctx.cmd(&["fail2ban-client", "status", &j]).out)).collect();
    f
}

fn fail2ban_row(ctx: &Ctx) -> Overview {
    let f = fail2ban(ctx);
    let u = unit(ctx, "fail2ban.service");
    let mut o = Overview { tool: Tool::Fail2ban, health: Health::Missing, installed: f.installed, state: "not installed".into(), rules: String::new(), boot: boot_word(&u) };
    if !f.installed {
        return o;
    }
    let banned: u64 = f.jails.iter().map(|j| j.banned_now).sum();
    (o.health, o.state) = match (f.running, f.jails.len()) {
        (false, _) => (Health::Partial, "installed, not running".into()),
        (true, 0) if !f.error.is_empty() => (Health::Partial, "running".into()),
        (true, 0) => (Health::Partial, "running, but no jail is on".into()),
        (true, _) => (Health::Good, "running".into()),
    };
    o.rules = if !f.error.is_empty() {
        f.error.clone()
    } else if f.running {
        format!("{} jail{} on, {banned} address{} banned now", f.jails.len(), if f.jails.len() == 1 { "" } else { "s" }, if banned == 1 { "" } else { "es" })
    } else {
        format!("{} of {} jails turned on in the configuration", f.sections.iter().filter(|s| s.1).count(), f.sections.len())
    };
    o
}

/// The panel's file for one jail: jail.d/*.local files are read last, so its word wins.
pub fn jail_dropin(name: &str) -> String {
    format!("/etc/fail2ban/jail.d/60-ctrlpanel-{name}.local")
}

/// Whether a jail name is safe to put in a file name and a section header.
fn valid_jail(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && !name.starts_with('.')
}

/// Where SSH logins are logged as files, if they are: without one, sshd's jail must read the
/// journal (backend = systemd; Debian bug #1037437: on bookworm the default sshd jail fails
/// without rsyslog).
fn auth_log(ctx: &Ctx) -> Option<&'static str> {
    ["/var/log/auth.log", "/var/log/secure"].into_iter().find(|p| ctx.exists(p))
}

/// The text of the panel's jail file.
pub fn jail_text(name: &str, on: bool, journal: bool) -> String {
    let mut s = format!("# Managed by ctrlpanel.\n[{name}]\nenabled = {}\n", if on { "true" } else { "false" });
    if on && journal {
        s.push_str("backend = systemd\n");
    }
    s
}

/// Turn a jail on or off with the panel's jail.d file, test the configuration, reload, and (on)
/// check that the jail runs. A rollback removes the file and reloads.
pub fn jail_plan(ctx: &Ctx, name: &str, on: bool) -> Result<Plan, String> {
    if !valid_jail(name) {
        return Err(format!("{} isn't a jail name", sanitize(name)));
    }
    if !ctx.have("fail2ban-client") {
        return Err("fail2ban isn't installed".into());
    }
    if on && !parse_jail_sections(&jail_files(ctx)).iter().any(|(n, _)| n == name) {
        return Err(format!("fail2ban's configuration has no jail named {name}"));
    }
    let journal = name == "sshd" && auth_log(ctx).is_none();
    let mut plan = Plan::new(format!("Turn fail2ban's {name} jail {}", if on { "on" } else { "off" }), "controls").step(Step::Write { path: jail_dropin(name), content: jail_text(name, on, journal), mode: 0o644 });
    plan.steps.push(Step::check(&["sh", "-c", F2B_TEST]));
    plan.steps.push(Step::run(&["fail2ban-client", "reload"]));
    if on {
        plan.steps.push(Step::check(&["fail2ban-client", "status", name]));
    }
    plan.after.push(owned(&["fail2ban-client", "reload"]));
    if journal {
        plan.notes.push("no auth.log or secure log here: the jail reads the journal (backend = systemd)".into());
    }
    Ok(plan)
}

/// `fail2ban-client -t`, its ERROR lines (without their time stamps) on stderr so a failure
/// says what is wrong rather than repeating the warnings it also prints.
const F2B_TEST: &str = "out=$(fail2ban-client -t 2>&1); rc=$?; [ $rc -eq 0 ] || printf '%s\\n' \"$out\" | grep ERROR | sed 's/.*ERROR *//' >&2; exit $rc";

/// Let an address in again.
pub fn unban_plan(jail: &str, ip: &str) -> Result<Plan, String> {
    if !valid_jail(jail) || ip.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("{} in {} isn't an address in a jail", sanitize(ip), sanitize(jail)));
    }
    crate::sys::diag::ban_is_there(jail, ip, &crate::util::run(&["fail2ban-client", "status", jail]))?;
    Ok(Plan::new(format!("Unban {ip} in fail2ban's {jail} jail"), "controls").step(Step::run_undo(&["fail2ban-client", "set", jail, "unbanip", ip], &["fail2ban-client", "set", jail, "banip", ip])))
}

/// Install fail2ban with the sshd jail on (reading the journal where there is no auth log) and
/// start it. The RHEL family has it in EPEL only.
pub fn fail2ban_install_plan(ctx: &Ctx) -> Result<Plan, String> {
    let mut pkgs = vec!["fail2ban"];
    if ctx.family == Family::Debian {
        // the systemd backend needs it, and Debian 12 only recommends it (bug #1037437)
        pkgs.push("python3-systemd");
    }
    if ctx.family == Family::Rhel && !ctx.installed().contains("fail2ban") {
        // dnf refreshes expired metadata first: EPEL's alone can take more than the usual 30 s
        let o = ctx.cmd_metadata(&["dnf", "-q", "list", "--available", "fail2ban"]);
        if !o.ok() {
            let text = format!("{} {}", o.out, o.err);
            let fedora = ctx.file("/etc/os-release").is_some_and(|t| t.lines().any(|l| l.trim() == "ID=fedora" || l.trim() == "ID=\"fedora\""));
            return Err(if !text.contains("No match") {
                format!("the package repositories couldn't be read, so fail2ban can't be installed now: {}", o.reason())
            } else if fedora {
                "fail2ban isn't in the enabled repositories (Fedora has it in fedora and updates: Packages › Repositories)".into()
            } else {
                "fail2ban isn't in this system's repositories: on RHEL and its rebuilds it comes from EPEL (Packages › Repositories)".into()
            });
        }
    }
    let mut plan = install_steps(ctx, &pkgs, "Install fail2ban")?;
    if ctx.have("sshd") || ctx.exists("/usr/sbin/sshd") {
        plan.steps.push(Step::Write { path: jail_dropin("sshd"), content: jail_text("sshd", true, auth_log(ctx).is_none()), mode: 0o644 });
    }
    plan.steps.push(crate::sys::systemd::start_step("fail2ban.service", crate::sys::systemd::now(ctx, "fail2ban.service")));
    // the service counts as started before the server listens (Type=simple): give it time to
    // answer (Debian 12: the first ping came 7 ms before "Server ready")
    plan.steps.push(Step::check(&["sh", "-c", "i=0; until fail2ban-client ping >/dev/null 2>&1; do i=$((i+1)); [ $i -ge 30 ] && exec fail2ban-client ping; sleep 1; done"]));
    plan.notes.push("addresses that fail to log in 5 times within 10 minutes are banned for 10 minutes (jail.conf's defaults); your own addresses are never banned (ignoreself)".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- AIDE

/// AIDE's configuration file on this machine.
fn aide_conf(ctx: &Ctx) -> Option<&'static str> {
    ["/etc/aide/aide.conf", "/etc/aide.conf"].into_iter().find(|p| ctx.exists(p))
}

/// The database AIDE checks against and the one --init and --update write, on this machine:
/// compressed on the RHEL family (RHEL 9 Security hardening guide), plain on Debian (aideinit(8)).
fn aide_dbs(ctx: &Ctx) -> (&'static str, &'static str) {
    if ctx.family == Family::Debian || ctx.exists("/var/lib/aide/aide.db") { ("/var/lib/aide/aide.db", "/var/lib/aide/aide.db.new") } else { ("/var/lib/aide/aide.db.gz", "/var/lib/aide/aide.db.new.gz") }
}

/// The argv of an AIDE command with the configuration file named (Debian's is in /etc/aide).
fn aide_argv(ctx: &Ctx, what: &str) -> Vec<String> {
    let mut v = owned(&["aide"]);
    if let Some(c) = aide_conf(ctx) {
        v.push(format!("--config={c}"));
    }
    v.push(what.to_string());
    v
}

/// One selection line of aide.conf: what it watches (or skips) and with which attributes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AideRule {
    /// The path regex with its prefix: "/etc", "!/var/log/.*", "=/home".
    pub path: String,
    /// The group or attributes after it.
    pub group: String,
    /// The file it is in.
    pub file: String,
}

/// aide.conf's selection lines: regular (/), negative (!) and equal (=) (aide.conf(5)).
pub fn parse_aide_rules(file: &str, text: &str) -> Vec<AideRule> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/') || l.starts_with('!') || l.starts_with('='))
        .map(|l| {
            let mut w = l.split_whitespace();
            AideRule { path: sanitize(w.next().unwrap_or("")), group: sanitize(&w.collect::<Vec<_>>().join(" ")), file: file.to_string() }
        })
        .collect()
}

/// What AIDE's page shows.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AidePage {
    pub installed: bool,
    pub conf: String,
    /// The database: path, when written (seconds since 1970), size.
    pub db: Option<(String, i64, u64)>,
    /// What runs the check regularly, if anything.
    pub scheduled: Option<String>,
    /// The last scheduled check's result lines, from the journal.
    pub last: Vec<String>,
    /// What it watches.
    pub rules: Vec<AideRule>,
}

/// Read AIDE's page.
pub fn aide_page(ctx: &Ctx) -> AidePage {
    let installed = ctx.have("aide");
    let mut p = AidePage { installed, ..AidePage::default() };
    let Some(conf) = aide_conf(ctx) else { return p };
    p.conf = conf.into();
    let mut files = vec![conf.to_string()];
    // Debian splits the selection lines into aide.conf.d
    let mut d = ctx.list("/etc/aide/aide.conf.d");
    d.sort();
    files.extend(d.into_iter().map(|n| format!("/etc/aide/aide.conf.d/{n}")));
    for f in files {
        p.rules.extend(parse_aide_rules(&f, &ctx.file(&f).unwrap_or_default()));
    }
    let (db, _) = aide_dbs(ctx);
    p.db = std::fs::metadata(ctx.root.p(db)).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        (db.to_string(), m.mtime(), m.len())
    });
    p.scheduled = security::pro::aide_scheduled(ctx);
    if let Some(s) = &p.scheduled
        && s.ends_with(".timer")
    {
        let svc = s.replace(".timer", ".service");
        let o = ctx.cmd(&["journalctl", "-u", &svc, "-n", "40", "--no-pager", "-o", "cat"]);
        p.last = o.out.lines().filter(|l| l.contains("AIDE") || l.contains("entries") || l.contains("match")).map(sanitize).take(8).collect();
    }
    p
}

fn aide_row(ctx: &Ctx) -> Overview {
    let p = aide_page(ctx);
    let mut o = Overview { tool: Tool::Aide, health: Health::Missing, installed: p.installed, state: "not installed".into(), rules: String::new(), boot: String::new() };
    if !p.installed {
        return o;
    }
    o.boot = p.scheduled.clone().map(|s| format!("checked by {s}")).unwrap_or_else(|| "no scheduled check".into());
    o.rules = format!("{} selection lines", p.rules.len());
    (o.health, o.state) = match (&p.db, &p.scheduled) {
        (None, _) => (Health::Partial, "installed, no database yet (initialise it)".into()),
        (Some((_, t, _)), Some(_)) => (Health::Good, format!("database from {}", crate::util::fmt_local(*t))),
        (Some((_, t, _)), None) => (Health::Partial, format!("database from {}, but nothing checks against it", crate::util::fmt_local(*t))),
    };
    if ctx.in_container {
        o.state.push_str(" (a container is usually checked from its image)");
    }
    o
}

/// What `aide --check` found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AideReport {
    /// Its exit code: 0 to 7 is 1 (added) + 2 (removed) + 4 (changed); 14 and up is an error
    /// (aide(1), EXIT STATUS).
    pub code: i32,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    /// The summary lines ("Total number of entries", "Added entries"...).
    pub summary: Vec<String>,
}

/// `aide --check`'s report: the entries under its Added, Removed and Changed headings
/// ("f++++++++++++++++: /etc/x", "f   ...    .C... : /etc/passwd").
pub fn parse_aide_report(code: i32, out: &str) -> AideReport {
    let mut r = AideReport { code, ..AideReport::default() };
    let mut sect = "";
    for l in out.lines() {
        let t = l.trim();
        match t {
            "Added entries:" => sect = "added",
            "Removed entries:" => sect = "removed",
            "Changed entries:" => sect = "changed",
            "Detailed information about changes:" => sect = "",
            _ => {}
        }
        if t.starts_with("Total number of entries") || t.starts_with("Added entries") && t.contains(char::is_numeric) || t.starts_with("Removed entries") && t.contains(char::is_numeric) || t.starts_with("Changed entries") && t.contains(char::is_numeric) || t.starts_with("AIDE found") || t.contains("match AIDE database") {
            r.summary.push(sanitize(t));
            continue;
        }
        if let Some((_, path)) = t.split_once(": /").filter(|(a, _)| !a.contains(' ') || a.chars().next().is_some_and(|c| "fdlbcps".contains(c))) {
            let path = format!("/{}", sanitize(path.trim()));
            match sect {
                "added" => r.added.push(path),
                "removed" => r.removed.push(path),
                "changed" => r.changed.push(path),
                _ => {}
            }
        }
    }
    r
}

/// Run `aide --check` (minutes on a large system; it only reads).
pub fn aide_check(ctx: &Ctx) -> Result<AideReport, String> {
    if !ctx.have("aide") {
        return Err("AIDE isn't installed".into());
    }
    let argv = aide_argv(ctx, "--check");
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = crate::util::run_timeout(&refs, std::time::Duration::from_secs(3600));
    if o.code >= 14 || o.code < 0 {
        return Err(format!("aide --check failed ({}): {}", o.code, o.reason()));
    }
    Ok(parse_aide_report(o.code, &o.out))
}

/// Accept the system as it is now as AIDE's new baseline: build a new database and put it in
/// place of the old one, which is kept as a copy so a rollback puts it back. Debian's aideinit
/// does the build and the move; elsewhere `aide --update` writes the new database, whose exit
/// code 0 to 7 only says what changed.
pub fn aide_update_plan(ctx: &Ctx) -> Result<Plan, String> {
    if !ctx.have("aide") {
        return Err("AIDE isn't installed".into());
    }
    let (db, new) = aide_dbs(ctx);
    if !ctx.exists(db) {
        return Err(format!("no database at {db} yet: initialise AIDE first (i)"));
    }
    let bak = format!("{db}.ctrlpanel-before");
    let mut plan = Plan::new("Update AIDE's database to the system as it is now", "controls");
    plan.steps.push(Step::Run { argv: owned(&["cp", "-p", db, &bak]), undo: Some(owned(&["mv", "-f", &bak, db])) });
    let build: Vec<String> = if ctx.family == Family::Debian && ctx.have("aideinit") {
        owned(&["aideinit", "-y", "-f"])
    } else {
        let upd = aide_argv(ctx, "--update").join(" ");
        owned(&["sh", "-c", &format!("{upd}; rc=$?; [ $rc -lt 14 ] && mv -f {new} {db}")])
    };
    plan.steps.push(Step::Run { argv: build, undo: None });
    plan.notes.push("every change since the last database becomes part of the baseline: run a check first (c) and update only when each change is expected".into());
    plan.notes.push(format!("the old database stays at {bak} until the next update"));
    Ok(plan)
}

/// Install AIDE, build its first database and schedule a daily check (the int-aide fix).
pub fn aide_install_plan(ctx: &Ctx) -> Result<Plan, String> {
    let c = catalog::all().into_iter().find(|c| c.id == "int-aide").ok_or("the int-aide check is missing")?;
    let mut p = security::pro::aide_fix(ctx, &c, &security::Finding::fail(""))?;
    p.title = "Install AIDE, build its database and schedule a daily check".into();
    p.notes.push("the first database takes minutes on a large system".into());
    Ok(p)
}

/// Install auditd and start it (the log-auditd fix).
pub fn auditd_install_plan(ctx: &Ctx) -> Result<Plan, String> {
    if ctx.in_container {
        return Err("a container shares its host's audit system: install auditd on the host".into());
    }
    let c = catalog::all().into_iter().find(|c| c.id == "log-auditd").ok_or("the log-auditd check is missing")?;
    let mut p = security::checks::auditd_fix(ctx, &c, &security::Finding::fail(""))?;
    p.title = "Install and start auditd".into();
    p.notes.push("with no rules auditd records little: add a sample rule set from its page next".into());
    Ok(p)
}

/// The install offer for a tool.
pub fn install_plan(ctx: &Ctx, t: Tool) -> Result<Plan, String> {
    match t {
        Tool::Auditd => auditd_install_plan(ctx),
        Tool::AppArmor => apparmor_install_plan(ctx),
        Tool::Selinux => Err(if ctx.family == Family::Rhel { "SELinux is part of the RHEL family: set its mode in Controls › SELinux".into() } else { "the panel manages SELinux on the RHEL family only; this family uses AppArmor".into() }),
        Tool::Fail2ban => fail2ban_install_plan(ctx),
        Tool::Aide => aide_install_plan(ctx),
    }
}

/// Every control's overview row.
pub fn overview(ctx: &Ctx) -> Vec<Overview> {
    vec![auditd_row(ctx), apparmor_row(ctx), selinux_row(ctx), fail2ban_row(ctx), aide_row(ctx)]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fail2ban-client's status output as fail2ban 1.0.2 (Ubuntu 24.04) prints it.
    #[test]
    fn fail2ban_status() {
        let list = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n";
        assert_eq!(parse_jail_list(list), vec!["sshd", "nginx-http-auth"]);
        assert!(parse_jail_list("Status\n|- Number of jail:\t0\n`- Jail list:\t\n").is_empty());
        let j = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t1\n|  |- Total failed:\t6\n|  `- Journal matches:\t_SYSTEMD_UNIT=sshd.service + _COMM=sshd\n`- Actions\n   |- Currently banned:\t1\n   |- Total banned:\t1\n   `- Banned IP list:\t172.17.0.4 2001:db8::7\n";
        let j = parse_jail("sshd", j);
        assert_eq!((j.failed_now, j.failed_total, j.banned_now, j.banned_total), (1, 6, 1, 1));
        assert_eq!(j.banned, vec!["172.17.0.4", "2001:db8::7"]);
        assert!(j.watches.starts_with("_SYSTEMD_UNIT=sshd.service"));
    }

    /// Jail sections in fail2ban's reading order: a later file's enabled wins; DEFAULT and
    /// INCLUDES aren't jails.
    #[test]
    fn jail_sections() {
        let files = vec![
            ("/etc/fail2ban/jail.conf".to_string(), "[INCLUDES]\nbefore = paths-debian.conf\n[DEFAULT]\nenabled = false\n[sshd]\nport = ssh\n[nginx-http-auth]\nport = http,https\n".to_string()),
            ("/etc/fail2ban/jail.d/defaults-debian.conf".into(), "[sshd]\nenabled = true\n".into()),
            ("/etc/fail2ban/jail.d/60-ctrlpanel-sshd.local".into(), "# x\n[sshd]\nenabled = false\n".into()),
        ];
        assert_eq!(parse_jail_sections(&files), vec![("sshd".to_string(), false), ("nginx-http-auth".to_string(), false)]);
    }

    /// The panel's jail file and the plans' guards.
    #[test]
    fn jail_files_and_plans() {
        assert_eq!(jail_text("sshd", true, true), "# Managed by ctrlpanel.\n[sshd]\nenabled = true\nbackend = systemd\n");
        assert_eq!(jail_text("sshd", false, true), "# Managed by ctrlpanel.\n[sshd]\nenabled = false\n");
        assert!(!valid_jail("../x") && !valid_jail("a]b") && valid_jail("nginx-http-auth"));
        assert!(unban_plan("sshd", "203.0.113.9").is_ok());
        assert!(unban_plan("sshd", "203.0.113.9; rm").is_err());
        let p = format!("{:?}", unban_plan("sshd", "2001:db8::1").unwrap());
        assert!(p.contains("unbanip") && p.contains("banip"), "{p}");
    }

    /// Sample headers, rule counts and the warnings that matter.
    #[test]
    fn audit_samples() {
        let stig = "## This file contains the a sample audit configuration intended to\n## meet the STIG requirements.\n##\n## This file should be saved as /etc/audit/rules.d/30-stig.rules.\n\n-a always,exit -F arch=b64 -S adjtimex -F key=time-change\n# comment\n-w /etc/localtime -p wa -k time-change\n";
        assert!(rules_about(stig).starts_with("This file contains the a sample audit configuration"), "{}", rules_about(stig));
        assert_eq!(rule_count(stig), 2);
        assert!(sample_warning("30-stig.rules", stig).unwrap().contains("main policy"));
        assert!(sample_warning("99-finalize.rules", "## Make the configuration immutable\n#-e 2\n").unwrap().contains("commented out"));
        assert!(sample_warning("99-finalize.rules", "-e 2\n").unwrap().contains("locks the rules"));
        assert!(sample_warning("10-no-audit.rules", "-e 0\n").unwrap().contains("off"));
        assert!(sample_warning("43-module-load.rules", "-a always,exit -S init_module\n").is_none());
        assert_eq!(parse_audit_status("enabled 2\nfailure 1\npid 812\nlost 0\n")[0], ("enabled".to_string(), "2".to_string()));
        assert!(never_task("-a task,never") && never_task("-a  never,task") && !never_task("-a always,exit -S execve"));
    }

    /// Rules as auditctl -l prints them on Fedora 44 (audit 4.1.4) with the STIG set and
    /// Fedora's audit.rules loaded: a watch comes out as an exit rule with the system calls its
    /// permission covers (cut short here), a path and a perm.
    const FEDORA_STIG: &str = "-a never,task
-a always,exit -F arch=b32 -S stime,settimeofday,adjtimex -F key=time-change
-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=time-change
-a always,exit -F arch=b32 -S open,creat,link,unlink,mknod,chmod,lchown,rename -F path=/etc/localtime -F perm=wa -F key=time-change
-a always,exit -F arch=b32 -S open,creat,link,unlink,mknod,chmod,lchown,rename -F path=/etc/group -F perm=wa -F key=identity
-a always,exit -F arch=b64 -S open,bind,truncate,ftruncate,rename,mkdir,rmdir,creat -F path=/etc/group -F perm=wa -F key=identity
-a always,exit -F arch=b64 -S open,bind,truncate,ftruncate,rename,mkdir,rmdir,creat -F path=/etc/passwd -F perm=wa -F key=identity
-a always,exit -F arch=b32 -S open,creat,truncate,ftruncate,openat,open_by_handle_at,openat2 -F exit=-EACCES -F auid>=1000 -F auid!=-1 -F key=access
-a always,exit -F arch=b64 -S open,truncate,ftruncate,creat,openat,open_by_handle_at,openat2 -F exit=-EPERM -F auid>=1000 -F auid!=-1 -F key=access
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/pkexec -F perm=x -F key=maybe-escalation
-a always,exit -F arch=b64 -S execve -F path=/usr/bin/systemd-run -F perm=x -F auid!=-1 -F key=maybe-escalation
-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=-1 -F key=my_own_key
-a never,exit -F arch=b64 -S rt_sigreturn
-w /etc/motd -p wa";

    fn fedora_page() -> AuditPage {
        let rules: Vec<(String, String)> = FEDORA_STIG.lines().map(|r| (r.to_string(), crate::sys::logging::describe_audit_rule(r))).collect();
        let texts = vec![
            ("30-stig.rules".to_string(), "## identity\n-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=identity\n#-w /x -k access\n-w /etc/sudoers -p wa -k access\n".to_string()),
            ("31-privileged.rules".to_string(), "## generate them\n#find /bin -perm -04000 | awk '{ printf \"-a always,exit -F path=%s\\n\", $1 }'\n".to_string()),
            ("99-finalize.rules".to_string(), "## Make the configuration immutable\n#-e 2\n".to_string()),
            ("audit.rules".to_string(), "-D\n## This suppresses syscall auditing for all tasks.\n-a task,never\n".to_string()),
        ];
        let groups = audit_groups(&rules, &texts, false);
        AuditPage {
            status: parse_audit_status("enabled 1\nfailure 1\npid 874\nrate_limit 0\nbacklog_limit 8192\nlost 3\nbacklog 0\nbacklog_wait_time 60000\nloginuid_immutable 0 unlocked\n"),
            rules,
            rules_from: "loaded in the kernel (auditctl -l)".into(),
            files: texts.iter().map(|(n, t)| RuleFile { name: n.clone(), path: format!("{RULES_D}/{n}"), rules: rule_count(t), ..Default::default() }).collect(),
            groups,
            never_in: vec![format!("{RULES_D}/audit.rules")],
            boot_audit: Some(false),
            idle_files: texts.iter().filter(|(_, t)| idle_rules(t)).map(|(n, _)| n.clone()).collect(),
            ..Default::default()
        }
    }

    /// What was installed before stays after a rollback: fail2ban's plan also names python3-systemd,
    /// which other programs may need, and removing it takes them along.
    #[test]
    fn undoing_an_installation_removes_only_what_it_installed() {
        let list = |l: &str| l.split(' ').map(|p| format!("ii \t{p}\t1.0\n")).collect::<String>();
        let plan = |have: &str| {
            let ctx = Ctx::fake(crate::fsys::Root(std::env::temp_dir().join("ctrlpanel-no-such-root")), Family::Debian, &[("dpkg-query -W -f ${db:Status-Abbrev}\t${binary:Package}\t${Version}\n", 0, &list(have))]);
            install_steps(&ctx, &["fail2ban", "python3-systemd"], "t").unwrap().steps[0].clone()
        };
        let undo = |s: &Step| if let Step::Run { undo: Some(u), .. } = s { u.join(" ") } else { panic!("{s:?}") };
        assert_eq!(undo(&plan("bash dash")), "apt-get -y remove fail2ban python3-systemd");
        assert_eq!(undo(&plan("bash python3-systemd:amd64")), "apt-get -y remove fail2ban");
        // nothing new: nothing to remove
        assert_eq!(undo(&plan("fail2ban python3-systemd")), "true");
    }

    /// auditd's state unread: the summary says why (a container, auditctl missing), and falls
    /// back to root when no reason was recorded.
    #[test]
    fn audit_state_unread_says_why() {
        let line = |p: &AuditPage| audit_summary(p).into_iter().find(|(_, l, _)| l == "Auditing").unwrap().2;
        let p = AuditPage { status_note: "a container can't ask the kernel: auditing belongs to the host".into(), ..Default::default() };
        assert_eq!(line(&p), "unknown: a container can't ask the kernel: auditing belongs to the host");
        assert_eq!(line(&AuditPage::default()), "unknown: the state needs root to read (auditctl -s)");
        assert!(line(&fedora_page()).starts_with("switched on"), "Fedora's rule stops it");
    }

    /// The loaded rules grouped by key: "-a task,never" first and stopping every other group,
    /// watches by path and permission, conditions in words, exclusions last, and where each
    /// key is set.
    #[test]
    fn audit_groups_by_purpose() {
        let p = fedora_page();
        let names: Vec<&str> = p.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["System-call recording turned off", "Clock and time zone changes", "Users, groups and passwords", "Refused file access", "Possible privilege escalation", "My own key", "Rules without a key", "Left out on purpose"]);
        let g = |k: &str| p.groups.iter().find(|g| g.key == k).unwrap();
        assert!(p.groups[0].off && !p.groups[0].dead && p.groups[0].files == ["audit.rules"]);
        assert_eq!(g("time-change").targets, "system calls stime, settimeofday, adjtimex; writes, attribute changes of /etc/localtime");
        assert_eq!(g("identity").targets, "writes, attribute changes of /etc/group, /etc/passwd");
        assert_eq!(g("identity").rules.len(), 3);
        assert_eq!(g("identity").files, ["30-stig.rules"], "a key in a comment doesn't count");
        assert_eq!(g("access").files, ["30-stig.rules"], "-k on a -w line counts");
        assert_eq!(g("access").when, "refused (EACCES, EPERM), by people who logged in (login uid 1000 and up)");
        assert_eq!(g("maybe-escalation").targets, "runs of /usr/bin/pkexec, /usr/bin/systemd-run");
        assert_eq!(g("maybe-escalation").when, "from a login session");
        assert_eq!(g("my_own_key").when, "from a login session, as another user than the caller");
        assert_eq!(p.groups[6].targets, "writes, attribute changes of /etc/motd");
        assert!(p.groups.iter().filter(|g| !g.off && !g.exclusions).all(|g| g.dead), "task,never stops every other rule");
        let last = p.groups.last().unwrap();
        assert!(last.exclusions && !last.dead && last.targets == "system calls rt_sigreturn");
        // without task,never nothing is stopped; with auditing off everything is
        let rest: Vec<(String, String)> = p.rules[1..].to_vec();
        assert!(audit_groups(&rest, &[], false).iter().all(|g| !g.dead));
        assert!(audit_groups(&rest, &[], true).iter().filter(|g| !g.exclusions).all(|g| g.dead));
    }

    /// The summary says what matters first: auditing on, recording stopped (with the fix key),
    /// lost records, an empty privileged file.
    #[test]
    fn audit_summary_words() {
        let p = fedora_page();
        let s = audit_summary(&p);
        let line = |l: &str| s.iter().find(|(_, x, _)| x == l).map(|(t, _, v)| (*t, v.clone())).unwrap_or_else(|| panic!("no {l} in {s:?}"));
        assert!(line("Auditing").0 == Tone::Warn && line("Auditing").1.contains("a rule stops it"));
        let (t, v) = line("Recording");
        assert_eq!(t, Tone::Bad);
        assert!(v.contains("-a task,never") && v.contains("/etc/audit/rules.d/audit.rules") && v.contains("all 12 rules") && v.contains("e turns"), "{v}");
        assert_eq!(line("Lost").0, Tone::Bad);
        assert!(line("Lost").1.starts_with("3 records dropped"));
        // the same with the rules locked: nothing is recorded, and nobody can change that before a reboot
        let locked = AuditPage { status: parse_audit_status("enabled 2\n"), ..fedora_page() };
        assert!(audit_summary(&locked).iter().any(|(t, l, v)| *t == Tone::Bad && l == "Auditing" && v.contains("a rule stops it") && v.contains("locked until reboot")));
        assert!(line("Empty files").1.starts_with("31-privileged.rules holds") && line("Empty files").1.contains("p generates"), "settings-only files aren't empty");
        assert!(line("Early boot").1.contains("audit=1"));
        assert!(line("Login IDs").1.contains("can change"));
        // healthy: no task,never, nothing lost, locked
        let mut q = fedora_page();
        q.rules.remove(0);
        q.groups = audit_groups(&q.rules, &[], false);
        q.status = parse_audit_status("enabled 2\nfailure 2\nlost 0\nbacklog 0\nbacklog_limit 8192\nloginuid_immutable 1 locked\n");
        q.files.clear();
        let s = audit_summary(&q);
        assert!(s.iter().all(|(t, l, _)| *t != Tone::Bad || l == "Early boot"), "{s:?}");
        assert!(s.iter().any(|(_, l, v)| l == "Recording" && v.starts_with("12 rules for 6 purposes")), "{s:?}");
        assert!(s.iter().any(|(_, l, v)| l == "Auditing" && v.contains("locked")));
    }

    /// Turning recording back on comments the rule out where it is and loads the rules; the
    /// privileged-program rules cover both ABIs.
    #[test]
    fn audit_fix_plans() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-controls-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = crate::fsys::Root(dir);
        root.write_atomic("/etc/audit/rules.d/audit.rules", b"-D\n-a task,never\n", 0o640, None).unwrap();
        root.write_atomic("/etc/login.defs", b"UID_MIN                  1000\n", 0o644, None).unwrap();
        root.write_atomic("/usr/bin/.keep", b"", 0o644, None).unwrap();
        let ctx = Ctx::fake(
            root,
            Family::Rhel,
            &[
                ("auditctl -s", 0, "enabled 1\n"),
                ("find /usr/bin -xdev -type f -perm /6000", 0, "/usr/bin/passwd\n/usr/bin/su\n"),
                ("getcap -r /usr/bin", 0, "/usr/bin/newuidmap cap_setuid=ep\n/usr/bin/su = cap_x+ep\n"),
            ],
        );
        let p = fedora_page();
        let plan = syscalls_on_plan(&ctx, &p).unwrap();
        let d = format!("{:?}", plan.steps);
        assert!(d.contains("#-a task,never") && d.contains("augenrules"), "{d}");
        assert!(plan.notes.iter().any(|n| n.contains("restart")));
        let mut none = p.clone();
        none.never_in.clear();
        assert!(syscalls_on_plan(&ctx, &none).unwrap_err().contains("loaded by hand"));
        let plan = privileged_rules_plan(&ctx).unwrap();
        assert_eq!(plan.title, "Record the 3 privileged programs being run");
        let d = format!("{:?}", plan.steps);
        assert!(d.contains("arch=b32 -F path=/usr/bin/newuidmap -F perm=x -F auid>=1000 -F auid!=unset -F key=privileged") && d.contains("arch=b64 -F path=/usr/bin/su"), "{d}");
        assert_eq!(privileged_rules(&["/usr/bin/su".into()], "500").lines().filter(|l| l.starts_with("-a")).count(), 2);
    }

    /// aide.conf selection lines, and a check's report as AIDE 0.18 writes it.
    #[test]
    fn aide_rules_and_report() {
        let conf = "# comment\n@@define DBDIR /var/lib/aide\nNORMAL = p+i+n+u+g+s+m+c+acl+selinux+xattrs+sha512\n/boot   NORMAL\n!/var/log/.*\n=/home DIR\n";
        let r = parse_aide_rules("/etc/aide.conf", conf);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].path.as_str(), r[0].group.as_str()), ("/boot", "NORMAL"));
        assert_eq!(r[1].path, "!/var/log/.*");
        let out = "Start timestamp: 2026-12-11 19:30:00 +0000 (AIDE 0.18.6)\nAIDE found differences between database and filesystem!!\n\nSummary:\n  Total number of entries:\t3210\n  Added entries:\t\t1\n  Removed entries:\t\t0\n  Changed entries:\t\t1\n\n---------------------------------------------------\nAdded entries:\n---------------------------------------------------\n\nf++++++++++++++++: /etc/rp-new\n\n---------------------------------------------------\nChanged entries:\n---------------------------------------------------\n\nf   ...    .C... : /etc/passwd\n\n---------------------------------------------------\nDetailed information about changes:\n---------------------------------------------------\n\nFile: /etc/passwd\n  SHA512    : abc | def\n";
        let rep = parse_aide_report(5, out);
        assert_eq!(rep.added, vec!["/etc/rp-new"]);
        assert_eq!(rep.changed, vec!["/etc/passwd"]);
        assert!(rep.removed.is_empty());
        assert!(rep.summary.iter().any(|s| s.starts_with("AIDE found differences")));
        assert!(rep.summary.iter().any(|s| s.starts_with("Total number of entries")));
    }
}
