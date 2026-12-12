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
//! | AppArmor | /sys/module/apparmor, /sys/kernel/security/apparmor/profiles | install the userspace tools (the profiles are managed in Access control) | apparmor(7) |
//! | SELinux | /sys/fs/selinux/enforce, /etc/selinux/config | (Access control) | selinux(8) |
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
    AuditPage { status: parse_audit_status(&ctx.cmd(&["auditctl", "-s"]).out), rules: a.rules, rules_from: a.rules_from, files, sample_dir, samples, samples_note }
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
        plan.notes.push(format!("{} has \"-a task,never\" (Fedora's default), which turns system-call auditing off: the system-call rules added here record nothing until it is removed (x on the Files list)", f.path));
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
        (false, _) => (Health::Missing, "off in the kernel: Access control › LSMs adds it to lsm= for the next boot".into()),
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
        _ => return Err("the RHEL family uses SELinux (Access control)".into()),
    };
    let mut plan = install_steps(ctx, pkgs, "Install AppArmor")?;
    plan.steps.push(Step::run_undo(&["systemctl", "enable", "--now", "apparmor.service"], &["systemctl", "disable", "apparmor.service"]));
    if ctx.file("/sys/module/apparmor/parameters/enabled").is_none_or(|v| v.trim() != "Y") {
        plan.notes.push("AppArmor is off in this kernel: add it to lsm= in Access control › LSMs and reboot before profiles can load".into());
    }
    Ok(plan)
}

/// A plan that installs `pkgs` (undone by removing them).
fn install_steps(ctx: &Ctx, pkgs: &[&str], title: &str) -> Result<Plan, String> {
    let inst = packages::install_argv(ctx.family, pkgs).ok_or("no supported package manager")?;
    let rm = packages::remove_argv(ctx.family, pkgs).ok_or("no supported package manager")?;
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
        let o = ctx.cmd(&["dnf", "-q", "list", "--available", "fail2ban"]);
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
    plan.steps.push(Step::run_undo(&["systemctl", "enable", "--now", "fail2ban.service"], &["systemctl", "disable", "--now", "fail2ban.service"]));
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
        Tool::Selinux => Err(if ctx.family == Family::Rhel { "SELinux is part of the RHEL family: set its mode in Access control".into() } else { "the panel manages SELinux on the RHEL family only; this family uses AppArmor".into() }),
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
