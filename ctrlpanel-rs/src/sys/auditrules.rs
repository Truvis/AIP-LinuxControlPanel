// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! auditd rules the panel writes: the default file every single rule goes to, rules built from
//! a form (a file or folder watched, a program run, system calls), rules picked one at a time
//! from a sample set, and ctrlpanel's own sample sets, one per kind of attack, every rule with a
//! comment saying what it catches.
//!
//! | What | How | Reference |
//! |---|---|---|
//! | where rules live | /etc/audit/rules.d/*.rules, merged in name order into audit.rules and loaded by augenrules --load | augenrules(8) |
//! | a watch | `-a always,exit -F path=P` (or `dir=` for a tree) `-F perm=rwxa -F key=K`; the older `-w P -p rwxa -k K` means the same | auditctl(8), audit.rules(7) |
//! | a system-call rule | `-a always,exit -F arch=b64 -S call[,call] [-F field=value...] -F key=K`, once per ABI (b32 for 32-bit programs on a 64-bit kernel) | auditctl(8) |
//! | who did it | `auid` is the login uid, kept across su and sudo; unset (4294967295) for services started at boot | auditctl(8) FIELDS, pam_loginuid(8) |
//! | a call this machine lacks | a rule naming one fails to load, and the rules after it with it: `ausyscall ARCH NAME --exact` says which exist | ausyscall(8) |

use crate::engine::{Plan, Step, owned};
use crate::security::Ctx;

/// The default rules file: every rule added on its own, from the form or picked from a sample,
/// goes here. It sorts after the base and policy files (10-, 30-) and before 99-finalize, which
/// may lock the rules (-e 2).
pub const CUSTOM: &str = "/etc/audit/rules.d/50-ctrlpanel-custom.rules";

/// The default file's header, written when it is made.
pub const CUSTOM_HEADER: &str = "## ctrlpanel's own audit rules: each one added from Security > Controls > auditd
## (n builds one; Samples > r picks them from a sample set) or with
## `ctrlpanel controls auditd rule add|watch|pick`. The comment above a rule says what it
## catches; `ausearch -k KEY -i` finds what it recorded. augenrules loads this file with the
## others in /etc/audit/rules.d, in name order.
";

/// A rule of a sample set, with the comment lines written right above it.
#[derive(Clone, Debug, PartialEq)]
pub struct SampleRule {
    /// The comment lines above the rule, without their #.
    pub comment: Vec<String>,
    /// The rule line.
    pub rule: String,
    /// Its key (-k K or -F key=K), empty when it has none.
    pub key: String,
    /// The ATT&CK technique IDs its comment names (T1053.003...).
    pub attack: Vec<String>,
    /// The comment marks it as a broad, noisier rule ("broad" or "noisy" in it).
    pub broad: bool,
}

impl SampleRule {
    /// What it catches: the first comment line, without the ATT&CK IDs and source notes.
    pub fn what(&self) -> String {
        let first = self.comment.iter().find(|c| !c.trim().is_empty()).cloned().unwrap_or_default();
        crate::util::sanitize(first.trim())
    }
}

/// The key a rule line records under: `-k K`, `-F key=K` (the last when there are several).
pub fn rule_key(rule: &str) -> String {
    let w: Vec<&str> = rule.split_whitespace().collect();
    let mut key = String::new();
    for (i, t) in w.iter().enumerate() {
        if *t == "-k" {
            key = w.get(i + 1).unwrap_or(&"").to_string();
        } else if let Some(k) = t.strip_prefix("key=")
            && i > 0
            && w[i - 1] == "-F"
        {
            key = k.to_string();
        }
    }
    key
}

/// ATT&CK technique IDs in `text`: T followed by four digits, maybe a sub-technique.
pub fn attack_ids(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i + 5 <= b.len() {
        let start_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if start_ok && b[i] == b'T' && b[i + 1..i + 5].iter().all(u8::is_ascii_digit) {
            let mut end = i + 5;
            if end + 4 <= b.len() && b[end] == b'.' && b[end + 1..end + 4].iter().all(u8::is_ascii_digit) {
                end += 4;
            }
            if end == b.len() || !b[end].is_ascii_alphanumeric() {
                let id = text[i..end].to_string();
                if !out.contains(&id) {
                    out.push(id);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Whether a line is a rule (not blank, not a comment).
fn is_rule(l: &str) -> bool {
    let t = l.trim();
    !t.is_empty() && !t.starts_with('#')
}

/// The rules of a rules file, each with the comment block right above it (a blank line ends a
/// block; a block of section headings far above isn't the rule's own).
pub fn parse_rules(text: &str) -> Vec<SampleRule> {
    let mut out = Vec::new();
    let mut comment: Vec<String> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() {
            comment.clear();
        } else if let Some(c) = t.strip_prefix('#') {
            comment.push(c.trim_start_matches('#').trim().to_string());
        } else {
            let joined = comment.join(" ");
            let lower = joined.to_ascii_lowercase();
            out.push(SampleRule { key: rule_key(t), attack: attack_ids(&joined), broad: lower.contains("broad") || lower.contains("noisy"), comment: std::mem::take(&mut comment), rule: t.to_string() });
        }
    }
    out
}

/// A rule with its words normalised (one space between them), to tell the same rule written
/// differently apart from a new one.
fn norm(rule: &str) -> String {
    rule.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The system calls a rule names (-S a,b -S c).
pub fn rule_calls(rule: &str) -> Vec<String> {
    let w: Vec<&str> = rule.split_whitespace().collect();
    let mut out = Vec::new();
    for (i, t) in w.iter().enumerate() {
        if *t == "-S" {
            out.extend(w.get(i + 1).unwrap_or(&"").split(',').filter(|c| !c.is_empty() && *c != "all").map(str::to_string));
        }
    }
    out
}

/// The ABI a rule names (-F arch=b64), empty for none.
fn rule_arch(rule: &str) -> String {
    rule.split_whitespace().find_map(|t| t.strip_prefix("arch=")).unwrap_or("").to_string()
}

/// `text` fitted to this machine: a rule naming a system call `has(abi, call)` says this machine
/// lacks (open on aarch64, a 32-bit rule where there is no 32-bit ABI) would stop the rules
/// after it loading, so it is commented out with why. Returns the text and the rules left out.
pub fn fit_to_machine(text: &str, has: &dyn Fn(&str, &str) -> bool) -> (String, Vec<String>) {
    let mut out = String::new();
    let mut dropped = Vec::new();
    for l in text.lines() {
        if is_rule(l) {
            let abi = rule_arch(l);
            let abi = if abi.is_empty() { "b64".to_string() } else { abi };
            let missing: Vec<String> = rule_calls(l).into_iter().filter(|c| !has(&abi, c)).collect();
            if !missing.is_empty() {
                out.push_str(&format!("## left out by ctrlpanel: this machine has no {abi} {}\n# {l}\n", missing.join(", ")));
                dropped.push(l.trim().to_string());
                continue;
            }
        }
        out.push_str(l);
        out.push('\n');
    }
    (out, dropped)
}

/// Whether this machine has system call `call` in ABI `abi` (b64 or b32), from ausyscall; true
/// when ausyscall isn't there to ask (auditctl then says what is wrong).
pub fn has_call(abi: &str, call: &str) -> bool {
    if !crate::util::which("ausyscall") {
        return true;
    }
    crate::util::run(&["ausyscall", abi, call, "--exact"]).code == 0
}

/// What the rule form builds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Watch {
    /// A file or a folder (and what is under it): reads, writes, runs, attribute changes.
    Path,
    /// A program being run (a watch with x).
    Program,
    /// System calls, by name.
    Calls,
}

/// Whose actions a rule records.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Who {
    Anyone,
    /// People who logged in (login uid 1000 and up).
    People,
    /// A person acting as root (sudo, su: effective uid 0, login uid 1000 and up).
    RootForPerson,
    /// Services started at boot, with no login uid.
    Services,
}

impl Who {
    /// The form's choices, in order, with what each records.
    pub const CHOICES: [(&'static str, Who); 4] = [("anyone", Who::Anyone), ("people who logged in", Who::People), ("people acting as root", Who::RootForPerson), ("services (no login)", Who::Services)];

    /// The filter fields for it.
    fn fields(self) -> &'static str {
        match self {
            Who::Anyone => "",
            Who::People => " -F auid>=1000 -F auid!=unset",
            Who::RootForPerson => " -F euid=0 -F auid>=1000 -F auid!=unset",
            Who::Services => " -F auid=unset",
        }
    }
}

/// A key for a rule: letters, digits, - and _, at most 64 (ausearch -k finds its records).
pub fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 64 && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A key made from a path: /etc/ssh/sshd_config gives watch_etc_ssh_sshd_config.
pub fn key_for(path: &str) -> String {
    let mut k: String = format!("watch_{}", path.trim_matches('/')).chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    k.truncate(64);
    k
}

/// The rule lines the form describes: `perms` some of r, w, x, a for a path; `calls` comma-
/// separated names for system calls; `abis` the ABIs to write a system-call rule for (b64, and
/// b32 on a machine that runs 32-bit programs).
pub fn build(watch: Watch, target: &str, perms: &str, calls: &str, who: Who, key: &str, abis: &[&str]) -> Result<Vec<String>, String> {
    if !valid_key(key) {
        return Err("Key: letters, digits, - and _ (ausearch -k KEY finds what the rule recorded)".into());
    }
    let target = target.trim();
    let path_ok = |p: &str| p.starts_with('/') && !p.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"');
    match watch {
        Watch::Path | Watch::Program => {
            if !path_ok(target) {
                return Err("Path: an absolute path, without spaces".into());
            }
            let perms: String = if watch == Watch::Program { "x".into() } else { "rwxa".chars().filter(|c| perms.contains(*c)).collect() };
            if perms.is_empty() {
                return Err("tick at least one of read, write, run and attribute changes".into());
            }
            // a folder's watch covers what is under it (dir=); a file's, the file (path=)
            let field = if watch == Watch::Path && std::path::Path::new(target).is_dir() { "dir" } else { "path" };
            Ok(vec![format!("-a always,exit -F {field}={} -F perm={perms}{} -F key={key}", target.trim_end_matches('/'), who.fields())])
        }
        Watch::Calls => {
            let list: Vec<&str> = calls.split([',', ' ']).map(str::trim).filter(|c| !c.is_empty()).collect();
            if list.is_empty() || !list.iter().all(|c| c.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')) {
                return Err("System calls: names such as ptrace or init_module,finit_module".into());
            }
            Ok(abis.iter().map(|a| format!("-a always,exit -F arch={a} -S {}{} -F key={key}", list.join(","), who.fields())).collect())
        }
    }
}

/// The ABIs system-call rules are written for here: b64, and b32 where the kernel runs 32-bit
/// programs (x86_64's i386 ABI, aarch64's arm one) and ausyscall knows its table.
pub fn abis() -> Vec<&'static str> {
    let m = crate::util::run(&["uname", "-m"]).out.trim().to_string();
    if matches!(m.as_str(), "x86_64" | "aarch64" | "ppc64le" | "s390x") && has_call("b32", "exit") { vec!["b64", "b32"] } else { vec!["b64"] }
}

/// Refusals shared by every change to the rules: a container's audit is the host's, and locked
/// rules (-e 2) can't be loaded until reboot.
fn can_change(ctx: &Ctx) -> Result<(), String> {
    if ctx.in_container {
        return Err("a container shares its host's audit system: add rules on the host".into());
    }
    if crate::sys::controls::audit_locked(ctx) {
        return Err("the audit rules are locked until reboot (-e 2): nothing can be loaded before then".into());
    }
    Ok(())
}

/// The plan that appends rules to the default file and loads the rules: each with its comment
/// lines, under a line saying where it came from. Rules already in the file are left out; none
/// left is refused.
pub fn add_rules_plan(ctx: &Ctx, existing: Option<&str>, rules: &[SampleRule], source: &str) -> Result<Plan, String> {
    can_change(ctx)?;
    let mut text = existing.map(str::to_string).unwrap_or_else(|| CUSTOM_HEADER.to_string());
    let have: Vec<String> = text.lines().filter(|l| is_rule(l)).map(norm).collect();
    let new: Vec<&SampleRule> = rules.iter().filter(|r| !have.contains(&norm(&r.rule))).collect();
    if new.is_empty() {
        return Err(if rules.len() == 1 { format!("{CUSTOM} has that rule already") } else { format!("{CUSTOM} has those rules already") });
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("\n## {source}\n"));
    for r in &new {
        for c in &r.comment {
            text.push_str(&format!("# {c}\n"));
        }
        text.push_str(&r.rule);
        text.push('\n');
    }
    let what = if new.len() == 1 { format!("rule {}", if new[0].key.is_empty() { norm(&new[0].rule) } else { new[0].key.clone() }) } else { format!("{} rules", new.len()) };
    let mut plan = Plan::new(format!("Add audit {what}"), "controls").step(Step::Write { path: CUSTOM.into(), content: text, mode: 0o640 });
    load_steps(&mut plan);
    let keys: Vec<&str> = new.iter().map(|r| r.key.as_str()).filter(|k| !k.is_empty()).collect();
    if !keys.is_empty() {
        let mut k = keys.clone();
        k.dedup();
        plan.notes.push(format!("ausearch -k {} -i shows what {} recorded", k[0], if k.len() == 1 { "it" } else { "each key" }));
    }
    if rules.len() > new.len() {
        plan.notes.push(format!("{} already in {CUSTOM}: left as they are", rules.len() - new.len()));
    }
    Ok(plan)
}

/// The load that follows a change: augenrules merges rules.d and loads it; a rule the kernel
/// refuses makes it fail, and the change is rolled back and the old rules loaded again.
fn load_steps(plan: &mut Plan) {
    plan.steps.push(Step::run(&["augenrules", "--load"]));
    plan.after.push(owned(&["augenrules", "--load"]));
    plan.notes.push("augenrules merges /etc/audit/rules.d in name order and loads it (augenrules(8)); if the kernel refuses a rule, the change is rolled back".into());
}

/// The plan that takes a rule, and the comment block right above it, out of the default file.
pub fn remove_rule_plan(ctx: &Ctx, text: &str, rule: &str) -> Result<Plan, String> {
    can_change(ctx)?;
    let lines: Vec<&str> = text.lines().collect();
    let at = lines.iter().position(|l| is_rule(l) && norm(l) == norm(rule)).ok_or_else(|| format!("{CUSTOM} doesn't have that rule (it was added another way: Files shows where)"))?;
    // the comments right above it are its own
    let mut from = at;
    while from > 0 && lines[from - 1].trim_start().starts_with('#') && !lines[from - 1].trim_start().starts_with("##") {
        from -= 1;
    }
    let mut kept: Vec<&str> = lines[..from].to_vec();
    kept.extend(&lines[at + 1..]);
    let mut out = kept.join("\n");
    out.push('\n');
    let key = rule_key(rule);
    let mut plan = Plan::new(format!("Remove audit rule {}", if key.is_empty() { norm(rule) } else { key }), "controls").step(Step::Write { path: CUSTOM.into(), content: out, mode: 0o640 });
    load_steps(&mut plan);
    Ok(plan)
}

/// The plan that adds a sample set as a file of its own in rules.d (fitted to this machine).
pub fn add_set_plan(ctx: &Ctx, set: &Set, files: &[String], has: &dyn Fn(&str, &str) -> bool) -> Result<Plan, String> {
    can_change(ctx)?;
    if files.iter().any(|f| f == set.file) {
        return Err(format!("{}/{} is already there", crate::sys::controls::RULES_D, set.file));
    }
    let (text, dropped) = fit_to_machine(set.text, has);
    let mut plan = Plan::new(format!("Add the {} audit rules ({})", set.title, set.file), "controls").step(Step::Write { path: format!("{}/{}", crate::sys::controls::RULES_D, set.file), content: text, mode: 0o640 });
    load_steps(&mut plan);
    plan.notes.push(format!("{}: {}", set.title, set.noise));
    if !dropped.is_empty() {
        plan.notes.push(format!("{} rule{} left out (commented): system calls this machine doesn't have", dropped.len(), if dropped.len() == 1 { "" } else { "s" }));
    }
    Ok(plan)
}

/// One of ctrlpanel's sample sets: rules for one kind of attack.
pub struct Set {
    /// Its file name in rules.d.
    pub file: &'static str,
    /// What it covers, short.
    pub title: &'static str,
    /// How much it records: low, medium or high, with why.
    pub noise: &'static str,
    /// The rules, every one with its comment.
    pub text: &'static str,
}

/// ctrlpanel's sample sets (src/sys/auditrules/), one per kind of attack, in rules.d order.
pub const SETS: &[Set] = &[];

/// A set by its file name or its name without the number and .rules (persistence).
pub fn set(name: &str) -> Option<&'static Set> {
    SETS.iter().find(|s| s.file == name || s.file.trim_end_matches(".rules").split_once("ctrlpanel-").is_some_and(|(_, n)| n == name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rules with their comments, keys and ATT&CK IDs; the comment block is the one right above.
    #[test]
    fn reads_rules_with_their_comments() {
        let text = "## Persistence\n\n# cron jobs: T1053.003 (broad)\n# second line\n-w /etc/crontab -p wa -k T1053_cron\n-a always,exit -F arch=b64 -S init_module -F key=mod\n\n# T1547.006\n-a always,exit -F dir=/etc/modprobe.d -F perm=wa -k modprobe\n";
        let r = parse_rules(text);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].key.as_str(), r[0].attack.clone(), r[0].broad, r[0].comment.len()), ("T1053_cron", vec!["T1053.003".to_string()], true, 2));
        assert_eq!((r[1].key.as_str(), r[1].comment.len()), ("mod", 0));
        assert_eq!(r[2].attack, ["T1547.006"]);
        assert_eq!(r[0].what(), "cron jobs: T1053.003 (broad)");
        assert_eq!(attack_ids("T1055 and T1055.008, not XT1000 or T10000"), ["T1055", "T1055.008"]);
    }

    /// The form's rules.
    #[test]
    fn builds_rules() {
        let b = |w, t, p, c, who, k| build(w, t, p, c, who, k, &["b64", "b32"]);
        assert_eq!(b(Watch::Path, "/etc/hosts", "wa", "", Who::Anyone, "hosts").unwrap(), ["-a always,exit -F path=/etc/hosts -F perm=wa -F key=hosts"]);
        assert_eq!(b(Watch::Path, "/etc/", "wa", "", Who::People, "etc").unwrap(), ["-a always,exit -F dir=/etc -F perm=wa -F auid>=1000 -F auid!=unset -F key=etc"]);
        assert_eq!(b(Watch::Program, "/usr/bin/nc", "", "", Who::Anyone, "nc").unwrap(), ["-a always,exit -F path=/usr/bin/nc -F perm=x -F key=nc"]);
        let c = b(Watch::Calls, "", "", "init_module, finit_module", Who::RootForPerson, "mods").unwrap();
        assert_eq!(c, ["-a always,exit -F arch=b64 -S init_module,finit_module -F euid=0 -F auid>=1000 -F auid!=unset -F key=mods", "-a always,exit -F arch=b32 -S init_module,finit_module -F euid=0 -F auid>=1000 -F auid!=unset -F key=mods"]);
        assert!(b(Watch::Path, "relative", "w", "", Who::Anyone, "k").is_err());
        assert!(b(Watch::Path, "/etc/x", "", "", Who::Anyone, "k").is_err());
        assert!(b(Watch::Calls, "", "", "rm -rf", Who::Anyone, "k").is_err());
        assert!(b(Watch::Path, "/etc/x", "w", "", Who::Anyone, "bad key").is_err());
        assert_eq!(key_for("/etc/ssh/sshd_config"), "watch_etc_ssh_sshd_config");
        assert_eq!(rule_key("-w /etc/x -p wa -k abc"), "abc");
    }

    /// Fitting to a machine: a call it lacks is commented out with why, the rest kept.
    #[test]
    fn fits_to_the_machine() {
        let text = "# open: T1222\n-a always,exit -F arch=b64 -S open,openat -F key=o\n-a always,exit -F arch=b64 -S openat -F key=at\n-w /etc/x -p wa -k w\n";
        let aarch64 = |abi: &str, c: &str| abi == "b64" && c != "open";
        let (out, dropped) = fit_to_machine(text, &aarch64);
        assert_eq!(dropped, ["-a always,exit -F arch=b64 -S open,openat -F key=o"]);
        assert!(out.contains("## left out by ctrlpanel: this machine has no b64 open\n# -a always,exit -F arch=b64 -S open,openat"));
        assert!(out.contains("\n-a always,exit -F arch=b64 -S openat -F key=at\n-w /etc/x -p wa -k w\n"));
    }
}
