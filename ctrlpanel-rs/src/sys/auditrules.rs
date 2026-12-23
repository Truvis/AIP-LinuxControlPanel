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
    /// What it catches: the comment up to its ATT&CK IDs, sources and test ("... [T1053.003]
    /// src: N23. test: touch /etc/crontab").
    pub fn what(&self) -> String {
        let all = self.comment.join(" ");
        let cut = [" [T", " [n/a]", " [new]", " src:", " test:"].iter().filter_map(|m| all.find(m)).min().unwrap_or(all.len());
        crate::util::sanitize(all[..cut].trim())
    }

    /// Where the rule comes from, as its comment says ("src: ..."), empty when it doesn't.
    pub fn sources(&self) -> String {
        let all = self.comment.join(" ");
        all.split_once(" src: ").map(|(_, r)| r.split(" test: ").next().unwrap_or(r).trim().trim_end_matches('.').to_string()).unwrap_or_default()
    }

    /// A harmless way to make the rule record something, as its comment says ("test: ...").
    pub fn test(&self) -> String {
        let all = self.comment.join(" ");
        all.split_once(" test: ").map(|(_, t)| t.trim().to_string()).unwrap_or_default()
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
            let c = c.trim_start_matches('#').trim();
            // a bare "##" ends a file's header: the rule's own comment starts after it
            if c.is_empty() {
                comment.clear();
            } else {
                comment.push(c.to_string());
            }
        } else {
            let joined = comment.join(" ");
            let lower = joined.to_ascii_lowercase();
            let key = rule_key(t);
            // ctrlpanel's broad tier is keyed cpb_; other files say so in words
            let broad = key.starts_with("cpb_") || lower.contains("(broad") || lower.contains("broad tier") || lower.contains("noisy");
            out.push(SampleRule { attack: attack_ids(&joined), broad, comment: std::mem::take(&mut comment), rule: t.to_string(), key });
        }
    }
    out
}

/// A rule with its words normalised (one space between them), to tell the same rule written
/// differently apart from a new one.
fn norm(rule: &str) -> String {
    rule.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What the kernel would compare of a rule (audit_compare_rule in kernel/auditfilter.c): two
/// that are the same here are one to it, however they are written. `-w P -p wa -k K` is `-a
/// always,exit -F path=P -F perm=wa -F key=K` (dir= for a folder: auditctl looks); list and
/// action, -S a,b and -S b -S a, and the ways to write an unset auid have no order or spelling.
fn same(rule: &str) -> String {
    let w: Vec<&str> = rule.split_whitespace().collect();
    let sorted = |s: &str| {
        let mut c: Vec<char> = s.chars().collect();
        c.sort_unstable();
        c.into_iter().collect::<String>()
    };
    let path = |p: &str| if p.len() > 1 { p.trim_end_matches('/').to_string() } else { p.to_string() };
    let (mut head, mut calls, mut fields, mut keys) = (String::new(), rule_calls(rule), Vec::new(), Vec::new());
    let mut watch: Option<(String, String)> = None;
    for (i, t) in w.iter().enumerate() {
        let Some(v) = w.get(i + 1) else { break };
        match *t {
            "-w" => watch = Some((path(v), "arwx".into())),
            "-p" => watch = watch.map(|(p, _)| (p, sorted(v))),
            "-a" | "-A" => {
                let mut l: Vec<&str> = v.split(',').collect();
                l.sort_unstable();
                head = l.join(",");
            }
            "-k" => keys.push(v.to_string()),
            "-C" => fields.push(format!("C {v}")),
            "-F" => match v.split_once('=') {
                Some(("key", k)) => keys.push(k.to_string()),
                Some(("perm", p)) => fields.push(format!("perm={}", sorted(p))),
                Some((k @ ("path" | "dir"), p)) => fields.push(format!("{k}={}", path(p))),
                Some((k, "-1" | "4294967295")) if k.starts_with("auid") => fields.push(format!("{k}=unset")),
                _ => fields.push(v.to_string()),
            },
            _ => {}
        }
    }
    calls.sort();
    calls.dedup();
    // a watch in the longer form: a path and what is done to it, no calls, no architecture
    if let [f, p] = fields.as_slice()
        && head == "always,exit"
        && calls.is_empty()
        && let (Some(f), Some(p)) = (f.strip_prefix("path=").or(f.strip_prefix("dir=")), p.strip_prefix("perm="))
    {
        watch = Some((f.to_string(), p.to_string()));
    }
    match watch {
        Some((p, perms)) => format!("watch {p} {perms} key={}", keys.join(",")),
        None if head.is_empty() => norm(rule),
        None => format!("{head} {} {} key={}", calls.join(","), fields.join(" "), keys.join(",")),
    }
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

/// Whether the machine has a system call: (ABI, name).
pub type CallCheck = Box<dyn Fn(&str, &str) -> bool>;
/// A path with its links resolved, None when it doesn't exist.
pub type PathCheck = Box<dyn Fn(&str) -> Option<String>>;

/// What a rules file is fitted to: this machine's architecture, audit and kernel versions,
/// the system calls it has and its real paths.
pub struct Machine {
    /// uname -m: x86_64, aarch64...
    pub arch: String,
    /// auditctl -v, as (major, minor, patch); zeros when unknown.
    pub audit: (u32, u32, u32),
    /// The running kernel, as (major, minor).
    pub kernel: (u32, u32),
    /// Whether the machine has system call (ABI, name): b64 or b32.
    pub has_call: CallCheck,
    /// A path with its symbolic links resolved, None when it doesn't exist.
    pub real: PathCheck,
}

/// A version's numbers: "auditctl version 3.1.2" gives (3, 1, 2).
pub fn version_of(text: &str) -> (u32, u32, u32) {
    let v = text.split_whitespace().find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit())).unwrap_or("");
    let mut n = v.split(['.', '-', '+']).map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>().unwrap_or(0));
    (n.next().unwrap_or(0), n.next().unwrap_or(0), n.next().unwrap_or(0))
}

impl Machine {
    /// This machine, as it is now.
    pub fn here() -> Machine {
        let arch = crate::util::run(&["uname", "-m"]).out.trim().to_string();
        let audit = version_of(&crate::util::run(&["auditctl", "-v"]).out);
        let k = version_of(&crate::util::read("/proc/sys/kernel/osrelease"));
        // each ABI's table read once (ausyscall --dump), not a command per call
        let tables: std::collections::HashMap<&str, Option<Vec<String>>> = ["b64", "b32"].into_iter().map(|a| (a, call_table(a))).collect();
        let has = move |abi: &str, call: &str| match tables.get(abi) {
            Some(Some(t)) => t.iter().any(|c| c == call),
            _ => has_call(abi, call),
        };
        Machine { arch, audit, kernel: (k.0, k.1), has_call: Box::new(has), real: Box::new(|p: &str| std::fs::canonicalize(p).ok().map(|r| r.to_string_lossy().into_owned())) }
    }
}

/// The system calls ABI `abi` has here, from `ausyscall ABI --dump`; None when it can't say.
fn call_table(abi: &str) -> Option<Vec<String>> {
    if !crate::util::which("ausyscall") {
        return None;
    }
    let o = crate::util::run(&["ausyscall", abi, "--dump"]);
    let v: Vec<String> = o.out.lines().filter_map(|l| l.split_once('\t').map(|(_, n)| n.trim().to_string())).collect();
    (o.code == 0 && !v.is_empty()).then_some(v)
}

/// The rules picked from a sample, fitted to `m`: those that can load here, and those that
/// can't with why.
pub fn fit_picked(rules: &[SampleRule], m: &Machine) -> (Vec<SampleRule>, Vec<(String, String)>) {
    let (mut ok, mut out) = (Vec::new(), Vec::new());
    for r in rules {
        match fit_rule(&r.rule, m) {
            Ok(rule) => ok.push(SampleRule { rule, ..r.clone() }),
            Err(why) => out.push((r.rule.clone(), why)),
        }
    }
    (ok, out)
}

/// The value of field `name` (path, dir, exe, arch...) in a rule.
fn field<'a>(rule: &'a str, name: &str) -> Option<&'a str> {
    rule.split_whitespace().find_map(|t| t.strip_prefix(name).and_then(|r| r.strip_prefix('=')))
}

/// One rule fitted to `m`: its paths resolved to the real ones (a watch on a symbolic link never
/// matches), or why it can't load here (a folder or a system call this machine doesn't have).
pub fn fit_rule(rule: &str, m: &Machine) -> Result<String, String> {
    let mut r = rule.trim().to_string();
    let abi = field(&r, "arch").unwrap_or("b64").to_string();
    // a call written by number (fchmodat2 is 452 on every architecture) needs no name lookup
    let missing: Vec<String> = rule_calls(&r).into_iter().filter(|c| !c.chars().all(|ch| ch.is_ascii_digit()) && !(m.has_call)(&abi, c)).collect();
    if !missing.is_empty() {
        return Err(format!("this machine has no {abi} {}", missing.join(", ")));
    }
    // a tree must exist when the rule loads; a link is followed to what it names
    if let Some(d) = field(&r, "dir").map(str::to_string) {
        match (m.real)(&d) {
            None => return Err(format!("{d} isn't on this machine")),
            Some(real) if real != d => r = r.replacen(&format!("dir={d}"), &format!("dir={real}"), 1),
            _ => {}
        }
    }
    // a file watch needs its folder; the file itself may come later (a new file is the event);
    // a program (exe=) must be there (the kernel refuses a missing one: seen on 6.19)
    for f in ["path", "exe"] {
        let Some(p) = field(&r, f).map(str::to_string) else { continue };
        let (parent, name) = p.rsplit_once('/').map(|(a, b)| (if a.is_empty() { "/" } else { a }, b)).unwrap_or(("/", &p));
        let real = match (m.real)(&p) {
            Some(real) => real,
            None if f == "exe" => return Err(format!("{p} isn't installed here")),
            // under /proc and /sys only what is there can be watched
            None if p.starts_with("/proc/") || p.starts_with("/sys/") => return Err(format!("{p} isn't on this machine")),
            None => match (m.real)(parent) {
                Some(rp) => format!("{}/{name}", rp.trim_end_matches('/')),
                None => return Err(format!("{parent} isn't on this machine")),
            },
        };
        if real != p {
            r = r.replacen(&format!("{f}={p}"), &format!("{f}={real}"), 1);
        }
    }
    // audit 4.0.0 to 4.0.3 can't load a perm= watch naming an ABI on aarch64 (fixed in 4.0.4):
    // without the ABI it loads, and checks every call
    if m.arch == "aarch64" && m.audit.0 == 4 && m.audit.1 == 0 && m.audit.2 <= 3 && field(&r, "perm").is_some() {
        r = r.split_whitespace().collect::<Vec<_>>().join(" ").replace(" -F arch=b64", "").replace(" -F arch=b32", "");
    }
    Ok(r)
}

/// `text` fitted to this machine (see [`fit_rule`]): a rule that can't load here would stop the
/// rules after it loading, so it is commented out with why; a rule the fitting made the same as
/// one before it (two ABIs dropped on aarch64) is left out. Returns the text and the rules left
/// out with why.
pub fn fit(text: &str, m: &Machine) -> (String, Vec<(String, String)>) {
    let mut out = String::new();
    let mut dropped = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for l in text.lines() {
        if is_rule(l) && (l.trim_start().starts_with("-a") || l.trim_start().starts_with("-w")) {
            match fit_rule(l, m) {
                Ok(r) if seen.contains(&same(&r)) => {
                    out.push_str(&format!("## left out by ctrlpanel: the same as a rule above on this machine\n# {}\n", l.trim()));
                }
                Ok(r) => {
                    seen.push(same(&r));
                    out.push_str(&r);
                    out.push('\n');
                }
                Err(why) => {
                    out.push_str(&format!("## left out by ctrlpanel: {why}\n# {}\n", l.trim()));
                    dropped.push((l.trim().to_string(), why));
                }
            }
            continue;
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

/// The rules of a set made for each person's home too: every rule naming /root (its SSH keys,
/// shell start-up files, history, credentials) again for each home in `homes`, with its comment,
/// in the same order (a carve-out stays above the rule it carves out of), plus the per-home
/// places the set's own comments name: user systemd units, more shell files and credentials.
/// Paths that don't exist are left out when the set is fitted to the machine.
pub fn for_homes(file: &str, text: &str, homes: &[String]) -> String {
    if homes.is_empty() {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut root_rules: Vec<(String, &str)> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if is_rule(l) && (l.contains("=/root/") || l.contains("dir=/root ") || l.ends_with("dir=/root")) {
            let c = if i > 0 && lines[i - 1].trim_start().starts_with('#') { lines[i - 1].trim_start().trim_start_matches('#').trim().to_string() } else { String::new() };
            root_rules.push((c, l));
        }
    }
    // the extra places per home, by set: (comment, rule with HOME in it)
    let cred = "-S openat,openat2,open_by_handle_at";
    let extra: Vec<(&str, String)> = match file {
        f if f.contains("persist-sched") => vec![("User systemd units and timers (~/.config/systemd/user) run at every login. [T1543.002] src: ATT&CK T1543.002.", "-a always,exit -F arch=b64 -F dir=HOME/.config/systemd/user -F perm=wa -F key=cp_persist_systemd".into())],
        f if f.contains("persist-hooks") => vec![
            ("zsh start-up file. [T1546.004]", "-a always,exit -F arch=b64 -F path=HOME/.zshrc -F perm=wa -F key=cp_persist_shellrc".into()),
            ("bash login file. [T1546.004]", "-a always,exit -F arch=b64 -F path=HOME/.bash_login -F perm=wa -F key=cp_persist_shellrc".into()),
            ("Desktop autostart entries in the home. [T1547.013]", "-a always,exit -F arch=b64 -F dir=HOME/.config/autostart -F perm=wa -F key=cp_persist_shellrc".into()),
            ("~/.local/bin, put ahead in PATH by perfctl with trojaned ldd, top, lsof and crontab. [T1574.007] src: AQUA-PERFCTL.", "-a always,exit -F arch=b64 -F dir=HOME/.local/bin -F perm=wa -F key=cp_persist_shellrc".into()),
        ],
        f if f.contains("-cred") => vec![
            ("An ECDSA private key read. [T1552.004]", format!("-a always,exit -F arch=b64 {cred} -F path=HOME/.ssh/id_ecdsa -F key=cp_cred_ssh_userkey")),
            ("Git credentials read. [T1552.001]", format!("-a always,exit -F arch=b64 {cred} -F path=HOME/.git-credentials -F key=cp_cred_userfiles")),
            ("FTP/curl passwords (.netrc) read. [T1552.001]", format!("-a always,exit -F arch=b64 {cred} -F path=HOME/.netrc -F key=cp_cred_userfiles")),
            ("PostgreSQL passwords (.pgpass) read. [T1552.001]", format!("-a always,exit -F arch=b64 {cred} -F path=HOME/.pgpass -F key=cp_cred_userfiles")),
            ("MySQL/MariaDB client passwords (.my.cnf) read. [T1552.001]", format!("-a always,exit -F arch=b64 {cred} -F path=HOME/.my.cnf -F key=cp_cred_userfiles")),
            ("Google Cloud credentials read. [T1552.001]", format!("-a always,exit -F arch=b64 {cred} -F dir=HOME/.config/gcloud -F key=cp_cred_cloud")),
            ("Azure credentials read. [T1552.001]", format!("-a always,exit -F arch=b64 {cred} -F dir=HOME/.azure -F key=cp_cred_cloud")),
        ],
        _ => Vec::new(),
    };
    if root_rules.is_empty() && extra.is_empty() {
        return text.to_string();
    }
    let mut out = text.trim_end().to_string();
    out.push_str("\n\n## Generated by ctrlpanel for each home on this machine (the same rules as for /root above)\n");
    for h in std::iter::once(&"/root".to_string()).chain(homes.iter()) {
        let h = h.trim_end_matches('/');
        let owner = h != "/root";
        for (c, l) in root_rules.iter().filter(|_| owner) {
            out.push_str(&format!("## {c} [for {h}]\n"));
            out.push_str(&l.replace("=/root/", &format!("={h}/")).replace("dir=/root ", &format!("dir={h} ")).replace(" dir=/root", &format!(" dir={h}")));
            out.push('\n');
        }
        for (c, rule) in &extra {
            // a person's own reads of their own credentials are theirs: other users' and root's are recorded
            let r = rule.replace("HOME", h);
            let r = if owner && r.contains("key=cp_cred_") { r.replace(" -F key=", " -C uid!=obj_uid -F key=") } else { r };
            out.push_str(&format!("## {c} [for {h}]\n{r}\n"));
        }
    }
    out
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

/// The rules in the other files of rules.d (all but `except`), as [`same`] writes them, with
/// their file: the kernel refuses a rule it already has ("Rule exists"), and the whole load fails
/// with it.
fn rules_elsewhere(ctx: &Ctx, except: &str) -> Vec<(String, String)> {
    let dir = crate::sys::controls::RULES_D;
    let mut out = Vec::new();
    for n in ctx.list(dir).into_iter().filter(|n| n.ends_with(".rules") && *n != except) {
        for l in ctx.file(&format!("{dir}/{n}")).unwrap_or_default().lines().filter(|l| is_rule(l)) {
            out.push((n.clone(), same(l)));
        }
    }
    out
}

/// `text` for the file `name` of rules.d, with each rule another file there loads already, or a
/// line above has, commented out with where it is; and how many were.
pub(crate) fn without_loaded(ctx: &Ctx, name: &str, text: &str) -> (String, usize) {
    let mut have = rules_elsewhere(ctx, name);
    let mut twice = 0;
    let text = text
        .lines()
        .map(|l| {
            if !is_rule(l) {
                return format!("{l}\n");
            }
            if let Some((f, _)) = have.iter().find(|(_, x)| *x == same(l)) {
                twice += 1;
                return format!("## left out by ctrlpanel: already in {f}\n# {l}\n");
            }
            have.push((name.to_string(), same(l)));
            format!("{l}\n")
        })
        .collect();
    (text, twice)
}

/// The plan that appends rules to the default file and loads the rules: each with its comment
/// lines, under a line saying where it came from. Rules already in the file are left out; none
/// left is refused.
pub fn add_rules_plan(ctx: &Ctx, existing: Option<&str>, rules: &[SampleRule], source: &str) -> Result<Plan, String> {
    can_change(ctx)?;
    let mut text = existing.map(str::to_string).unwrap_or_else(|| CUSTOM_HEADER.to_string());
    let have: Vec<String> = text.lines().filter(|l| is_rule(l)).map(same).collect();
    let custom_name = CUSTOM.rsplit('/').next().unwrap_or(CUSTOM);
    let elsewhere = rules_elsewhere(ctx, custom_name);
    let from = |r: &SampleRule| elsewhere.iter().find(|(_, x)| *x == same(&r.rule)).map(|(f, _)| f.clone());
    let new: Vec<&SampleRule> = rules.iter().filter(|r| !have.contains(&same(&r.rule)) && from(r).is_none()).collect();
    let loaded: Vec<String> = rules.iter().filter_map(from).collect();
    if new.is_empty() {
        if let Some(f) = loaded.first() {
            return Err(format!("{} already loaded from {f}: nothing to add", if rules.len() == 1 { "that rule is" } else { "those rules are" }));
        }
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
    if !loaded.is_empty() {
        let mut files = loaded.clone();
        files.dedup();
        plan.notes.push(format!("{} already loaded from {}: left out (the kernel refuses a rule twice)", loaded.len(), files.join(", ")));
    }
    if rules.len() > new.len() + loaded.len() {
        plan.notes.push(format!("{} already in {CUSTOM}: left as they are", rules.len() - new.len() - loaded.len()));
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

/// Why a set can't be used on `m`, if it can't.
pub fn unsuitable(set: &Set, m: &Machine) -> Option<String> {
    match set.needs {
        Needs::X86_64 if m.arch != "x86_64" => Some(format!("its legacy system calls exist on x86_64 only; this is {}", m.arch)),
        Needs::IoUring if m.audit != (0, 0, 0) && m.audit < (3, 1, 0) => Some(format!("io_uring rules need audit 3.1 or later; this is {}.{}.{}", m.audit.0, m.audit.1, m.audit.2)),
        Needs::IoUring if m.kernel < (5, 16) => Some(format!("io_uring rules need Linux 5.16 or later; this is {}.{}", m.kernel.0, m.kernel.1)),
        _ => None,
    }
}

/// The homes of the people here (uid 1000 and up, a home under /home that exists), for the
/// per-home rules.
pub fn homes() -> Vec<String> {
    crate::sys::users::accounts().into_iter().filter(|a| a.uid >= 1000 && a.uid < 60000 && a.home.starts_with("/home/") && std::path::Path::new(&a.home).is_dir()).map(|a| a.home).collect()
}

/// A set as it goes into rules.d here: made for each home, then fitted to the machine. Returns
/// the text and the rules left out with why.
pub fn prepared(set: &Set, m: &Machine, homes: &[String]) -> (String, Vec<(String, String)>) {
    fit(&for_homes(set.file, set.text, homes), m)
}

/// The plan that adds a sample set as a file of its own in rules.d, made for the homes here and
/// fitted to this machine.
pub fn add_set_plan(ctx: &Ctx, set: &Set, files: &[String], m: &Machine, homes: &[String]) -> Result<Plan, String> {
    can_change(ctx)?;
    if files.iter().any(|f| f == set.file) {
        return Err(format!("{}/{} is already there", crate::sys::controls::RULES_D, set.file));
    }
    if let Some(why) = unsuitable(set, m) {
        return Err(format!("{} isn't for this machine: {why}", set.file));
    }
    let (text, dropped) = prepared(set, m, homes);
    // a rule another file already loads (picked into the default file, say) is commented out:
    // the kernel refuses a rule twice, and the whole load fails with it
    let (text, twice) = without_loaded(ctx, set.file, &text);
    let mut plan = Plan::new(format!("Add the {} audit rules ({})", set.title, set.file), "controls").step(Step::Write { path: format!("{}/{}", crate::sys::controls::RULES_D, set.file), content: text, mode: 0o640 });
    load_steps(&mut plan);
    plan.notes.push(format!("{}: {}", set.title, set.noise));
    if twice > 0 {
        plan.notes.push(format!("{twice} rule{} already loaded by another file in rules.d: commented out here", if twice == 1 { "" } else { "s" }));
    }
    if !dropped.is_empty() {
        let n = dropped.len();
        plan.notes.push(format!("{n} rule{} left out, commented with why: paths and system calls this machine doesn't have (other distributions' places)", if n == 1 { "" } else { "s" }));
    }
    match set.needs {
        Needs::Lockdown => plan.notes.push("LOCKS the rules until reboot (-e 2): every later change to the audit rules, ctrlpanel's rollback included, needs a reboot to take effect".into()),
        Needs::Base => plan.notes.push("sets the audit queue (-b), the failure mode (-f) and -c, so one rule that can't load doesn't stop the rest".into()),
        _ => {}
    }
    if set.file.starts_with("70-") {
        plan.notes.push("the broad tier: more records; the specific sets' rules still win where both match (the kernel stops at the first matching rule)".into());
    }
    Ok(plan)
}

/// What a set needs of the machine, or what kind of file it is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Needs {
    /// Any machine.
    Any,
    /// The settings every set relies on (queue, failure mode, -c): no rules of its own.
    Base,
    /// x86_64's legacy system calls (chmod, unlink, open...): x86_64 only.
    X86_64,
    /// The io_uring filter list: audit 3.1 and Linux 5.16 or later.
    IoUring,
    /// Locks the rules until reboot (-e 2).
    Lockdown,
}

/// One of ctrlpanel's sample sets: rules for one kind of attack.
pub struct Set {
    /// Its file name in rules.d.
    pub file: &'static str,
    /// What it covers, short.
    pub title: &'static str,
    /// How much it records, with why.
    pub noise: &'static str,
    /// What it needs of the machine.
    pub needs: Needs,
    /// The rules, every one with its comment (what it catches, ATT&CK, sources, a test).
    pub text: &'static str,
}

/// A set, from its file in src/sys/auditrules/.
macro_rules! set {
    ($file:literal, $title:literal, $noise:literal, $needs:expr) => {
        Set { file: $file, title: $title, noise: $noise, needs: $needs, text: include_str!(concat!("auditrules/", $file)) }
    };
}

/// ctrlpanel's sample sets (src/sys/auditrules/), one per kind of attack, in rules.d order: the
/// specific sets (30 to 46) load before the broad one (70), so their keys win where both match.
pub const SETS: &[Set] = &[
    set!("10-ctrlpanel-base.rules", "base settings", "no records of its own", Needs::Base),
    set!("30-ctrlpanel-persist-sched.rules", "persistence: cron, at, systemd, init scripts", "low (package upgrades shipping cron or unit files)", Needs::Any),
    set!("31-ctrlpanel-persist-auth.rules", "persistence: SSH, PAM, the dynamic linker", "low (openssh, pam and glibc upgrades)", Needs::Any),
    set!("32-ctrlpanel-persist-hooks.rules", "persistence: shell start-up, MOTD, udev, modules, package hooks", "low to medium (upgrades touch profile.d, udev, modprobe.d)", Needs::Any),
    set!("33-ctrlpanel-privesc.rules", "privilege escalation: setuid, capabilities, sudo, polkit, accounts", "low to medium (admins using sudo)", Needs::Any),
    set!("34-ctrlpanel-cred.rules", "credential access: shadow, SSH and cloud keys, process memory", "low (sudo, su and passwd are carved out)", Needs::Any),
    set!("35-ctrlpanel-impair.rules", "defence impairment: audit, logs, history, chattr, SELinux/AppArmor", "low", Needs::Any),
    set!("36-ctrlpanel-stealth.rules", "stealth: timestomping, ptrace injection, fileless runs, bind mounts", "low on servers, medium where debuggers run", Needs::Any),
    set!("37-ctrlpanel-exec.rules", "execution from /tmp, /dev/shm, web roots; web shells", "low to medium (installers running from /tmp)", Needs::Any),
    set!("38-ctrlpanel-discovery.rules", "discovery and lateral tools: scanners, netcat, ssh from services", "low", Needs::Any),
    set!("39-ctrlpanel-c2.rules", "command and control: reverse shells, raw and packet sockets", "low", Needs::Any),
    set!("40-ctrlpanel-container.rules", "container escape: user namespaces, setns, runtime sockets, helpers", "low on servers, medium on desktops", Needs::Any),
    set!("41-ctrlpanel-rootkit.rules", "kernel rootkits: modules, kexec, eBPF, kprobes, /dev/mem", "low", Needs::Any),
    set!("42-ctrlpanel-impact.rules", "impact: wiping, raw disk writes, backups, miner tuning", "low", Needs::Any),
    set!("45-ctrlpanel-x86_64.rules", "x86_64's legacy calls for the sets above", "as the matching sets", Needs::X86_64),
    set!("46-ctrlpanel-io_uring.rules", "io_uring opens, deletes and connects", "low to medium (databases and QEMU use io_uring)", Needs::IoUring),
    set!("70-ctrlpanel-broad.rules", "the broad tier behind every set above", "medium to high", Needs::Any),
    set!("99-ctrlpanel-lockdown.rules", "lock the rules until reboot (-e 2)", "none; read its warnings", Needs::Lockdown),
];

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
        assert_eq!(r[0].what(), "cron jobs: T1053.003 (broad) second line");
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

    /// What the kernel takes for one rule is one here, in each spelling the benchmarks and the
    /// tools use; a different key, permission, call, field or list is another rule.
    #[test]
    fn same_rules() {
        for (a, b) in [
            ("-w /etc/passwd -p wa -k identity", "-a always,exit -F path=/etc/passwd -F perm=wa -F key=identity"),
            ("-w /etc/sudoers.d/ -p aw -k scope", "-a exit,always -F dir=/etc/sudoers.d -F perm=wa -k scope"),
            ("-w /etc/hosts -k h", "-w /etc/hosts -p rwxa -k h"),
            ("-a always,exit -F arch=b64 -S unlink,rename -F auid>=1000 -F auid!=unset -k delete", "-a  exit,always -F arch=b64 -S rename -S unlink -F auid>=1000 -F auid!=4294967295 -F key=delete"),
            ("-a always,exit -F arch=b64 -S mount -F auid!=-1 -k m", "-a always,exit -F arch=b64 -S mount -F auid!=unset -k m"),
        ] {
            assert_eq!(same(a), same(b), "{a} | {b}");
        }
        let base = "-a always,exit -F arch=b64 -S unlink -F auid>=1000 -k delete";
        for o in ["-a never,exit -F arch=b64 -S unlink -F auid>=1000 -k delete", "-a always,exit -F arch=b32 -S unlink -F auid>=1000 -k delete", "-a always,exit -F arch=b64 -S unlinkat -F auid>=1000 -k delete", "-a always,exit -F arch=b64 -S unlink -F auid>=500 -k delete", "-a always,exit -F arch=b64 -S unlink -F auid>=1000 -k rm"] {
            assert_ne!(same(base), same(o), "{o}");
        }
        assert_ne!(same("-w /etc/passwd -p wa -k identity"), same("-w /etc/passwd -p w -k identity"));
        assert_ne!(same("-w /etc/passwd -p wa -k identity"), same("-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=identity"), "an ABI is a field of its own");
        assert_ne!(same("-D"), same("-b 8192"));
        // no rule of the shipped sets is taken for another
        for s in SETS {
            let rules = parse_rules(s.text);
            let mut seen: Vec<(String, &str)> = Vec::new();
            for r in &rules {
                assert!(!seen.iter().any(|(x, _)| *x == same(&r.rule)), "{}: {}", s.file, r.rule);
                seen.push((same(&r.rule), &r.rule));
            }
        }
    }

    /// bash adds to root's history at the end of each session with an open for appending (without
    /// O_CREAT) and a chown (strace of bash 4.4 to 5.3 on nine distributions): the carve-out is for
    /// these two only and stands before the rule it is for. What bash renames over the history
    /// may be a trimmed copy or an empty one (`history -c; history -w`), and is recorded.
    #[test]
    fn bash_keeping_its_history_is_quiet() {
        let rules = parse_rules(set("impair").unwrap().text);
        let watch = rules.iter().position(|r| r.rule.contains("path=/root/.bash_history") && r.rule.contains("perm=wa")).unwrap();
        let by_bash = |action: &str| rules[..watch].iter().enumerate().filter(|(_, r)| r.rule.starts_with(action) && r.rule.contains("dir=/root ") && r.rule.contains("exe=/usr/bin/bash")).collect::<Vec<_>>();
        let (never, always) = (by_bash("-a never,exit"), by_bash("-a always,exit"));
        let calls = |v: &[(usize, &SampleRule)]| v.iter().flat_map(|(_, r)| rule_calls(&r.rule)).collect::<Vec<String>>();
        assert_eq!(calls(&never), ["openat", "fchownat", "chown"]);
        assert!(never.iter().filter(|(_, r)| rule_calls(&r.rule).contains(&"openat".into())).all(|(_, r)| r.rule.contains("-F a2=02001 ")), "only the append: `>> file` opens with O_CREAT");
        for c in ["rename", "renameat", "renameat2"] {
            assert!(calls(&always).iter().any(|x| x == c), "{c} isn't recorded");
        }
        assert!(always.iter().all(|(_, r)| r.rule.ends_with("-F key=cp_impair_history_rewrite")));
        // on aarch64, without rename and chown, the rest still loads
        let arm = Machine { arch: "aarch64".into(), audit: (4, 0, 4), kernel: (6, 18), has_call: Box::new(|_, c| !["rename", "chown"].contains(&c)), real: Box::new(|p| Some(p.into())) };
        for v in [&never, &always] {
            assert_eq!(v.iter().filter(|(_, r)| fit_rule(&r.rule, &arm).is_ok()).count(), v.len() - 1);
        }
        // each home gets the same
        let out = for_homes("35-ctrlpanel-impair.rules", set("impair").unwrap().text, &["/home/ann".into()]);
        assert_eq!(out.matches("-F dir=/home/ann -F exe=/usr/bin/bash").count(), never.len() + always.len());
    }

    /// A machine for the tests: aarch64-like calls, a few paths, links resolved.
    fn lab(arch: &str, audit: (u32, u32, u32)) -> Machine {
        let calls = |abi: &str, c: &str| abi == "b64" && !["open", "chmod", "unlink"].contains(&c);
        let paths = |p: &str| -> Option<String> {
            match p {
                "/etc" | "/etc/cron.d" | "/root" | "/root/.ssh" | "/home/ann" | "/home/ann/.ssh" | "/usr/bin" | "/proc/sys/kernel/core_pattern" => Some(p.into()),
                "/etc/init.d" => Some("/etc/rc.d/init.d".into()),
                "/etc/rc.local" => Some("/etc/rc.d/rc.local".into()),
                "/usr/bin/python3" => Some("/usr/bin/python3.12".into()),
                _ => None,
            }
        };
        Machine { arch: arch.into(), audit, kernel: (6, 18), has_call: Box::new(calls), real: Box::new(paths) }
    }

    /// Fitting to a machine: missing calls and folders commented out with why, links resolved,
    /// the aarch64 perm= work-around for audit 4.0.0 to 4.0.3.
    #[test]
    fn fits_to_the_machine() {
        let m = lab("x86_64", (3, 1, 2));
        assert_eq!(fit_rule("-a always,exit -F arch=b64 -S open,openat -F key=o", &m).unwrap_err(), "this machine has no b64 open");
        assert!(fit_rule("-a always,exit -F arch=b64 -S 452 -F key=n", &m).is_ok(), "a call by number");
        assert_eq!(fit_rule("-a always,exit -F arch=b64 -F dir=/etc/pacman.d/hooks -F perm=wa -F key=k", &m).unwrap_err(), "/etc/pacman.d/hooks isn't on this machine");
        assert_eq!(fit_rule("-a always,exit -F arch=b64 -F dir=/etc/init.d -F perm=wa -F key=k", &m).unwrap(), "-a always,exit -F arch=b64 -F dir=/etc/rc.d/init.d -F perm=wa -F key=k");
        assert_eq!(fit_rule("-a always,exit -F arch=b64 -F path=/etc/rc.local -F perm=wa -F key=k", &m).unwrap(), "-a always,exit -F arch=b64 -F path=/etc/rc.d/rc.local -F perm=wa -F key=k");
        // a file that isn't there yet, in a folder that is: kept (its creation is the event)
        assert!(fit_rule("-a always,exit -F arch=b64 -F path=/etc/ld.so.preload -F perm=wa -F key=k", &m).is_ok());
        assert!(fit_rule("-a always,exit -F arch=b64 -F path=/nope/x -F perm=wa -F key=k", &m).unwrap_err().contains("/nope"));
        assert!(fit_rule("-a always,exit -F arch=b64 -F path=/proc/sys/kernel/modprobe -F perm=wa -F key=k", &m).is_err(), "under /proc only what is there");
        assert_eq!(fit_rule("-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/python3 -F key=k", &m).unwrap(), "-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/python3.12 -F key=k");
        // a program that isn't installed: the kernel refuses its exe= rule
        assert_eq!(fit_rule("-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/dash -F key=k", &m).unwrap_err(), "/usr/bin/dash isn't installed here");
        // aarch64 with audit 4.0.2: perm= lines lose their ABI, and the b32 twin becomes a duplicate
        let a = lab("aarch64", (4, 0, 2));
        let text = "## cron\n-a always,exit -F arch=b64 -F dir=/etc/cron.d -F perm=wa -F key=c\n## twin\n-a always,exit -F arch=b32 -F dir=/etc/cron.d -F perm=wa -F key=c\n";
        let (out, dropped) = fit(text, &a);
        assert!(out.contains("\n-a always,exit -F dir=/etc/cron.d -F perm=wa -F key=c\n") && out.contains("the same as a rule above"), "{out}");
        assert!(dropped.is_empty());
        assert!(fit_rule("-a always,exit -F arch=b64 -F dir=/etc/cron.d -F perm=wa -F key=c", &lab("aarch64", (4, 0, 4))).unwrap().contains("arch=b64"), "fixed in 4.0.4");
        assert_eq!(version_of("auditctl version 4.0.2"), (4, 0, 2));
    }

    /// Per-home rules: the /root lines again for each home, with the extras, the owner's own
    /// credential reads left out.
    #[test]
    fn rules_for_homes() {
        let text = "## root keys [T1098.004]\n-a always,exit -F arch=b64 -F dir=/root/.ssh -F perm=wa -F key=cp_persist_ssh_keys\n## carve-out\n-a never,exit -F arch=b64 -S openat -F dir=/root -F exe=/usr/bin/bash\n";
        let out = for_homes("31-ctrlpanel-persist-auth.rules", text, &["/home/ann".into()]);
        assert!(out.contains("-F dir=/home/ann/.ssh -F perm=wa -F key=cp_persist_ssh_keys"), "{out}");
        assert!(out.contains("-F dir=/home/ann -F exe=/usr/bin/bash"), "{out}");
        assert!(out.contains("## root keys [T1098.004] [for /home/ann]"));
        let cred = for_homes("34-ctrlpanel-cred.rules", "", &["/home/ann".into()]);
        assert!(cred.contains("-F path=/home/ann/.pgpass -C uid!=obj_uid -F key=cp_cred_userfiles"), "{cred}");
        assert!(cred.contains("-F path=/root/.pgpass -F key=cp_cred_userfiles"), "root's own: no owner carve-out");
        assert_eq!(for_homes("38-ctrlpanel-discovery.rules", "x\n", &["/home/ann".into()]), "x\n");
    }

    /// Every shipped set parses: rules with keys and comments, ATT&CK IDs, and the comment
    /// split into what it catches, sources and a test.
    #[test]
    fn shipped_sets() {
        let mut keys = 0;
        for s in SETS {
            let rules = parse_rules(s.text);
            if matches!(s.needs, Needs::Base | Needs::Lockdown) {
                continue;
            }
            assert!(!rules.is_empty(), "{}", s.file);
            for r in &rules {
                assert!(!r.comment.is_empty() && !r.what().is_empty(), "{}: {} has no comment", s.file, r.rule);
                assert!(r.key.starts_with("cp_") || r.key.starts_with("cpb_") || r.rule.starts_with("-a never"), "{}: {}", s.file, r.rule);
                assert!(r.key.len() <= 31, "{}: key {} longer than 31 bytes", s.file, r.key);
                assert!(!r.what().contains(" src:") && !r.what().contains("test:"), "{}", r.what());
                keys += 1;
            }
            assert_eq!(s.file.starts_with("70-"), rules.iter().all(|r| r.broad || r.rule.starts_with("-a never")), "{}: the tier follows the file", s.file);
        }
        assert!(keys > 300, "{keys} rules");
        let r = &parse_rules(SETS[1].text)[0];
        assert!(r.attack.contains(&"T1053.003".to_string()) && !r.sources().is_empty() && r.test().contains("touch"), "{r:?}");
    }

}
