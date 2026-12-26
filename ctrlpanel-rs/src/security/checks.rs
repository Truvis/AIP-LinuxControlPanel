// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Checks that need more than a single setting: services with packages, audit rules,
//! systemd drop-ins, sudoers, accounts, mounts, the firewall (with an automatic revert),
//! updates, and a bounded filesystem scan for permission problems.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use super::{is_enabled, sudoers, unit_states, Check, Ctx, Finding, Status};
use crate::distro::Family;
use crate::engine::{owned, Keep, Plan, Step};
use crate::sys::{packages, sysset, systemd};
use crate::sys::storage::parse_mountinfo;
use crate::util::now_epoch;

// ------------------------------------------------------------------------------- guards

/// IP forwarding is how containers, VMs and VPN exit nodes reach the network.
/// Returns why the forwarding checks don't apply: a hypervisor or container runtime is there
/// (by its directories and sockets), or a bridge or VPN interface exists.
pub fn guard_router(ctx: &Ctx) -> Option<String> {
    let markers = [
        ("/etc/pve", "Proxmox VE"),
        ("/run/docker.sock", "Docker"),
        ("/var/run/docker.sock", "Docker"),
        ("/run/podman/podman.sock", "Podman"),
        ("/var/lib/libvirt", "libvirt"),
        ("/var/lib/lxd", "LXD"),
        ("/var/lib/incus", "Incus"),
        ("/var/lib/lxc", "LXC"),
        ("/etc/kubernetes", "Kubernetes"),
        ("/var/lib/kubelet", "Kubernetes"),
    ];
    for (p, what) in markers {
        if ctx.exists(p) {
            return Some(format!("{what} is present ({p}): this host forwards traffic for containers or VMs, and turning forwarding off would cut them off"));
        }
    }
    for i in ["docker0", "virbr0", "vmbr0", "cni0", "lxdbr0", "incusbr0", "podman0", "tailscale0", "wg0"] {
        if ctx.exists(&format!("/sys/class/net/{i}")) {
            return Some(format!("interface {i} exists: this host likely routes for containers, VMs or a VPN, so forwarding stays as it is"));
        }
    }
    None
}

/// CIS exempts udf on Azure, which provisions VMs from UDF media.
pub fn guard_azure(ctx: &Ctx) -> Option<String> {
    (ctx.virt == "microsoft").then(|| "Azure/Hyper-V provisions VMs from UDF media; CIS exempts udf there".to_string())
}

// ------------------------------------------------------------------------------- systemd config

/// Effective `key` in a systemd config file's `section`: the last assignment wins. Returns (value, file).
pub fn systemd_conf_value(ctx: &Ctx, name: &str, section: &str, key: &str) -> Option<(String, String)> {
    systemd_conf_all(ctx, name, section, key).pop()
}

/// The effective value of a key whose assignments add up across the files (DNS= of resolved.conf, NTP= of
/// timesyncd.conf), and the last file that adds to it: an empty one takes back what came before it.
pub fn systemd_conf_list(ctx: &Ctx, name: &str, section: &str, key: &str) -> Option<(String, String)> {
    let all = systemd_conf_all(ctx, name, section, key);
    let from = all.last()?.1.clone();
    let since = all.iter().rposition(|(v, _)| v.is_empty()).map_or(0, |i| i + 1);
    Some((all[since..].iter().map(|(v, _)| v.as_str()).collect::<Vec<_>>().join(" "), from))
}

/// Every assignment of `key` in a systemd config file's `section`, in the order systemd reads them: the main
/// file, then drop-ins (`<name>.d/*.conf` across /etc, /run, /usr/local/lib, /usr/lib; first directory wins
/// per filename, sorted by name). As (value, file).
fn systemd_conf_all(ctx: &Ctx, name: &str, section: &str, key: &str) -> Vec<(String, String)> {
    // The main file: the copy in the first of these directories that has one.
    let mut files = Vec::new();
    if let Some(main) = ["/etc", "/run", "/usr/local/lib", "/usr/lib"].iter().map(|d| format!("{d}/{name}")).find(|p| ctx.exists(p)) {
        files.push(main);
    }
    let mut drop: BTreeMap<String, String> = BTreeMap::new();
    for d in ["/etc", "/run", "/usr/local/lib", "/usr/lib"] {
        let dir = format!("{d}/{name}.d");
        for n in ctx.list(&dir).into_iter().filter(|n| n.ends_with(".conf")) {
            drop.entry(n.clone()).or_insert_with(|| format!("{dir}/{n}"));
        }
    }
    files.extend(drop.into_values());
    let mut found = Vec::new();
    for f in files {
        let Some(text) = ctx.file(&f) else { continue };
        let mut in_section = false;
        for l in text.lines().map(str::trim) {
            if l.starts_with('[') {
                in_section = l == format!("[{section}]");
            } else if in_section
                && !l.starts_with('#')
                && let Some((k, v)) = l.split_once('=')
                && k.trim() == key
            {
                found.push((v.trim().to_string(), f.clone()));
            }
        }
    }
    found
}

/// Our drop-in for a systemd config file, merged with what it already holds.
/// The keys it already held are kept; `sets` replaces or adds keys, a key given twice (an empty line that
/// resets a list, then the list) in both lines. One section only.
pub fn systemd_dropin(ctx: &Ctx, path: &str, section: &str, sets: &[(&str, &str)]) -> String {
    let mut kv: Vec<(String, String)> = ctx
        .file(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with('['))
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .collect();
    for (k, _) in sets {
        // (a key given twice is done twice, with the same result)
        let at = kv.iter().position(|(ek, _)| ek == k).unwrap_or(kv.len());
        kv.retain(|(ek, _)| ek != k);
        kv.splice(at..at, sets.iter().filter(|(same, _)| same == k).map(|(k, v)| (k.to_string(), v.to_string())));
    }
    let mut s = format!("# Managed by ctrlpanel (hardening fixes and system settings).\n[{section}]\n");
    for (k, v) in kv {
        s.push_str(&format!("{k}={v}\n"));
    }
    s
}

/// ctrlpanel's drop-in for /etc/systemd/NAME.conf in which `key` is set so that it counts: systemd
/// reads drop-ins in the order of their names, whatever directory they are in, and the last one wins.
/// Ubuntu's journald.conf.d/syslog.conf comes after 60-ctrlpanel.conf: a value for a key that it sets
/// goes into a file that comes last. Err where even that one doesn't.
pub fn own_dropin(ctx: &Ctx, name: &str, section: &str, key: &str) -> Result<String, String> {
    let dir = format!("/etc/systemd/{name}.conf.d");
    let winner = systemd_conf_value(ctx, &format!("systemd/{name}.conf"), section, key).map(|(_, f)| f).filter(|f| f.contains(".conf.d/"));
    own_file(["60-ctrlpanel.conf", "zz-ctrlpanel.conf"], winner, key).map(|n| format!("{dir}/{n}"))
}

/// Which of the panel's own files for a directory a setting counts in, where files are read in the order of
/// their names and the last one wins: the usual one, or the other where `winner`, the last file that has the
/// setting, comes after it. Err where that comes after both.
pub(crate) fn own_file(own: [&'static str; 2], winner: Option<String>, what: &str) -> Result<&'static str, String> {
    let name = |f: &str| f.rsplit('/').next().unwrap_or(f).to_string();
    let after = |f: &&'static str| winner.as_ref().is_none_or(|w| name(w) <= name(f));
    own.into_iter().find(after).ok_or_else(|| format!("{} sets {what}, and is read after every file of the panel's: change it there", winner.as_deref().unwrap_or_default()))
}

/// Settings and the values they get; None takes the panel's own out.
pub(crate) type Sets<'a> = [(&'a str, Option<&'a str>)];

/// The steps that give settings a value in the panel's own files, `own` of one directory: each in the file
/// that `which` says, and in that one alone. `edit` writes them into a file's text.
pub(crate) fn own_steps(ctx: &Ctx, own: [&'static str; 2], sets: &Sets, which: &dyn Fn(&str) -> Result<&'static str, String>, edit: &dyn Fn(&str, &Sets) -> String) -> Result<Vec<Step>, String> {
    let at = sets.iter().map(|(k, v)| if v.is_some() { which(k) } else { Ok("") }).collect::<Result<Vec<_>, _>>()?;
    let mut steps = Vec::new();
    for f in own {
        let old = ctx.file(f);
        let here: Vec<(&str, Option<&str>)> = sets.iter().zip(&at).map(|((k, v), at)| (*k, v.filter(|_| *at == f))).collect();
        let new = edit(old.as_deref().unwrap_or_default(), &here);
        // the last one out takes the file along
        let empty = new.lines().all(|l| l.trim().is_empty() || l.starts_with("//") || l.starts_with(['#', '[']));
        match old {
            None if empty => {}
            Some(_) if empty => steps.push(Step::Remove { path: f.into() }),
            // (nothing in it is about these)
            Some(old) if old == new && here.iter().all(|(_, v)| v.is_none()) => {}
            _ => steps.push(Step::Write { path: f.into(), content: new, mode: 0o644 }),
        }
    }
    Ok(steps)
}

/// The usual spellings of true in systemd configuration files.
fn yes(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1")
}

// ------------------------------------------------------------------------------- auditd

/// auditd must be installed, enabled and running. In a container, auditing is the host's.
pub fn auditd_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel audit system belongs to the container host");
    }
    let pkg = ctx.family.audit_package();
    if !ctx.installed().contains(pkg) {
        return Finding::fail(format!("{pkg} is not installed: nothing records security-relevant events"));
    }
    match unit_states(ctx, &["auditd.service"]).first() {
        Some(u) if u.active == "active" && is_enabled(&u.enabled) => Finding::pass("auditd is enabled and running"),
        Some(u) => Finding::fail(format!("auditd.service is {} and {}", u.enabled, u.active)),
        None => Finding::fail("auditd.service is missing"),
    }
}

/// Install the audit package if it is missing, then enable and start auditd.
pub fn auditd_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let pkg = ctx.family.audit_package();
    let mut plan = Plan::default();
    if !ctx.installed().contains(pkg) {
        let inst = packages::install_argv(ctx.family, &[pkg]).ok_or("no supported package manager")?;
        let rm = packages::remove_argv(ctx.family, &[pkg]).ok_or("no supported package manager")?;
        plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
    }
    let now = systemd::now(ctx, "auditd.service");
    // RHEL's auditd.service refuses manual stops (RefuseManualStop=yes), so undo only disables it there.
    let now = if ctx.family == Family::Rhel { systemd::Now { active: true, ..now } } else { now };
    plan.steps.push(systemd::start_step("auditd.service", now));
    Ok(plan)
}

// ------------------------------------------------------------------------------- audit rules

/// ctrlpanel's rules file. augenrules merges every file in rules.d into audit.rules, in name
/// order, and loads the result.
pub const AUDIT_RULES: &str = "/etc/audit/rules.d/60-ctrlpanel.rules";

/// One CIS audit rule group.
struct RuleGroup {
    /// The rule key (-k), the same as CIS uses, so `ausearch -k identity` finds the events.
    key: &'static str,
    /// What it records, in words.
    what: &'static str,
    /// Files and directories watched for writes and attribute changes (-p wa).
    watches: &'static [&'static str],
}

/// The groups ctrlpanel writes: watches on files, plus syscall rules for time-change,
/// system-locale and kernel_modules (see `audit_rules_content`).
const RULE_GROUPS: [RuleGroup; 16] = [
    RuleGroup { key: "identity", what: "account and group databases", watches: &["/etc/group", "/etc/passwd", "/etc/gshadow", "/etc/shadow", "/etc/security/opasswd"] },
    RuleGroup { key: "scope", what: "sudo rules", watches: &["/etc/sudoers", "/etc/sudoers.d"] },
    RuleGroup { key: "time-change", what: "the system clock", watches: &["/etc/localtime"] },
    RuleGroup { key: "system-locale", what: "host name and network identity", watches: &["/etc/issue", "/etc/issue.net", "/etc/hosts", "/etc/hostname", "/etc/netplan", "/etc/NetworkManager", "/etc/sysconfig/network"] },
    RuleGroup { key: "kernel_modules", what: "kernel module loading", watches: &[] },
    RuleGroup { key: "logins", what: "login records", watches: &["/var/log/lastlog", "/var/run/faillock"] },
    RuleGroup { key: "session", what: "session records", watches: &["/var/run/utmp", "/var/log/wtmp", "/var/log/btmp"] },
    RuleGroup { key: "MAC-policy", what: "AppArmor/SELinux policy", watches: &["/etc/apparmor", "/etc/apparmor.d", "/etc/selinux", "/usr/share/selinux"] },
    // The groups below are syscall and execute rules from CIS Ubuntu 24.04 6.2.3.2, .6, .7, .9,
    // .10, .13 and .15-.18 (keys as CIS writes them).
    RuleGroup { key: "user_emulation", what: "commands run as another user (sudo, su)", watches: &[] },
    RuleGroup { key: "privileged", what: "setuid and setgid programs run by people", watches: &[] },
    RuleGroup { key: "access", what: "file opens refused for lack of permission", watches: &[] },
    RuleGroup { key: "perm_mod", what: "permission, owner and extended attribute changes", watches: &[] },
    RuleGroup { key: "mounts", what: "file systems mounted by people", watches: &[] },
    RuleGroup { key: "delete", what: "files deleted or renamed by people", watches: &[] },
    RuleGroup { key: "perm_chng", what: "chcon, setfacl and chacl", watches: &[] },
    RuleGroup { key: "usermod", what: "usermod", watches: &[] },
];

/// Programs whose use the perm_chng and usermod groups record, each in the places it may live.
const EXEC_RULES: [(&str, &[&str]); 4] = [
    ("perm_chng", &["/usr/bin/chcon", "/bin/chcon"]),
    ("perm_chng", &["/usr/bin/setfacl", "/bin/setfacl"]),
    ("perm_chng", &["/usr/bin/chacl", "/bin/chacl"]),
    ("usermod", &["/usr/sbin/usermod", "/sbin/usermod"]),
];

/// The first of these paths that exists.
fn first_existing(ctx: &Ctx, paths: &[&str]) -> Option<String> {
    paths.iter().find(|p| ctx.exists(p)).map(|p| p.to_string())
}

/// The setuid and setgid programs to write `privileged` rules for: the shared file system scan's
/// lists (capped, so the rules file stays reasonable).
fn privileged_programs(ctx: &Ctx) -> Vec<String> {
    let s = fs_scan(ctx);
    let mut v: Vec<String> = s.suid.iter().chain(&s.sgid).cloned().collect();
    v.sort();
    v.dedup();
    v.truncate(300);
    v
}

/// A group is written when it has syscall rules, or when one of its watched paths exists here
/// (a watch on a path that doesn't exist is left out).
fn group_needed(ctx: &Ctx, g: &RuleGroup) -> bool {
    match g.key {
        "time-change" | "system-locale" | "kernel_modules" | "user_emulation" | "access" | "perm_mod" | "mounts" | "delete" => true,
        "privileged" => !privileged_programs(ctx).is_empty(),
        "perm_chng" | "usermod" => EXEC_RULES.iter().any(|(k, p)| *k == g.key && first_existing(ctx, p).is_some()),
        _ => g.watches.iter().any(|w| ctx.exists(w)),
    }
}

/// The syscall ABIs to write rules for: b64, plus b32 on x86_64. The tests always get both.
fn audit_arches(ctx: &Ctx) -> Vec<&'static str> {
    // 32-bit syscall rules only where 32-bit binaries can run on the kernel we target.
    if ctx.is_fake() || std::env::consts::ARCH == "x86_64" { vec!["b64", "b32"] } else { vec!["b64"] }
}

/// The rules file: for each needed group, a watch on each of its paths that exists and its
/// syscall rules; then the sudo log, if there is one. `auid>=UID_MIN -F auid!=unset` limits the
/// module rules to actions of people who logged in, not of daemons.
pub fn audit_rules_content(ctx: &Ctx) -> String {
    let min = ctx.uid_min();
    let mut s = String::from(
        "## Managed by ctrlpanel: audit rules from CIS 6.2.3.x and the DISA STIGs, loaded by augenrules.\n\
         ## Keys follow the CIS benchmark, so searches such as `ausearch -k identity` work as documented.\n",
    );
    for g in &RULE_GROUPS {
        if !group_needed(ctx, g) {
            continue;
        }
        s.push_str(&format!("\n## {}: {}\n", g.key, g.what));
        for w in g.watches.iter().filter(|w| ctx.exists(w)) {
            s.push_str(&format!("-w {w} -p wa -k {}\n", g.key));
        }
        for a in audit_arches(ctx) {
            match g.key {
                "time-change" => {
                    s.push_str(&format!("-a always,exit -F arch={a} -S adjtimex,settimeofday -k time-change\n"));
                    // a0=0x0: only setting CLOCK_REALTIME (clock id 0), as CIS has it.
                    s.push_str(&format!("-a always,exit -F arch={a} -S clock_settime -F a0=0x0 -k time-change\n"));
                }
                "system-locale" => s.push_str(&format!("-a always,exit -F arch={a} -S sethostname,setdomainname -k system-locale\n")),
                "kernel_modules" => s.push_str(&format!("-a always,exit -F arch={a} -S init_module,finit_module,delete_module -F auid>={min} -F auid!=unset -k kernel_modules\n")),
                // effective uid differs from the real one: a command run through sudo or su
                "user_emulation" => s.push_str(&format!("-a always,exit -F arch={a} -C euid!=uid -F auid!=unset -S execve -k user_emulation\n")),
                "access" => {
                    for e in ["EACCES", "EPERM"] {
                        s.push_str(&format!("-a always,exit -F arch={a} -S creat,open,openat,truncate,ftruncate -F exit=-{e} -F auid>={min} -F auid!=unset -k access\n"));
                    }
                }
                "perm_mod" => {
                    for calls in ["chmod,fchmod,fchmodat", "chown,fchown,lchown,fchownat", "setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr"] {
                        s.push_str(&format!("-a always,exit -F arch={a} -S {calls} -F auid>={min} -F auid!=unset -k perm_mod\n"));
                    }
                }
                "mounts" => s.push_str(&format!("-a always,exit -F arch={a} -S mount -F auid>={min} -F auid!=unset -k mounts\n")),
                "delete" => s.push_str(&format!("-a always,exit -F arch={a} -S rename,unlink,unlinkat,renameat -F auid>={min} -F auid!=unset -k delete\n")),
                _ => {}
            }
        }
        // execute rules: one per program, whatever the architecture
        if g.key == "privileged" {
            for p in privileged_programs(ctx) {
                s.push_str(&format!("-a always,exit -F path={p} -F perm=x -F auid>={min} -F auid!=unset -k privileged\n"));
            }
        }
        for (_, paths) in EXEC_RULES.iter().filter(|(k, _)| *k == g.key) {
            if let Some(p) = first_existing(ctx, paths) {
                s.push_str(&format!("-a always,exit -F path={p} -F perm=x -F auid>={min} -F auid!=unset -k {}\n", g.key));
            }
        }
        // An execute rule on kmod itself, which modprobe, insmod and rmmod are links to.
        // /bin/kmod on systems without merged /usr
        if let Some(kmod) = ["/usr/bin/kmod", "/bin/kmod", "/usr/sbin/kmod", "/sbin/kmod"].into_iter().find(|p| g.key == "kernel_modules" && ctx.exists(p)) {
            s.push_str(&format!("-a always,exit -F path={kmod} -F perm=x -F auid>={min} -F auid!=unset -k kernel_modules\n"));
        }
    }
    if ctx.exists("/var/log/sudo.log") {
        s.push_str("\n## sudo_log_file: the sudo log (CIS 6.2.3.3)\n-w /var/log/sudo.log -p wa -k sudo_log_file\n");
    }
    s
}

/// Every needed CIS key must have at least one loaded rule (`auditctl -l`).
pub fn audit_rules_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel audit system belongs to the container host");
    }
    if !ctx.have("auditctl") {
        return Finding::fail("auditd is not installed, so no audit rules are loaded");
    }
    let o = ctx.cmd(&["auditctl", "-l"]);
    if !o.ok() {
        return Finding::error(format!("auditctl -l: {} (needs root)", o.reason()));
    }
    // A rule's key shows as `-k KEY` at the end of its line, or as key=KEY.
    let has = |k: &str| o.out.lines().any(|l| l.ends_with(&format!("-k {k}")) || l.contains(&format!("key={k}")));
    let missing: Vec<String> = RULE_GROUPS.iter().filter(|g| group_needed(ctx, g) && !has(g.key)).map(|g| format!("{} ({})", g.key, g.what)).collect();
    if missing.is_empty() {
        Finding::pass("rules for every CIS audit key are loaded")
    } else {
        Finding::fail(format!("{} of the CIS audit rule groups are not loaded", missing.len())).items(missing)
    }
}

/// Write the rules file and load it with augenrules. Refused while the rules are locked
/// ("enabled 2" in `auditctl -s`, set by -e 2): nothing changes until a reboot then.
pub fn audit_rules_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    if !ctx.have("augenrules") && !ctx.installed().contains(ctx.family.audit_package()) {
        return Err("install and start auditd first (check log-auditd)".into());
    }
    if ctx.cmd(&["auditctl", "-s"]).out.lines().any(|l| l.trim() == "enabled 2") {
        return Err("audit rules are locked until reboot (immutable mode, -e 2): add the rules file and reboot".into());
    }
    // a machine with part of the CIS rules in files of its own: those stay where they are, as
    // the kernel refuses a rule twice and the whole load fails with it
    let (content, twice) = crate::sys::auditrules::without_loaded(ctx, AUDIT_RULES.rsplit('/').next().unwrap_or(AUDIT_RULES), &audit_rules_content(ctx));
    let mut plan = Plan::default().step(Step::Write { path: AUDIT_RULES.into(), content, mode: 0o640 });
    plan.after.push(owned(&["augenrules", "--load"]));
    if twice > 0 {
        plan.notes.push(format!("{twice} rule{} already loaded by another file in rules.d: commented out here", if twice == 1 { "" } else { "s" }));
    }
    plan.notes.push("rules on busy paths add audit log volume; the auditd.conf rotation settings decide how much is kept".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- journald


/// Storage=persistent: the journal survives a reboot. Explicit values are judged as they are.
/// When Storage= isn't set, the default depends on the systemd release (journald.conf(5) of
/// systemd 262 documents persistent; older releases documented auto), so the evidence decides:
/// the default the system's own journald.conf shows as a comment, then where the journal files
/// really are.
pub fn journald_storage_detect(ctx: &Ctx, _: &Check) -> Finding {
    let has_files = |base: &str| ctx.list(base).iter().any(|id| ctx.list(&format!("{base}/{id}")).iter().any(|f| f.contains(".journal")));
    let (on_disk, in_run) = (has_files("/var/log/journal"), has_files("/run/log/journal"));
    let set = systemd_conf_value(ctx, "systemd/journald.conf", "Journal", "Storage");
    let shipped = ["/etc/systemd/journald.conf", "/usr/lib/systemd/journald.conf"]
        .iter()
        .filter_map(|f| ctx.file(f))
        .find_map(|t| t.lines().find_map(|l| l.trim().strip_prefix("#Storage=").map(|v| v.trim().to_string())).filter(|v| !v.is_empty()));
    match set {
        Some((v, f)) if v == "persistent" => Finding::pass(format!("Storage=persistent ({f})")),
        Some((v, f)) if v != "auto" => Finding::fail(format!("Storage={v} ({f}): logs are lost at reboot")),
        None if shipped.as_deref() == Some("persistent") => Finding::pass("Storage isn't set, and this system's journald.conf shows persistent as the default"),
        _ if on_disk || ctx.exists("/var/log/journal") => Finding::warn("persistent in practice (/var/log/journal exists), but Storage=persistent isn't set, so a missing directory would make it volatile"),
        _ if in_run => Finding::fail("the journal is only in /run/log/journal: logs are lost at reboot"),
        Some(_) => Finding::fail("Storage=auto and /var/log/journal doesn't exist: logs live in /run and are lost at reboot"),
        None => Finding::warn("Storage isn't set; its default depends on the systemd release, and no journal files were found to tell"),
    }
}

/// Compress= is a boolean or a size threshold in bytes; it defaults to yes (journald.conf(5)).
pub fn journald_compress_detect(ctx: &Ctx, _: &Check) -> Finding {
    match systemd_conf_value(ctx, "systemd/journald.conf", "Journal", "Compress") {
        None => Finding::pass("Compress not set (default yes)"),
        Some((v, f)) if yes(&v) || v.parse::<u64>().is_ok_and(|n| n > 1) => Finding::pass(format!("Compress={v} ({f})")),
        Some((v, f)) => Finding::fail(format!("Compress={v} ({f})")),
    }
}

/// Set a key in ctrlpanel's journald drop-in, then restart journald so it takes effect.
fn journald_fix(ctx: &Ctx, key: &str, value: &str) -> Result<Plan, String> {
    let path = own_dropin(ctx, "journald", "Journal", key)?;
    let content = systemd_dropin(ctx, &path, "Journal", &[(key, value)]);
    let mut plan = Plan::default().step(Step::Write { path, content, mode: 0o644 });
    plan.after.push(owned(&["systemctl", "restart", "systemd-journald.service"]));
    Ok(plan)
}

/// Storage=persistent.
pub fn journald_storage_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    journald_fix(ctx, "Storage", "persistent")
}

/// Compress=yes.
pub fn journald_compress_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    journald_fix(ctx, "Compress", "yes")
}

// ------------------------------------------------------------------------------- sudo

/// ctrlpanel's sudoers drop-in. Its name has no dot, because sudo skips such files (see
/// `sudo_defaults`).
const SUDOERS_DROPIN: &str = "/etc/sudoers.d/60-ctrlpanel";

/// Whether /etc/sudoers reads /etc/sudoers.d: `@includedir`, or the older `#includedir`, which
/// is a directive despite the # (sudoers(5)).
pub(crate) fn sudoers_includes_dir(main: &str) -> bool {
    main.lines().any(|l| {
        let l = l.trim();
        (l.starts_with("@includedir") || l.starts_with("#includedir")) && l.contains("/etc/sudoers.d")
    })
}

/// Options from the global `Defaults` lines sudo reads, in order (see [`super::sudoers`]).
/// `Defaults:user` and the like don't count.
pub(crate) fn sudo_defaults(ctx: &Ctx) -> Option<Vec<String>> {
    sudoers::Sudoers::of(ctx).map(|s| s.options())
}

/// sudo's version from the first line of `sudo -V` ("Sudo version 1.9.15p5" is 1.9.15).
fn sudo_version(ctx: &Ctx) -> Option<(u32, u32, u32)> {
    let o = ctx.cmd(&["sudo", "-V"]);
    let v = o.out.lines().next()?.strip_prefix("Sudo version ")?.trim().to_string();
    let nums: Vec<u32> = v.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect();
    Some((*nums.first()?, *nums.get(1)?, *nums.get(2).unwrap_or(&0)))
}

/// use_pty set explicitly passes, !use_pty fails. Unset is a warning from sudo 1.9.14 on,
/// where it is on by default, and a failure before.
pub fn sudo_pty_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !sudoers::installed(ctx) {
        return Finding::na("sudo is not installed");
    }
    let Some(d) = sudo_defaults(ctx) else { return Finding::error("can't read the sudoers file (needs root)") };
    if d.iter().any(|o| o == "!use_pty") {
        return Finding::fail("Defaults !use_pty turns the pseudo-terminal off");
    }
    if d.iter().any(|o| o == "use_pty") {
        return Finding::pass("Defaults use_pty is set");
    }
    match sudo_version(ctx) {
        Some(v) if v >= (1, 9, 14) => Finding::warn(format!("on by default in sudo {}.{}.{}, but not set explicitly as CIS expects", v.0, v.1, v.2)),
        _ => Finding::fail("use_pty is not set: a command run with sudo can keep running after the session ends and inject input"),
    }
}

/// A logfile= option in a global Defaults line.
pub fn sudo_log_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !sudoers::installed(ctx) {
        return Finding::na("sudo is not installed");
    }
    // its visudo refuses the option, so the fix could never hold
    if ctx.cmd(&["sudo", "-V"]).out.starts_with("sudo-rs") {
        return Finding::na("sudo-rs has no log file of its own: it writes to the system log");
    }
    let Some(d) = sudo_defaults(ctx) else { return Finding::error("can't read the sudoers file (needs root)") };
    match d.iter().find_map(|o| o.strip_prefix("logfile=")) {
        Some(f) => Finding::pass(format!("sudo logs to {}", f.trim_matches('"'))),
        None => Finding::fail("no sudo log file: commands are only in the general system log"),
    }
}

/// Add a Defaults line to ctrlpanel's sudoers drop-in. `visudo -c` checks every sudoers file
/// before the change stays: one syntax error and sudo refuses to run at all. Mode 0440, as sudo
/// expects.
pub(crate) fn sudo_fix(ctx: &Ctx, line: &str) -> Result<Plan, String> {
    let path = sudoers::main_file(ctx);
    let main = ctx.file(path).ok_or_else(|| format!("can't read {path}"))?;
    if !sudoers_includes_dir(&main) {
        return Err(format!("{path} doesn't read /etc/sudoers.d; add `@includedir /etc/sudoers.d` with visudo first"));
    }
    let mut lines: Vec<String> = ctx.file(SUDOERS_DROPIN).unwrap_or_default().lines().filter(|l| l.starts_with("Defaults")).map(str::to_string).collect();
    if !lines.iter().any(|l| l == line) {
        lines.push(line.to_string());
    }
    let content = format!("# Managed by ctrlpanel (hardening fixes); checked with visudo -c before taking effect.\n{}\n", lines.join("\n"));
    Ok(Plan::default().step(Step::Write { path: SUDOERS_DROPIN.into(), content, mode: 0o440 }).step(Step::check(&["visudo", "-c"])))
}

/// Defaults use_pty.
pub fn sudo_pty_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    sudo_fix(ctx, "Defaults use_pty")
}

/// Defaults logfile="/var/log/sudo.log".
pub fn sudo_log_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    sudo_fix(ctx, "Defaults logfile=\"/var/log/sudo.log\"")
}

// ------------------------------------------------------------------------------- core dumps

/// ctrlpanel's pam_limits file for the core dump limit.
const LIMITS_FILE: &str = "/etc/security/limits.d/60-ctrlpanel.conf";

/// The limits file with `* hard core 0` (or `* - core 0`, which sets soft and hard), if any.
fn limits_core_zero(ctx: &Ctx) -> Option<String> {
    let mut files = vec!["/etc/security/limits.conf".to_string()];
    files.extend(ctx.list("/etc/security/limits.d").into_iter().filter(|n| n.ends_with(".conf")).map(|n| format!("/etc/security/limits.d/{n}")));
    files.into_iter().find(|f| {
        ctx.file(f).is_some_and(|t| {
            t.lines().any(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                matches!(w.as_slice(), ["*", "hard" | "-", "core", "0", ..])
            })
        })
    })
}

/// systemd-coredump is installed, or the kernel hands core dumps to it (kernel.core_pattern).
fn coredump_in_use(ctx: &Ctx) -> bool {
    ["/usr/lib/systemd/systemd-coredump", "/lib/systemd/systemd-coredump"].iter().any(|p| ctx.exists(p))
        || ctx.file("/proc/sys/kernel/core_pattern").is_some_and(|p| p.contains("systemd-coredump"))
}

/// Core dumps are off when every user's hard core limit is 0 and, where systemd-coredump
/// handles them, it neither stores nor processes them (Storage=none, ProcessSizeMax=0).
pub fn coredump_detect(ctx: &Ctx, _: &Check) -> Finding {
    let mut problems = Vec::new();
    if limits_core_zero(ctx).is_none() {
        problems.push("no `* hard core 0` in /etc/security/limits.conf or limits.d".to_string());
    }
    if coredump_in_use(ctx) {
        let storage = systemd_conf_value(ctx, "systemd/coredump.conf", "Coredump", "Storage").map(|v| v.0).unwrap_or_else(|| "external".into());
        if storage != "none" {
            problems.push(format!("systemd-coredump Storage={storage} keeps dumps on disk"));
        }
        let size = systemd_conf_value(ctx, "systemd/coredump.conf", "Coredump", "ProcessSizeMax").map(|v| v.0).unwrap_or_else(|| "default".into());
        if size != "0" {
            problems.push(format!("systemd-coredump ProcessSizeMax={size} still processes dumps"));
        }
    }
    if problems.is_empty() {
        Finding::pass("core dumps are disabled")
    } else {
        Finding::fail("core dumps can be written").items(problems)
    }
}

/// Add the limit line and the coredump drop-in, whichever is missing.
pub fn coredump_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    if limits_core_zero(ctx).is_none() {
        plan.steps.push(Step::Write { path: LIMITS_FILE.into(), content: "# Managed by ctrlpanel: no core dumps (CIS 1.5.3).\n*\thard\tcore\t0\n".into(), mode: 0o644 });
        plan.notes.push("the core limit applies to sessions started after this change".into());
    }
    if coredump_in_use(ctx) {
        let path = own_dropin(ctx, "coredump", "Coredump", "Storage")?;
        let content = systemd_dropin(ctx, &path, "Coredump", &[("Storage", "none"), ("ProcessSizeMax", "0")]);
        plan.steps.push(Step::Write { path, content, mode: 0o644 });
    }
    if plan.steps.is_empty() { Err("nothing to change".into()) } else { Ok(plan) }
}

// ------------------------------------------------------------------------------- TMOUT

/// ctrlpanel's profile.d script for the idle timeout.
const TMOUT_FILE: &str = "/etc/profile.d/60-ctrlpanel-tmout.sh";

/// The files shells read at start: /etc/profile, the system bashrc of Debian (bash.bashrc) and
/// RHEL (bashrc), and /etc/profile.d/*.sh.
fn shell_init_files(ctx: &Ctx) -> Vec<String> {
    let mut v = vec!["/etc/profile".to_string(), "/etc/bash.bashrc".to_string(), "/etc/bashrc".to_string()];
    v.extend(ctx.list("/etc/profile.d").into_iter().filter(|n| n.ends_with(".sh")).map(|n| format!("/etc/profile.d/{n}")));
    v
}

/// TMOUT must be 1 to 900 seconds, readonly (so a user can't unset it) and exported (so the
/// shells started from it get it too). The last value found in those files counts.
pub fn tmout_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (mut value, mut readonly, mut exported) = (None::<(u64, String)>, false, false);
    for f in shell_init_files(ctx) {
        let Some(t) = ctx.file(&f) else { continue };
        for l in t.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            if let Some(i) = l.find("TMOUT=") {
                let n: String = l[i + 6..].chars().take_while(char::is_ascii_digit).collect();
                if let Ok(n) = n.parse() {
                    value = Some((n, f.clone()));
                }
            }
            if l.contains("TMOUT") {
                // readonly and export can be separate lines, or one declare/typeset with both flags.
                readonly |= l.starts_with("readonly") || l.contains("declare -r") || l.contains("typeset -r") || l.contains("declare -xr") || l.contains("declare -rx");
                exported |= l.starts_with("export") || l.contains("declare -x") || l.contains("declare -rx") || l.contains("declare -xr");
            }
        }
    }
    match value {
        None => Finding::fail("TMOUT is not set: idle root shells stay open forever"),
        Some((0, f)) => Finding::fail(format!("TMOUT=0 in {f} turns the timeout off")),
        Some((n, f)) if n > 900 => Finding::fail(format!("TMOUT={n} in {f}, want 900 or less")),
        Some((n, f)) if !readonly || !exported => Finding::warn(format!("TMOUT={n} in {f}, but not readonly and exported, so a user can unset it")),
        Some((n, f)) => Finding::pass(format!("TMOUT={n} ({f}), readonly and exported")),
    }
}

/// TMOUT=900, readonly and exported, in a profile.d script.
pub fn tmout_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let content = "# Managed by ctrlpanel: log out idle interactive shells after 15 minutes (CIS 5.4.3.2).\n\
                   # Only interactive shells are affected; scripts and `ssh host command` are not.\n\
                   TMOUT=900\nreadonly TMOUT\nexport TMOUT\n";
    let mut plan = Plan::default().step(Step::Write { path: TMOUT_FILE.into(), content: content.into(), mode: 0o644 });
    if shell_init_files(ctx).iter().filter(|f| f.as_str() != TMOUT_FILE).any(|f| ctx.file(f).is_some_and(|t| t.contains("readonly TMOUT"))) {
        plan.notes.push("another file already makes TMOUT readonly; whichever runs first wins".into());
    }
    plan.notes.push("idle shells, including ones inside tmux or screen, exit after 15 minutes".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- accounts

/// Accounts whose /etc/shadow password field is empty: they need no password (shadow(5)).
pub fn empty_pw_detect(ctx: &Ctx, _: &Check) -> Finding {
    let Some(shadow) = ctx.file("/etc/shadow") else { return Finding::error("can't read /etc/shadow (needs root)") };
    let empty: Vec<String> = shadow.lines().filter_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.next()?.is_empty()).then(|| name.to_string())
    }).collect();
    if empty.is_empty() { Finding::pass("every account has a password or is locked") } else { Finding::fail(format!("{} account(s) log in without a password", empty.len())).items(empty) }
}

/// Lock each one (`usermod -L` puts a ! in front of the field); the undo sets it empty again.
pub fn empty_pw_fix(ctx: &Ctx, c: &Check, _: &Finding) -> Result<Plan, String> {
    let f = empty_pw_detect(ctx, c);
    let mut plan = Plan::default();
    for u in f.items {
        plan.steps.push(Step::run_undo(&["usermod", "-L", "--", &u], &["usermod", "-p", "", "--", &u]));
    }
    plan.notes.push("locked accounts can't log in with a password until one is set (passwd NAME)".into());
    Ok(plan)
}

/// Only root may have uid 0: any other uid-0 account is root under another name. Guidance
/// only.
pub fn uid0_detect(ctx: &Ctx, _: &Check) -> Finding {
    let extra: Vec<String> = crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default())
        .into_iter()
        .filter(|(n, uid, ..)| *uid == 0 && n != "root")
        .map(|(n, ..)| n)
        .collect();
    if extra.is_empty() {
        Finding::pass("only root has UID 0")
    } else {
        Finding::fail(format!("other accounts with UID 0 (root powers): {}. Remove them or give them their own UID (usermod -u)", extra.join(", "))).items(extra)
    }
}

/// System accounts CIS leaves alone: sync, shutdown and halt exist to run that one command at
/// login; nfsnobody is historical.
const SHELL_EXEMPT: [&str; 4] = ["sync", "shutdown", "halt", "nfsnobody"];

/// A shell that allows an interactive login: not nologin, not false, not empty. (passwd(5)
/// runs /bin/sh for an empty field, so an empty one is treated more kindly here than it is.)
fn login_shell(shell: &str) -> bool {
    !(shell.ends_with("/nologin") || shell.ends_with("/false") || shell.is_empty())
}

/// System accounts (uid below UID_MIN, not root, not exempt) must not have a login shell.
pub fn sys_shells_detect(ctx: &Ctx, _: &Check) -> Finding {
    let min = ctx.uid_min();
    let bad: Vec<String> = crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default())
        .into_iter()
        .filter(|(n, uid, _, _, _, shell)| *uid != 0 && *uid < min && !SHELL_EXEMPT.contains(&n.as_str()) && login_shell(shell))
        .map(|(n, uid, _, _, _, shell)| format!("{n} (uid {uid}): {shell}"))
        .collect();
    if bad.is_empty() { Finding::pass("system accounts can't log in interactively") } else { Finding::fail(format!("{} system account(s) have a login shell", bad.len())).items(bad) }
}

/// Give each one nologin (the family's path first, then the others); the undo restores its
/// shell.
pub fn sys_shells_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let nologin = [ctx.family.nologin(), "/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin"].into_iter().find(|p| ctx.exists(p)).ok_or("no nologin binary found")?;
    let min = ctx.uid_min();
    let mut plan = Plan::default();
    for (n, uid, _, _, _, shell) in crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default()) {
        if uid != 0 && uid < min && !SHELL_EXEMPT.contains(&n.as_str()) && login_shell(&shell) {
            plan.steps.push(Step::run_undo(&["usermod", "-s", nologin, "--", &n], &["usermod", "-s", &shell, "--", &n]));
        }
    }
    plan.notes.push("`su - ACCOUNT` stops working for these accounts; use `sudo -u ACCOUNT -s` or runuser instead".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- mounts

/// The file system type and options of what is mounted at `target`. mountinfo lists mounts in
/// mount order, so the last one at a path is the one on top.
pub(crate) fn mount_opts(ctx: &Ctx, target: &str) -> Option<(String, Vec<String>)> {
    let mounts = parse_mountinfo(&ctx.file("/proc/self/mountinfo").unwrap_or_default(), true);
    mounts.into_iter().rev().find(|m| m.target == target).map(|m| (m.fstype, m.options.split(',').map(str::to_string).collect()))
}

/// The options CIS asks for on /tmp and /dev/shm: no device files, no setuid, no executing.
const NO_OPTS: [&str; 3] = ["nodev", "nosuid", "noexec"];

/// /tmp must be its own file system with nodev, nosuid and noexec. Guidance only: noexec there
/// breaks some installers, so it is for the person to test.
pub fn tmp_detect(ctx: &Ctx, _: &Check) -> Finding {
    match mount_opts(ctx, "/tmp") {
        None => Finding::fail("/tmp is part of the root filesystem, so it can fill the disk and allows device files, setuid and exec").items(vec![
            "Use a tmpfs: add `tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime,size=2G 0 0` to /etc/fstab, or enable systemd's tmp.mount, then reboot.".into(),
            "noexec on /tmp breaks tools that run scripts from /tmp (some installers, package scripts); test first.".into(),
        ]),
        Some((fs, opts)) => {
            let missing: Vec<&str> = NO_OPTS.iter().copied().filter(|o| !opts.iter().any(|x| x == o)).collect();
            if missing.is_empty() {
                Finding::pass(format!("/tmp is a separate {fs} mount with nodev,nosuid,noexec"))
            } else {
                Finding::warn(format!("/tmp is a separate {fs} mount without {}", missing.join(","))).items(vec![format!("Add {} to the /tmp entry in /etc/fstab (or a tmp.mount drop-in) and remount.", missing.join(","))])
            }
        }
    }
}

/// /dev/shm must have nodev, nosuid and noexec.
pub fn shm_detect(ctx: &Ctx, _: &Check) -> Finding {
    match mount_opts(ctx, "/dev/shm") {
        None => Finding::na("/dev/shm is not mounted"),
        Some((_, opts)) => {
            let missing: Vec<String> = NO_OPTS.iter().filter(|o| !opts.iter().any(|x| x == *o)).map(|o| o.to_string()).collect();
            if missing.is_empty() { Finding::pass("/dev/shm has nodev,nosuid,noexec") } else { Finding::fail(format!("/dev/shm lacks {}", missing.join(","))).items(missing) }
        }
    }
}

/// Remount /dev/shm with the missing options now, and put them in its /etc/fstab line (or add a
/// line) for the next boot.
pub fn shm_fix(ctx: &Ctx, c: &Check, _: &Finding) -> Result<Plan, String> {
    let missing = shm_detect(ctx, c).items;
    if missing.is_empty() {
        return Err("nothing to change".into());
    }
    // The opposite of each option, for the undo's remount.
    let inverse: Vec<&str> = missing.iter().map(|o| match o.as_str() { "nodev" => "dev", "nosuid" => "suid", _ => "exec" }).collect();
    let mut plan = Plan::default().step(Step::Run {
        argv: owned(&["mount", "-o", &format!("remount,{}", missing.join(",")), "/dev/shm"]),
        undo: Some(owned(&["mount", "-o", &format!("remount,{}", inverse.join(",")), "/dev/shm"])),
    });
    let fstab = ctx.file("/etc/fstab").unwrap_or_default();
    let mut found = false;
    let mut out: Vec<String> = fstab
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if !l.trim_start().starts_with('#') && f.len() >= 4 && f[1] == "/dev/shm" {
                found = true;
                let mut opts: Vec<&str> = f[3].split(',').collect();
                for m in &missing {
                    if !opts.contains(&m.as_str()) {
                        opts.push(m);
                    }
                }
                let mut nf: Vec<String> = f.iter().map(|s| s.to_string()).collect();
                nf[3] = opts.join(",");
                nf.join("\t")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        out.push("tmpfs\t/dev/shm\ttmpfs\tdefaults,nodev,nosuid,noexec\t0\t0".into());
    }
    plan.steps.push(Step::Write { path: "/etc/fstab".into(), content: out.join("\n") + "\n", mode: 0o644 });
    // Only when the file verifies cleanly now: an fstab that already has problems would fail the
    // check for reasons that aren't this change's.
    if ctx.have("findmnt") && ctx.cmd(&["findmnt", "--verify"]).ok() {
        plan.steps.push(Step::check(&["findmnt", "--verify"]));
    }
    plan.notes.push("software that runs code from shared memory (some databases, JIT runtimes) can fail with noexec on /dev/shm".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- MAC, boot

/// SELinux enforcing, or AppArmor with at least one profile enforcing, passes. Permissive
/// SELinux, or AppArmor with nothing enforced, warns; neither one active fails.
pub fn mac_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("AppArmor/SELinux policy is enforced by the container host");
    }
    if let Some(e) = ctx.file("/sys/fs/selinux/enforce") {
        return match e.trim() {
            "1" => Finding::pass("SELinux is enforcing"),
            _ => Finding::warn("SELinux is permissive: it logs denials but blocks nothing (setenforce 1, and SELINUX=enforcing in /etc/selinux/config)"),
        };
    }
    if ctx.file("/sys/module/apparmor/parameters/enabled").is_some_and(|v| v.trim() == "Y") {
        let Some(profiles) = ctx.file("/sys/kernel/security/apparmor/profiles") else { return Finding::warn("AppArmor is enabled; run as root to count loaded profiles") };
        let enforce = profiles.lines().filter(|l| l.ends_with("(enforce)")).count();
        let complain = profiles.lines().filter(|l| l.ends_with("(complain)")).count();
        return if enforce > 0 {
            Finding::pass(format!("AppArmor: {enforce} profiles enforcing, {complain} complaining"))
        } else {
            Finding::warn(format!("AppArmor is enabled but nothing is enforced ({complain} profiles in complain mode)"))
        };
    }
    Finding::fail("no mandatory access control is active (AppArmor or SELinux)").items(vec![match ctx.family {
        Family::Rhel => "Set SELINUX=enforcing in /etc/selinux/config and reboot (a relabel may run first).".into(),
        Family::Arch => "Enable AppArmor: add lsm=landlock,lockdown,yama,integrity,apparmor,bpf to the kernel command line, install apparmor, enable apparmor.service, reboot.".into(),
        _ => "Install apparmor and apparmor-utils, make sure the kernel command line doesn't disable it (apparmor=0), and reboot.".into(),
    }])
}

/// Whether a GRUB configuration sets a superuser and a password for it. The RHEL family's
/// 01_users writes both into every grub.cfg, behind a test for ${GRUB2_PASSWORD}
/// (<https://github.com/rhboot/grub2/blob/fedora-42/util/grub.d/01_users.in>): that password is
/// in user.cfg, which grub2-setpassword writes (`user_cfg`), and without it nothing is set.
fn grub_password_set(cfg: &str, user_cfg: &str) -> bool {
    let lines = || cfg.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    let superuser = lines().filter_map(|l| l.strip_prefix("set ")).filter_map(|l| l.trim_start().strip_prefix("superusers=")).any(|v| !v.trim_matches(['"', '\'', ' ']).is_empty());
    let hash = lines().filter_map(|l| l.strip_prefix("password_pbkdf2 ")).filter_map(|l| l.split_whitespace().nth(1)).any(|h| {
        if h.contains("GRUB2_PASSWORD") {
            user_cfg.lines().any(|l| l.trim().strip_prefix("GRUB2_PASSWORD=").is_some_and(|v| v.trim_matches(['"', '\'']).starts_with("grub.pbkdf2.")))
        } else {
            h.starts_with("grub.pbkdf2.")
        }
    });
    superuser && hash
}

/// grub.cfg must define a superuser with a PBKDF2 password; without one, anyone at the console
/// can edit the boot entry. Guidance only: a password can stop unattended boots.
pub fn grub_pw_detect(ctx: &Ctx, _: &Check) -> Finding {
    let Some(cfg) = ["/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"].into_iter().find(|p| ctx.exists(p)) else {
        return Finding::na("no GRUB configuration (another boot loader, or a container)");
    };
    let Some(text) = ctx.file(cfg) else { return Finding::error(format!("can't read {cfg} (needs root)")) };
    // ${prefix} is grub.cfg's own directory, or the EFI system partition's (RHEL 8)
    let mut dirs = vec![cfg.trim_end_matches("/grub.cfg").to_string()];
    dirs.extend(ctx.list("/boot/efi/EFI").into_iter().map(|d| format!("/boot/efi/EFI/{d}")));
    let user_cfg: String = dirs.iter().filter_map(|d| ctx.file(&format!("{d}/user.cfg"))).collect::<Vec<_>>().join("\n");
    if grub_password_set(&text, &user_cfg) {
        Finding::pass(format!("{cfg} sets a boot loader superuser and password"))
    } else {
        Finding::fail("no boot loader password: anyone at the console can edit the kernel command line (init=/bin/sh)").items(vec![
            "RHEL family: grub2-setpassword sets one (in /boot/grub2/user.cfg) for the user root.".into(),
            "Elsewhere: create a hash with grub-mkpasswd-pbkdf2, add `set superusers=\"admin\"` and `password_pbkdf2 admin <hash>` to /etc/grub.d/40_custom, then regenerate grub.cfg (update-grub, grub-mkconfig).".into(),
            "Add --unrestricted to the default menu entries if unattended boots must keep working.".into(),
        ])
    }
}

// ------------------------------------------------------------------------------- firewall

/// The firewall front-end to use: the first installed, in the family's order of preference.
fn fw_tool(ctx: &Ctx) -> Option<&'static str> {
    let order: &[&'static str] = match ctx.family {
        Family::Rhel => &["firewall-cmd", "ufw", "nft"],
        _ => &["ufw", "firewall-cmd", "nft"],
    };
    order.iter().copied().find(|t| ctx.have(t))
}

/// A firewall must refuse incoming traffic nothing allowed, judged from the loaded rules
/// (sys::firewall::state): an input chain that drops by default, whoever wrote it (ufw,
/// firewalld, a hand-written nftables ruleset, iptables). Having nft or iptables installed
/// isn't a firewall, and neither is an active service with nothing that drops. IPv6 counts too,
/// unless it is turned off.
pub fn firewall_detect(ctx: &Ctx, _: &Check) -> Finding {
    let st = crate::sys::firewall::state(ctx);
    let v6_off = ctx.file("/proc/sys/net/ipv6/conf/all/disable_ipv6").is_some_and(|v| v.trim() == "1");
    let mut items: Vec<String> = st.why.clone();
    items.extend(st.warnings.iter().cloned());
    if st.v4 && (st.v6 || v6_off) {
        return Finding::pass(st.summary()).items(items);
    }
    if let Some(e) = &st.read_error
        && !st.v4
        && !st.v6
    {
        return Finding::error(e.clone());
    }
    if st.v4 || st.v6 {
        return Finding::warn(st.summary()).items(items);
    }
    if !ctx.have("ufw") && !ctx.have("firewall-cmd") && st.manager == crate::sys::firewall::Manager::None {
        items.push(match ctx.family {
            Family::Rhel => "install firewalld (Network > Firewall: s, or dnf install firewalld), then fix this check".into(),
            _ => "install ufw (Network > Firewall: s, or apt install ufw / pacman -S ufw), then fix this check".into(),
        });
    }
    Finding::fail(st.summary()).items(items)
}

/// The ports sshd listens on (22 when it isn't set); none when there is no SSH server.
fn ssh_ports(ctx: &Ctx) -> Vec<String> {
    match ctx.sshd() {
        Ok(s) => s.values.get("port").map(|p| p.split(',').map(str::to_string).collect()).unwrap_or_else(|| vec!["22".into()]),
        Err(_) => vec![],
    }
}

/// Exposed listeners that the new default-deny would block, for the preview: those on a port that no rule
/// lets in.
fn would_block(ctx: &Ctx, lets_in: &dyn Fn(u16) -> LetsIn) -> Vec<String> {
    if ctx.is_fake() {
        return vec![];
    }
    // Exposed TCP listeners that aren't on a port open to everybody, each port once.
    let mut seen = HashSet::new();
    crate::sys::net::sockets(true)
        .into_iter()
        .filter(|l| l.exposed && l.proto.starts_with("tcp") && seen.insert(l.port))
        .filter_map(|l| {
            Some(match lets_in(l.port) {
                LetsIn::Everybody => return None,
                LetsIn::Nobody => format!("{}/tcp ({})", l.port, l.process),
                LetsIn::NotOn(v) => format!("{}/tcp ({}; on {})", l.port, l.process, v.join(", ")),
                LetsIn::Some(v) => format!("{}/tcp ({}; except {})", l.port, l.process, v.join(", ")),
            })
        })
        .collect()
}

/// A ufw default policy from /etc/default/ufw (ACCEPT, DROP or REJECT) in ufw's own words:
/// allow, deny or reject.
fn ufw_policy(ctx: &Ctx, var: &str) -> String {
    let v = ctx.file("/etc/default/ufw").unwrap_or_default().lines().find_map(|l| l.strip_prefix(&format!("{var}="))).unwrap_or("").trim_matches('"').to_string();
    match v.as_str() {
        "ACCEPT" => "allow".into(),
        "REJECT" => "reject".into(),
        _ => "deny".into(),
    }
}

/// Turn the firewall on without cutting off SSH. First a timer that turns it off again in 180
/// seconds (the Guard step), then rules for the SSH ports, a deny-incoming default, and the
/// switch; the person then has 180 seconds to confirm, and if this session is lost the timer
/// undoes it.
pub fn firewall_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    // a hand-written nftables or iptables ruleset is the administrator's: turning on ufw or
    // firewalld beside it would put two managers on one ruleset
    let st = crate::sys::firewall::state(ctx);
    if matches!(st.manager, crate::sys::firewall::Manager::Nftables | crate::sys::firewall::Manager::Iptables) {
        return Err(format!("{}: make its input chain drop by default in your own configuration ({} for nftables); ctrlpanel doesn't rewrite a hand-written ruleset", st.summary(), crate::sys::firewall::nft_main_conf(ctx.family)));
    }
    let unit = format!("ctrlpanel-fw-revert-{}", now_epoch());
    let ports = ssh_ports(ctx);
    // what the rules there are let in, once the firewall is on
    let lets_in: Box<dyn Fn(u16) -> LetsIn>;
    let mut plan = match fw_tool(ctx) {
        Some("ufw") => {
            let ufw = ctx.bin("ufw");
            let added = ctx.cmd(&["ufw", "show", "added"]).out;
            // A rule of the administrator's that denies or rejects an SSH port: `ufw allow` for the
            // same port would replace it (ufw: "Rules updated"), and rollback's `ufw delete allow`
            // would then lose it, while a narrower deny (from one network) stays ahead of the
            // allow, so SSH would not stay reachable as promised. Neither is decided for them.
            if let Some(rule) = ports.iter().find_map(|p| ufw_denies(&added, p)) {
                return Err(format!("ufw already has `{rule}`, which blocks SSH: ctrlpanel won't override or drop your rule. Remove or narrow it (ufw delete ...), or allow SSH yourself, then run this fix"));
            }
            let mut plan = Plan::default().step(Step::Guard { argv: revert_timer(ctx, &unit, &[&ufw, "--force", "disable"]) });
            let apps = ctx.list("/etc/ufw/applications.d").iter().filter_map(|n| ctx.file(&format!("/etc/ufw/applications.d/{n}"))).collect::<Vec<_>>().join("\n");
            for p in &ports {
                // A rule that already allows the port is enough, as is ufw's OpenSSH application profile
                // for port 22.
                let covered = p.parse().is_ok_and(|n| matches!(ufw_lets_in(&added, &apps, n), LetsIn::Everybody | LetsIn::NotOn(_))) || (p == "22" && added.lines().any(|l| l.trim().starts_with("ufw allow OpenSSH")));
                if !covered {
                    plan.steps.push(Step::Run {
                        argv: owned(&[&ufw, "allow", &format!("{p}/tcp"), "comment", "ctrlpanel: keep SSH reachable"]),
                        undo: Some(owned(&[&ufw, "delete", "allow", &format!("{p}/tcp")])),
                    });
                }
            }
            let input = ufw_policy(ctx, "DEFAULT_INPUT_POLICY");
            if input == "allow" {
                plan.steps.push(Step::run_undo(&[&ufw, "default", "deny", "incoming"], &[&ufw, "default", &input, "incoming"]));
            }
            // Debian's and Ubuntu's package turns the unit on; Arch's leaves it off, and `ufw enable`
            // doesn't: the firewall was gone after the next boot
            if ctx.cmd(&["systemctl", "is-enabled", "ufw.service"]).out.trim() == "disabled" {
                plan.steps.push(Step::run_undo(&[&ctx.bin("systemctl"), "enable", "ufw.service"], &[&ctx.bin("systemctl"), "disable", "ufw.service"]));
            }
            plan.steps.push(Step::run_undo(&[&ufw, "--force", "enable"], &[&ufw, "--force", "disable"]));
            lets_in = Box::new(move |p| ufw_lets_in(&added, &apps, p));
            plan.notes.push("enabling ufw also applies its kernel network settings from /etc/ufw/sysctl.conf; ufw doesn't revert those when disabled (they reset at reboot)".into());
            plan
        }
        Some("firewall-cmd") => {
            let systemctl = ctx.bin("systemctl");
            // as the rollback does: one that started at boot already, and was only stopped, stays so
            let back: &[&str] = if systemd::now(ctx, "firewalld.service").enabled { &["stop"] } else { &["disable", "--now"] };
            let mut plan = Plan::default().step(Step::Guard { argv: revert_timer(ctx, &unit, &[&[systemctl.as_str()], back, &["firewalld.service"]].concat()) });
            // The default zone decides for interfaces no other zone claims. Fedora's and RHEL's
            // public zone allows the ssh service (port 22), but an administrator may have chosen
            // drop or block, or removed ssh: each SSH port the zone doesn't allow goes into its
            // permanent configuration (firewall-offline-cmd, as firewalld isn't running yet).
            let zone = ctx.cmd(&["firewall-offline-cmd", "--get-default-zone"]).out.trim().to_string();
            if zone.is_empty() || !zone.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                return Err("can't read firewalld's default zone (firewall-offline-cmd --get-default-zone)".into());
            }
            let zarg = format!("--zone={zone}");
            let ask = |what: &str| ctx.cmd(&["firewall-offline-cmd", &zarg, what]).out;
            let (services, open, target) = (ask("--list-services"), ask("--list-ports"), ask("--get-target"));
            let mut open_ports: Vec<(u16, u16)> = open.split_whitespace().filter_map(|o| o.strip_suffix("/tcp")).flat_map(crate::report::port_ranges).collect();
            open_ports.extend(services.split_whitespace().flat_map(crate::report::firewalld_service_ports).filter(|(.., proto)| proto == "tcp").map(|(a, b, _)| (a, b)));
            let everything = target.trim() == "ACCEPT";
            lets_in = Box::new(move |p| if everything || open_ports.iter().any(|(a, b)| (*a..=*b).contains(&p)) { LetsIn::Everybody } else { LetsIn::Nobody });
            for p in &ports {
                let allowed = target.trim() == "ACCEPT" || open.split_whitespace().any(|o| o == format!("{p}/tcp")) || (p == "22" && services.split_whitespace().any(|s| s == "ssh"));
                if allowed {
                    continue;
                }
                // firewall-offline-cmd reads --remove-service as its lokkit-compatible option, which
                // can't be combined with --zone ("Can't use lokkit options with other options",
                // exit 2); --remove-service-from-zone is the zone form
                let (add, remove) = if p == "22" { ("--add-service=ssh".to_string(), "--remove-service-from-zone=ssh".to_string()) } else { (format!("--add-port={p}/tcp"), format!("--remove-port={p}/tcp")) };
                plan.steps.push(Step::run_undo(&["firewall-offline-cmd", &zarg, &add], &["firewall-offline-cmd", &zarg, &remove]));
            }
            if zone != "public" {
                plan.notes.push(format!("firewalld's default zone is {zone}: SSH is allowed there"));
            }
            // Undone after the stop below (undos run in reverse): firewalld stopped while it is still
            // starting leaves its nftables table loaded with no daemon (firewalld 1.3.4 on
            // AlmaLinux 9), so the machine would stay firewalled after the rollback. Only the
            // leftover of a stopped firewalld is removed.
            plan.steps.push(Step::Run {
                argv: vec!["true".into()],
                undo: Some(owned(&["sh", "-c", "systemctl is-active --quiet firewalld.service || nft delete table inet firewalld 2>/dev/null; true"])),
            });
            plan.steps.push(systemd::start_step("firewalld.service", systemd::now(ctx, "firewalld.service")));
            // firewall-cmd answers once firewalld has finished starting, so a stop after this
            // removes its rules; it also proves firewalld came up
            plan.steps.push(Step::Check { argv: owned(&["firewall-cmd", "--state"]) });
            plan
        }
        _ => return Err("automatic setup covers ufw and firewalld; install one of them first".into()),
    };
    plan.keep = Some(Keep { secs: 180, unit: format!("{unit}.timer") });
    if ports.is_empty() {
        plan.notes.push("no SSH server found, so no SSH rule is added".into());
    } else {
        plan.notes.push(format!("SSH stays reachable on port {}", ports.join(", ")));
    }
    let blocked = would_block(ctx, &|p| match lets_in(p) {
        LetsIn::Nobody | LetsIn::Some(_) if ports.contains(&p.to_string()) => LetsIn::Everybody,
        other => other,
    });
    if !blocked.is_empty() {
        plan.notes.push(format!("these listening ports become unreachable from other machines: {} (allow them before confirming if they must stay open)", blocked.join(", ")));
    }
    Ok(plan)
}

/// The first rule in `ufw show added` that denies or rejects SSH port `port` (by number, with
/// /tcp, after `port`, or as ufw's ssh and OpenSSH names for 22), as ufw prints it.
pub(crate) fn ufw_denies(added: &str, port: &str) -> Option<String> {
    let tcp = format!("{port}/tcp");
    added.lines().map(str::trim).find(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let blocks = w.first() == Some(&"ufw") && w.iter().skip(1).take(3).any(|t| matches!(*t, "deny" | "reject"));
        let names = w.iter().enumerate().any(|(i, t)| {
            let after_port = i > 0 && w[i - 1] == "port";
            *t == tcp || (*t == port && (after_port || i <= 3)) || (port == "22" && matches!(*t, "ssh" | "OpenSSH" | "ssh/tcp"))
        });
        blocks && names
    }).map(str::to_string)
}

/// Whom the rules of a firewall let in at a port.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum LetsIn {
    Nobody,
    /// Only what each of these says: "from 10.0.0.0/8", "in on wg0".
    Some(Vec<String>),
    /// All but those who come in on these interfaces.
    NotOn(Vec<String>),
    Everybody,
}

/// Whom the rules in `ufw show added` let in at TCP port `port`: the first one that fits decides (ufw(8)).
/// `apps`: the text of /etc/ufw/applications.d, for a rule that names an application there.
pub(crate) fn ufw_lets_in(added: &str, apps: &str, port: u16) -> LetsIn {
    // "80,443/tcp", "8000:8010/tcp", "22"
    let covers = |spec: &str| {
        let (ports, proto) = spec.split_once('/').unwrap_or((spec, "tcp"));
        proto == "tcp" && ports.split(',').any(|p| p.split_once(':').or_else(|| p.split_once('-')).map_or_else(|| p.parse() == Ok(port), |(a, b)| a.parse().is_ok_and(|a: u16| a <= port) && b.parse().is_ok_and(|b: u16| port <= b)))
    };
    let app = |name: &str| {
        let text = apps.split_once(&format!("[{name}]")).map_or("", |(_, t)| t);
        text.lines().skip(1).take_while(|l| !l.starts_with('[')).filter_map(|l| l.strip_prefix("ports=")).flat_map(|l| l.split('|')).any(|s| covers(s.trim()))
    };
    let (mut some, mut shut): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for l in added.lines() {
        let l = l.split(" comment ").next().unwrap_or("").trim();
        let Some((what, rule)) = l.strip_prefix("ufw ").and_then(|r| r.split_once(' ')) else { continue };
        let allows = matches!(what, "allow" | "limit");
        if !allows && !matches!(what, "deny" | "reject") {
            continue;
        }
        // a name with a blank is in quotes, and is one word here
        let quoted = rule.split('\'').nth(1);
        let plain = quoted.map_or_else(|| rule.to_string(), |q| rule.replace(&format!("'{q}'"), "'"));
        let mut w: Vec<&str> = plain.split_whitespace().map(|x| if x == "'" { quoted.unwrap_or("") } else { x }).filter(|x| !matches!(*x, "log" | "log-all")).collect();
        if w.first() == Some(&"in") && w.get(1) != Some(&"on") {
            w.remove(0);
        }
        let after = |from: usize, key: &str| w.iter().skip(from).position(|x| *x == key).and_then(|i| w.get(from + i + 1)).copied();
        if w.is_empty() || w[0] == "out" || after(0, "proto").is_some_and(|p| p != "tcp") {
            continue;
        }
        let to = w.iter().position(|x| *x == "to");
        let fits = match to {
            Some(to) => after(to, "port").map_or_else(|| after(to, "app").is_none_or(app), covers),
            // "in on eth0", "from 10.1.2.3": everything that comes from there
            None if matches!(w[0], "in" | "from" | "on") => true,
            None => covers(w[0]) || app(w[0]),
        };
        if !fits {
            continue;
        }
        let mut limits: Vec<String> = [("from", "from"), ("on", "in on"), ("to", "to")].iter().filter_map(|(key, say)| Some(format!("{say} {}", after(0, key).filter(|v| *v != "any")?))).collect();
        // "from any port 53": only what comes from that port, not what goes to it
        if let Some(i) = w.iter().position(|x| *x == "from").filter(|i| matches!(w.get(i + 2), Some(&"port" | &"app")) && w.len() > i + 3) {
            limits.push(format!("from {} {}", w[i + 2], w[i + 3]));
        }
        match (allows, limits.is_empty()) {
            (true, true) if !shut.is_empty() => return LetsIn::NotOn(shut),
            (true, true) => return LetsIn::Everybody,
            (true, false) => some.push(limits.join(" ")),
            (false, true) => break,
            // what one address is refused doesn't close it for the others; an interface can be all there is
            (false, false) => shut.extend(limits.iter().filter(|_| limits.len() == 1).filter_map(|l| l.strip_prefix("in on ")).map(str::to_string)),
        }
    }
    if some.is_empty() { LetsIn::Nobody } else { LetsIn::Some(some) }
}

/// A transient timer that reverts the change by itself unless it is stopped ([`crate::sys::keep::TIMER_SECS`]).
fn revert_timer(ctx: &Ctx, unit: &str, cmd: &[&str]) -> Vec<String> {
    let mut v = vec![
        ctx.bin("systemd-run"),
        format!("--unit={unit}"),
        format!("--on-active={}", crate::sys::keep::TIMER_SECS),
        "--timer-property=AccuracySec=1s".into(),
        "--description=ctrlpanel: undo the firewall change unless it is confirmed".into(),
    ];
    v.extend(cmd.iter().map(|s| s.to_string()));
    v
}

// ------------------------------------------------------------------------------- time sync

/// The time synchronization services ctrlpanel knows, by their unit names on the families.
const TIME_UNITS: [&str; 7] = ["systemd-timesyncd.service", "chronyd.service", "chrony.service", "ntpd.service", "ntp.service", "ntpsec.service", "openntpd.service"];

/// Exactly one time service should run: none lets the clock drift, several fight over it.
/// Aliases (chrony.service for chronyd.service) count once, by unit id.
pub fn timesync_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the clock belongs to the container host");
    }
    let mut seen = HashSet::new();
    let active: Vec<String> = unit_states(ctx, &TIME_UNITS).into_iter().filter(|u| u.active == "active" && seen.insert(u.id.clone())).map(|u| u.id).collect();
    match active.len() {
        0 => Finding::fail("no time synchronization service is running: logs and certificates drift"),
        1 => Finding::pass(format!("{} keeps the clock in sync", active[0])),
        _ => Finding::warn(format!("several time services run at once and fight over the clock: {}", active.join(", "))),
    }
}

/// Enable one: the first installed of timesyncd and chrony, else install the family's usual
/// one (chrony on RHEL, systemd-timesyncd elsewhere).
pub fn timesync_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let loaded = unit_states(ctx, &TIME_UNITS);
    let pick = ["systemd-timesyncd.service", "chronyd.service", "chrony.service"].into_iter().find(|u| loaded.iter().any(|l| l.name == *u));
    let mut plan = Plan::default();
    let unit = match pick {
        Some(u) => u,
        None => {
            let (pkg, unit) = if ctx.family == Family::Rhel { ("chrony", "chronyd.service") } else { ("systemd-timesyncd", "systemd-timesyncd.service") };
            let inst = packages::install_argv(ctx.family, &[pkg]).ok_or("no supported package manager")?;
            let rm = packages::remove_argv(ctx.family, &[pkg]).ok_or("no supported package manager")?;
            plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
            unit
        }
    };
    plan.steps.push(systemd::start_step(unit, systemd::now(ctx, unit)));
    Ok(plan)
}

// ------------------------------------------------------------------------------- updates

/// ctrlpanel's apt configuration for unattended upgrades. apt reads apt.conf.d in name order and
/// later files win, so 52 comes after 20auto-upgrades and 50unattended-upgrades.
pub const AUTO_UPGRADES_FILE: &str = "/etc/apt/apt.conf.d/52ctrlpanel-auto-upgrades";

/// The same for a value that a file with a later name sets, such as the 52unattended-upgrades-local that the
/// README of unattended-upgrades recommends.
pub const AUTO_UPGRADES_LAST: &str = "/etc/apt/apt.conf.d/zz-ctrlpanel";

/// Read after all of apt.conf.d (apt.conf(5)), so nothing in there wins over it.
const APT_CONF: &str = "/etc/apt/apt.conf";

/// The files apt reads, in its order. It leaves out those with a dot in the name but for .conf, and those
/// with other characters (apt.conf(5)).
fn apt_files(ctx: &Ctx) -> Vec<String> {
    let read = |f: &String| f.rsplit('/').next().is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && (!n.contains('.') || n.ends_with(".conf")));
    let mut v: Vec<String> = ctx.glob("/etc/apt/apt.conf.d/*").into_iter().filter(read).collect();
    v.extend(ctx.exists(APT_CONF).then(|| APT_CONF.to_string()));
    v
}

/// Whether a file of apt's configuration gives `name` (APT::Periodic::Enable) a value: written out, or by its
/// last part within the braces of its scope.
fn apt_sets(text: &str, name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let last = name.rsplit("::").next().unwrap_or(&name);
    text.lines().map(|l| l.split("//").next().unwrap_or("").trim().to_ascii_lowercase()).filter(|l| !l.starts_with('#')).any(|l| {
        l.match_indices(last).any(|(i, _)| {
            let (head, tail) = (&l[..i], &l[i + last.len()..]);
            let word = l[..i + last.len()].rsplit([' ', '\t', '{', ';']).next().unwrap_or("");
            let value = tail.trim_start();
            tail.starts_with([' ', '\t']) && !value.is_empty() && !value.starts_with(['{', ':']) && (word == name || word == last && !head.ends_with(':'))
        })
    })
}

/// The file whose value for `name` apt uses.
pub fn apt_set_in(ctx: &Ctx, name: &str) -> Option<String> {
    apt_files(ctx).into_iter().rev().find(|f| ctx.file(f).is_some_and(|t| apt_sets(&t, name)))
}

/// The steps that give these keys of apt's configuration a value, or with None take the panel's out. apt has
/// to report the values then.
pub(crate) fn apt_steps(ctx: &Ctx, sets: &Sets) -> Result<Vec<Step>, String> {
    let own = [AUTO_UPGRADES_FILE, AUTO_UPGRADES_LAST];
    let which = |name: &str| match apt_files(ctx).into_iter().rev().find(|f| !own.contains(&f.as_str()) && ctx.file(f).is_some_and(|t| apt_sets(&t, name))) {
        Some(f) if f == APT_CONF => Err(format!("{f} sets {name}, and apt reads it after every file of the panel's: change it there")),
        f => own_file(own, f, name),
    };
    let mut steps = own_steps(ctx, own, sets, &which, &apt_set)?;
    steps.extend(sets.iter().filter_map(|(k, v)| v.map(|v| Step::Verify { argv: owned(&["apt-config", "dump", k]), expect: format!("{k} \"{v}\";") })));
    Ok(steps)
}

/// ctrlpanel's apt configuration with these keys set, or with None taken out, and the others kept.
pub(crate) fn apt_set(text: &str, sets: &Sets) -> String {
    let mut out: Vec<String> = text.lines().filter(|l| !sets.iter().any(|(k, _)| l.trim_start().strip_prefix(k).is_some_and(|r| r.starts_with(' ')))).map(str::to_string).collect();
    if out.is_empty() {
        out.push("// Managed by ctrlpanel: automatic updates.".into());
    }
    out.extend(sets.iter().filter_map(|(k, v)| v.map(|v| format!("{k} \"{v}\";"))));
    out.join("\n") + "\n"
}

/// A value from apt's merged configuration (`apt-config dump`), so every file counts.
fn apt_periodic(ctx: &Ctx, key: &str) -> Option<String> {
    let o = ctx.cmd(&["apt-config", "dump", "APT::Periodic"]);
    o.out.lines().find_map(|l| l.strip_prefix(&format!("APT::Periodic::{key} "))).map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string())
}

/// The timer that runs unattended-upgrades: (LoadState, UnitFileState, ActiveState); None where
/// systemd can't say (then cron.daily's apt-compat runs it).
fn apt_upgrade_timer(ctx: &Ctx) -> Option<(String, String, String)> {
    let o = ctx.cmd(&["systemctl", "show", "--property=LoadState,UnitFileState,ActiveState", APT_TIMER]);
    let get = |k: &str| o.out.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").to_string();
    let t = (get("LoadState="), get("UnitFileState="), get("ActiveState="));
    (o.ok() && matches!(t.0.as_str(), "loaded" | "masked")).then_some(t)
}

/// apt's own timer for it (apt.systemd.daily install).
const APT_TIMER: &str = "apt-daily-upgrade.timer";

/// Why unattended-upgrades never runs although it is switched on: APT::Periodic::Enable 0 turns
/// off everything periodic (apt.systemd.daily,
/// <https://salsa.debian.org/apt-team/apt/-/blob/main/debian/apt.systemd.daily>), and nothing
/// starts it with its timer masked, or disabled and stopped.
fn apt_periodic_stopped(ctx: &Ctx) -> Option<String> {
    if apt_periodic(ctx, "Enable").as_deref() == Some("0") {
        return Some("APT::Periodic::Enable is 0, which turns off every periodic apt job".into());
    }
    let (load, file, active) = apt_upgrade_timer(ctx)?;
    (load == "masked" || !(is_enabled(&file) || active == "active")).then(|| format!("{APT_TIMER}, which runs it, is {}", if load == "masked" { "masked".to_string() } else { format!("{file} and {active}") }))
}

/// Debian: unattended-upgrades installed, APT::Periodic::Unattended-Upgrade not 0, and nothing
/// keeping it from running; a warning when the package lists aren't refreshed. RHEL: an
/// enabled dnf-automatic timer that installs (dnf-automatic-install.timer, or any of them with
/// apply_updates = yes). Arch: information only.
pub fn auto_updates_detect(ctx: &Ctx, _: &Check) -> Finding {
    match ctx.family {
        Family::Debian => {
            if !ctx.installed().contains("unattended-upgrades") {
                return Finding::fail("unattended-upgrades is not installed: security fixes wait for someone to run apt");
            }
            match apt_periodic(ctx, "Unattended-Upgrade") {
                Some(v) if v != "0" && !v.is_empty() && apt_periodic_stopped(ctx).is_some() => Finding::fail(format!("unattended-upgrades is on but never runs: {}", apt_periodic_stopped(ctx).unwrap_or_default())),
                Some(v) if v != "0" && !v.is_empty() && apt_periodic(ctx, "Update-Package-Lists").is_none_or(|l| l == "0" || l.is_empty()) => {
                    Finding::warn("unattended-upgrades runs, but nothing refreshes the package lists (APT::Periodic::Update-Package-Lists is 0 or unset): it sees new updates only after an apt update by hand")
                }
                Some(v) if v != "0" && !v.is_empty() => Finding::pass(format!("unattended-upgrades runs (APT::Periodic::Unattended-Upgrade \"{v}\")")),
                _ => Finding::fail("unattended-upgrades is installed but switched off (APT::Periodic::Unattended-Upgrade is 0 or unset)"),
            }
        }
        Family::Rhel => {
            let st = unit_states(ctx, &["dnf-automatic-install.timer", "dnf-automatic.timer", "dnf5-automatic.timer"]);
            // dnf5 reads /etc/dnf/automatic.conf and then its drop-ins (dnf5-automatic(8))
            let confs: Vec<String> = std::iter::once("/etc/dnf/automatic.conf".to_string()).chain(ctx.glob("/etc/dnf/automatic.conf.d/*.conf")).collect();
            let apply = confs.iter().filter_map(|f| ctx.file(f)).flat_map(|t| t.lines().map(|l| l.replace(' ', "")).filter(|l| l.starts_with("apply_updates=")).collect::<Vec<_>>()).last().is_some_and(|l| matches!(l.trim_start_matches("apply_updates=").to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on"));
            let applies = |u: &str| u == "dnf-automatic-install.timer" || apply;
            match st.iter().find(|u| is_enabled(&u.enabled) && applies(&u.name)) {
                Some(u) => Finding::pass(format!("{} installs updates automatically", u.name)),
                None => Finding::fail("no dnf-automatic timer installs updates"),
            }
        }
        Family::Arch => Finding::info("Arch is a rolling release where unattended upgrades are discouraged; read archlinux.org/news before each upgrade"),
        Family::Other => Finding::na("unsupported family"),
    }
}

/// The drop-in the dnf5 automatic fix writes.
pub const DNF5_AUTOMATIC_DROPIN: &str = "/etc/dnf/automatic.conf.d/50-ctrlpanel.conf";

/// Debian: install unattended-upgrades and switch it on. RHEL: install dnf-automatic and enable
/// the timer that installs; on dnf5, the automatic plugin with a drop-in that applies security
/// updates, and dnf5-automatic.timer.
pub fn auto_updates_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    match ctx.family {
        Family::Debian => {
            if !ctx.installed().contains("unattended-upgrades") {
                plan.steps.push(Step::run_undo(&["apt-get", "-y", "install", "unattended-upgrades"], &["apt-get", "-y", "remove", "unattended-upgrades"]));
            }
            // what System settings keeps in the same file (restarts, clean-up) stays
            plan.steps.extend(apt_steps(ctx, &["APT::Periodic::Enable", "APT::Periodic::Update-Package-Lists", "APT::Periodic::Unattended-Upgrade"].map(|k| (k, Some("1"))))?);
            if let Some((load, file, active)) = apt_upgrade_timer(ctx) {
                // each step only for what isn't so yet: its undo then restores what was
                if load == "masked" {
                    plan.steps.push(Step::run_undo(&["systemctl", "unmask", APT_TIMER], &["systemctl", "mask", APT_TIMER]));
                }
                // masking leaves the link that enables it
                if !is_enabled(&file) && !(load == "masked" && ctx.exists(&format!("/etc/systemd/system/timers.target.wants/{APT_TIMER}"))) {
                    plan.steps.push(Step::run_undo(&["systemctl", "enable", APT_TIMER], &["systemctl", "disable", APT_TIMER]));
                }
                if active != "active" {
                    plan.steps.push(Step::run_undo(&["systemctl", "start", APT_TIMER], &["systemctl", "stop", APT_TIMER]));
                }
            }
            plan.notes.push("unattended-upgrades installs from the security pocket by default (Allowed-Origins in 50unattended-upgrades); reboots stay manual unless Automatic-Reboot is set".into());
        }
        Family::Rhel => {
            if ctx.have("dnf5") && !ctx.have("dnf-3") {
                // dnf5 (Fedora 41 on): the automatic plugin, a drop-in that applies security
                // updates, and its timer (dnf5-automatic(8))
                if !ctx.installed().contains("dnf5-plugin-automatic") {
                    plan.steps.push(Step::run_undo(&["dnf", "-y", "install", "dnf5-plugin-automatic"], &["dnf", "-y", "remove", "dnf5-plugin-automatic"]));
                }
                // what System settings keeps in the same file (restarts, which updates) stays
                let (kind, reboot) = (sysset::dnf_value(ctx, "upgrade_type"), sysset::dnf_value(ctx, "reboot"));
                let mut sets = vec![("apply_updates", Some("yes"))];
                if kind.is_none() {
                    sets.push(("upgrade_type", Some("security")));
                }
                plan.steps.push(Step::Mkdir { path: "/etc/dnf/automatic.conf.d".into(), mode: 0o755 });
                plan.steps.extend(sysset::dnf5_steps(ctx, &sets)?);
                plan.steps.push(Step::run_undo(&["systemctl", "enable", "dnf5-automatic.timer"], &["systemctl", "disable", "dnf5-automatic.timer"]));
                plan.steps.push(Step::run_undo(&["systemctl", "start", "dnf5-automatic.timer"], &["systemctl", "stop", "dnf5-automatic.timer"]));
                plan.notes.push(match kind {
                    None => "security updates only (upgrade_type = security): Tuning › System settings has a setting for every update".into(),
                    Some((v, f)) => format!("which updates: upgrade_type = {v}, as {f} says"),
                });
                plan.notes.push(reboot.map_or("reboots stay manual (reboot = never)".into(), |(v, f)| format!("restarts: reboot = {v}, as {f} says")));
                return Ok(plan);
            }
            if !ctx.installed().contains("dnf-automatic") {
                plan.steps.push(Step::run_undo(&["dnf", "-y", "install", "dnf-automatic"], &["dnf", "-y", "remove", "dnf-automatic"]));
            }
            plan.steps.push(systemd::start_step("dnf-automatic-install.timer", systemd::now(ctx, "dnf-automatic-install.timer")));
            plan.notes.push("dnf-automatic-install.timer applies every available update, not only security ones; set upgrade_type = security in /etc/dnf/automatic.conf to narrow it".into());
        }
        _ => return Err("no automatic updates on this family".into()),
    }
    Ok(plan)
}

/// How many updates `dnf check-update` lists: lines of a name.arch, a version and a repository
/// (the "Obsoleting packages" part and wrapped lines left out).
fn dnf_pending_count(out: &str) -> usize {
    out.lines()
        .take_while(|l| !l.starts_with("Obsoleting"))
        .filter(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            w.len() == 3 && w[0].contains('.') && w[1].chars().next().is_some_and(|c| c.is_ascii_digit())
        })
        .count()
}

/// A dnf query answered from dnf's cache (`-C`), as apt's check reads the cached lists: with
/// expired metadata dnf otherwise downloads every repository's before it answers, which on a slow
/// mirror takes minutes. With no cache at all (dnf 4 and 5 both say "Cache-only enabled but no
/// cache"), the query refreshing it. The answer, and whether it came from the cache.
fn dnf_query(ctx: &Ctx, args: &[&str]) -> (crate::util::Output, bool) {
    let cached: Vec<&str> = ["dnf", "-C", "-q"].into_iter().chain(args.iter().copied()).collect();
    let o = ctx.cmd(&cached);
    // check-update exits 100 with updates waiting: the message, not the status, says no cache
    if !format!("{}\n{}", o.out, o.err).contains("Cache-only enabled but no cache") {
        return (o, true);
    }
    let fresh: Vec<&str> = ["dnf", "-q"].into_iter().chain(args.iter().copied()).collect();
    (ctx.cmd_metadata(&fresh), false)
}

/// Security updates waiting: from apt's cached lists, dnf's security advisories (from its cache
/// where it has one), or arch-audit when it is installed.
pub fn pending_sec_detect(ctx: &Ctx, _: &Check) -> Finding {
    match ctx.family {
        Family::Debian => {
            let o = packages::apt_upgradable(ctx);
            if !o.ok() {
                return Finding::error(format!("apt list --upgradable: {}", o.reason()));
            }
            let sec: Vec<String> = packages::parse_apt_upgradable(&o.out).into_iter().filter(|u| u.security).map(|u| format!("{} {} -> {}", u.name, u.from, u.to)).collect();
            if sec.is_empty() {
                Finding::pass("no pending security updates in the cached package lists (refresh them in Packages to be sure)")
            } else {
                Finding::fail(format!("{} security update(s) waiting", sec.len())).items(sec)
            }
        }
        Family::Rhel => {
            let (o, cached) = dnf_query(ctx, &["updateinfo", "list", "--security"]);
            if !o.ok() {
                return Finding::error(format!("dnf updateinfo: {}", o.reason()));
            }
            let from = if cached { " in dnf's cached metadata (refresh it in Packages to be sure)" } else { "" };
            let sec: Vec<String> = crate::sys::packages::dnf_advisories(&o.out).into_iter().map(|(a, p)| format!("{a} {p}")).collect();
            if !sec.is_empty() {
                return Finding::fail(format!("{} security advisory update(s) waiting", sec.len())).items(sec);
            }
            // CentOS Stream's repositories publish no advisories (no updateinfo): with updates
            // waiting and no advisory in the metadata at all, security fixes can't be told apart.
            // --all: every advisory for an installed package, applied or not; without it only
            // those for the waiting updates, none when they are bugfixes the distribution issued
            // no advisory for (AlmaLinux's tzdata), which read as "no advisories here"
            let (all, _) = dnf_query(ctx, &["updateinfo", "list", "--all"]);
            let (pending, _) = dnf_query(ctx, &["check-update"]);
            let waiting = if pending.code == 100 { dnf_pending_count(&pending.out) } else { 0 };
            if waiting > 0 && all.ok() && crate::sys::packages::dnf_advisories(&all.out).is_empty() {
                Finding::warn(format!(
                    "{waiting} update(s) waiting, and no repository here publishes advisories (CentOS Stream ships none), so which of them fix security issues can't be told: install them all"
                ))
            } else {
                Finding::pass(format!("no pending security advisories{from}"))
            }
        }
        Family::Arch => {
            if !ctx.have("arch-audit") {
                return Finding::info("install arch-audit to compare installed packages with the Arch security tracker");
            }
            let o = ctx.cmd(&["arch-audit", "--upgradable"]);
            let vuln: Vec<String> = o.out.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect();
            if vuln.is_empty() { Finding::pass("arch-audit: no fixed vulnerabilities waiting for an upgrade") } else { Finding::fail(format!("{} package(s) have fixes waiting", vuln.len())).items(vuln) }
        }
        Family::Other => Finding::na("unsupported family"),
    }
}

/// Install them. Debian: unattended-upgrade where present (the security origins only), else
/// apt-get --only-upgrade for the listed packages, keeping changed configuration files
/// (--force-confold). RHEL: dnf upgrade --security. Upgrades can't be rolled back.
pub fn pending_sec_fix(ctx: &Ctx, c: &Check, _: &Finding) -> Result<Plan, String> {
    let argv: Vec<String> = match ctx.family {
        Family::Debian if ctx.have("unattended-upgrade") => owned(&["unattended-upgrade", "-v"]),
        Family::Debian => {
            let names: Vec<String> = pending_sec_detect(ctx, c).items.iter().filter_map(|i| i.split_whitespace().next().map(str::to_string)).collect();
            if names.is_empty() {
                return Err("nothing to install".into());
            }
            let mut a = owned(&["apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade"]);
            a.extend(names);
            a
        }
        Family::Rhel => owned(&["dnf", "-y", "upgrade", "--security"]),
        _ => return Err("Arch supports only full upgrades: use Packages, then U".into()),
    };
    let mut plan = Plan::default().step(Step::Run { argv, undo: None }).note("package upgrades aren't rolled back automatically; services may restart, and a new kernel needs a reboot");
    if ctx.family == Family::Rhel {
        // dnf upgrade skips an update it can't install for a dependency problem and still exits
        // 0 (seen on Amazon Linux 2023: ostree requires /usr/bin/gpgv2, which held gnupg2-minimal
        // back): say which are left, and how to see why. What it installed stays.
        plan = plan.step(Step::Check { argv: owned(&["sh", "-c", RHEL_SEC_LEFT]) }).note("if dnf skips a security update it can't install (a dependency problem), the fix fails naming it; what dnf did install stays");
    }
    Ok(plan)
}

/// After `dnf upgrade --security`: exit 1, naming them, if security updates are still pending
/// (`dnf check-update --security` exits 100 and lists them as NAME.ARCH VERSION REPO).
const RHEL_SEC_LEFT: &str = "left=$(dnf -q check-update --security 2>/dev/null | awk 'NF == 3 && $1 ~ /\\./ {print $1}' | tr '\\n' ' '); \
    [ -z \"$left\" ] || { echo \"dnf skipped security updates it couldn't install (a dependency problem; dnf upgrade NAME shows why): $left\" >&2; exit 1; }";

/// The active system-wide crypto policy: update-crypto-policies --show, or, where that tool
/// isn't installed (it is crypto-policies-scripts; minimal images leave it out), the state file
/// the base package keeps, then its config.
fn crypto_policy_current(ctx: &Ctx) -> Option<String> {
    let o = ctx.cmd(&["update-crypto-policies", "--show"]);
    if o.ok() && !o.out.trim().is_empty() {
        return Some(o.out.trim().to_string());
    }
    ["/etc/crypto-policies/state/current", "/etc/crypto-policies/config"]
        .iter()
        .filter_map(|f| ctx.file(f))
        .find_map(|t| t.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string))
}

/// The system-wide crypto policy (RHEL family) must not be LEGACY, with or without modules.
pub fn crypto_policy_detect(ctx: &Ctx, _: &Check) -> Finding {
    let Some(p) = crypto_policy_current(ctx) else {
        return Finding::na("no system-wide crypto policy here (the crypto-policies package isn't installed)");
    };
    if p.starts_with("LEGACY") {
        Finding::fail(format!("system-wide crypto policy is {p}: SHA-1 signatures and small keys are allowed for SSH, TLS and more"))
    } else {
        Finding::pass(format!("system-wide crypto policy: {p}"))
    }
}

/// Set DEFAULT (installing the tool first where it is missing); the undo sets the old policy
/// back.
pub fn crypto_policy_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let old = crypto_policy_current(ctx).ok_or("no system-wide crypto policy here to change")?;
    let mut plan = Plan::default();
    if !ctx.have("update-crypto-policies") {
        plan.steps.push(Step::run_undo(&["dnf", "-y", "install", "crypto-policies-scripts"], &["dnf", "-y", "remove", "crypto-policies-scripts"]));
    }
    plan.steps.push(Step::run_undo(&["update-crypto-policies", "--set", "DEFAULT"], &["update-crypto-policies", "--set", &old]));
    Ok(plan.note("running services keep the old policy until restarted; reboot to apply it everywhere"))
}

// ------------------------------------------------------------------------------- filesystem scan

/// What the bounded file system walk found: of each kind at most [`KEEP`], in order, and how many
/// there were.
#[derive(Default)]
pub struct FsScan {
    /// World-writable regular files.
    pub ww_files: Vec<String>,
    /// World-writable directories without the sticky bit.
    pub ww_dirs: Vec<String>,
    /// Setuid programs.
    pub suid: Vec<String>,
    /// Setgid programs.
    pub sgid: Vec<String>,
    /// System commands, libraries and their directories that someone other than root can change:
    /// the path and why.
    pub sysbin: Vec<(String, String)>,
    /// Executables with file capabilities: path, the permitted set (bit n is capability n), and
    /// whether they take effect at exec (the effective flag).
    pub caps: Vec<(String, u64, bool)>,
    /// How many of each there are.
    pub count: ScanCount,
    /// Directory entries looked at.
    pub scanned: usize,
    /// The walk had to stop, so the lists are partial.
    pub truncated: bool,
    /// Directories the caller may not list.
    pub unread: usize,
    /// Btrfs snapshots left out: older copies of files looked at where they are.
    pub snapshots: usize,
}

/// How many of each kind the walk found, however many are kept.
#[derive(Default)]
pub struct ScanCount {
    pub ww_files: usize,
    pub ww_dirs: usize,
    pub suid: usize,
    pub sgid: usize,
    pub sysbin: usize,
    pub caps: usize,
}

impl FsScan {
    /// Nothing found: a pass when the walk saw everything, unknown when it didn't.
    pub fn clean(&self, detail: impl Into<String>) -> Finding {
        if self.truncated {
            return Finding::error(format!("the scan stopped after {} files (at most {SCAN_BUDGET}, or {} seconds); nothing found in those", self.scanned, SCAN_TIME.as_secs()));
        }
        if self.unread > 0 {
            return Finding::error(format!("can't list {} director{} (needs root); nothing found in the rest", self.unread, if self.unread == 1 { "y" } else { "ies" }));
        }
        let old = if self.snapshots > 0 { format!(" (btrfs snapshots left out: {})", self.snapshots) } else { String::new() };
        Finding::pass(detail.into() + &old)
    }
}

/// Trees the walk never enters: pseudo file systems, and the private storage of container,
/// snap and flatpak runtimes, whose permissions are theirs to manage.
const SCAN_SKIP: [&str; 15] = [
    "/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/containers", "/var/lib/lxc", "/var/lib/lxd", "/var/lib/incus",
    "/var/lib/machines", "/snap", "/var/snap", "/var/lib/snapd", "/var/lib/flatpak", "/var/lib/containerd",
];
/// Disk file systems the walk covers; network and pseudo file systems are left out.
const LOCAL_FS: [&str; 10] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "bcachefs", "reiserfs"];
/// The walk ends after this many directory entries or this long, so a huge or a very slow file
/// system can't stall the audit. Reading what the kernel hasn't cached is a wait for the disk per
/// file, which adds up when one thread does it: 166 seconds for 500,000 entries on a cloud
/// machine's disk, against 5 once cached.
const SCAN_BUDGET: usize = 5_000_000;
const SCAN_TIME: std::time::Duration = std::time::Duration::from_secs(120);
/// Threads that wait for the disk side by side; they need little processor time.
const SCAN_THREADS: usize = 8;
/// How long after its time is up the walk waits for a thread the disk doesn't answer.
const SCAN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
/// The memory the directories still to read may take: a tree of millions of directories in one
/// ends the walk early rather than the audit.
const SCAN_QUEUE: usize = 128 << 20;
/// At most this many items kept, listed and fixed, per finding. Anybody can make millions of
/// world-writable files, and names of 4 KB for them, at no cost (hard links).
const KEEP: usize = 500;

/// The walk, done once per context and shared by the checks that need it.
pub fn fs_scan(ctx: &Ctx) -> &FsScan {
    ctx.scan.get_or_init(|| scan(ctx))
}

/// One bounded walk of the local disk filesystems for world-writable files, world-writable
/// directories without the sticky bit, and setuid/setgid programs.
fn scan(ctx: &Ctx) -> FsScan {
    scan_within(ctx, SCAN_BUDGET, SCAN_TIME)
}

/// Things found, counted, and the first [`KEEP`] of them by their order kept.
struct Found<T: Ord> {
    count: usize,
    first: std::collections::BinaryHeap<T>,
}

impl<T: Ord> Default for Found<T> {
    fn default() -> Self {
        Found { count: 0, first: Default::default() }
    }
}

impl<T: Ord> Found<T> {
    fn add(&mut self, x: T) {
        self.count += 1;
        if self.first.len() < KEEP {
            self.first.push(x);
        } else if let Some(mut last) = self.first.peek_mut().filter(|last| **last > x) {
            *last = x;
        }
    }
}

/// What the threads of a walk have found. A path goes with whether a regular account owns it: the
/// system's own are kept before those, which that account can make any number of.
#[derive(Default)]
struct Hits {
    ww_files: Found<(bool, String)>,
    ww_dirs: Found<(bool, String)>,
    suid: Found<(bool, String)>,
    sgid: Found<(bool, String)>,
    sysbin: Found<(String, String)>,
    caps: Found<(bool, String, u64, bool)>,
}

/// A directory to read. Its parent's path is shared with the others in there; both as the disk has
/// them, since a name needn't be UTF-8.
struct ScanDir {
    parent: std::sync::Arc<std::path::Path>,
    name: Box<std::ffi::OsStr>,
    /// The device it is on, and whether that is a btrfs: each subvolume there has a number of its
    /// own.
    dev: u64,
    btrfs: bool,
}

impl ScanDir {
    /// About how much memory it takes.
    fn size(&self) -> usize {
        size_of::<ScanDir>() + self.name.len() + 16
    }
}

/// The directories still to read, shared by the threads of the walk.
#[derive(Default)]
struct ScanQueue {
    dirs: Vec<ScanDir>,
    /// The memory `dirs` takes.
    size: usize,
    /// Threads reading a directory, which may still add to `dirs`: the walk is over when both
    /// are empty.
    busy: usize,
    /// The walk had to stop.
    stop: bool,
}

impl ScanQueue {
    /// Add directories; `most` is the memory they may all take.
    fn add(&mut self, dirs: &mut Vec<ScanDir>, most: usize) {
        self.size += dirs.iter().map(ScanDir::size).sum::<usize>();
        self.stop |= self.size > most;
        self.dirs.append(dirs);
    }
}

pub(crate) fn scan_within(ctx: &Ctx, budget: usize, limit: std::time::Duration) -> FsScan {
    scan_bounded(ctx, budget, limit, SCAN_QUEUE)
}

/// [`scan_within`] with the memory its queue may take.
pub(crate) fn scan_bounded(ctx: &Ctx, budget: usize, limit: std::time::Duration, queued: usize) -> FsScan {
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    // what is mounted where; the last on a mount point is the one on top
    let mounts: BTreeMap<String, String> = parse_mountinfo(&ctx.file("/proc/self/mountinfo").unwrap_or_default(), true).into_iter().map(|m| (m.target, m.fstype)).collect();
    let local = |target: &str, fstype: &str| LOCAL_FS.contains(&fstype) || target == "/";
    // Mount points of other file systems, by the directory they are in: they are left out before
    // anything is asked about them, as a share whose server is down never answers.
    let mut apart: HashMap<String, Vec<String>> = HashMap::new();
    for (t, _) in mounts.iter().filter(|(t, f)| !local(t, f)) {
        if let Some((dir, name)) = t.rsplit_once('/').filter(|(_, n)| !n.is_empty()) {
            apart.entry(if dir.is_empty() { "/".into() } else { dir.into() }).or_default().push(name.into());
        }
    }
    // The device numbers of the local disk file systems (and /): the walk stays on these and
    // doesn't cross into other mounts. One mounted below a share is only reached through it.
    let reached = |t: &str| !mounts.iter().any(|(m, f)| m != t && m != "/" && under(t, m) && crate::sys::storage::can_hang(f));
    let mut devs: HashMap<u64, bool> = HashMap::new();
    for (t, f) in mounts.iter().filter(|(t, f)| local(t, f) && !scan_skips(t) && reached(t)) {
        if let Ok(md) = std::fs::metadata(ctx.root.p(t)) {
            devs.insert(md.dev(), f == "btrfs");
        }
    }
    let end = std::time::Instant::now() + limit;
    let (done, ended) = std::sync::mpsc::channel();
    let walk = Arc::new(Walk { root: ctx.root.clone(), devs, apart, uid_min: ctx.uid_min(), budget, end, queued, seen: Default::default(), unread: Default::default(), snapshots: Default::default(), hits: Default::default(), queue: Default::default(), more: Default::default() });
    let top = std::fs::metadata(ctx.root.p("/")).map_or(0, |m| m.dev());
    walk.queue().add(&mut vec![ScanDir { parent: std::path::Path::new("/").into(), name: Default::default(), dev: top, btrfs: walk.devs.get(&top) == Some(&true) }], queued);
    // Threads of their own rather than scoped ones: a disk that is failing can hold one for ever,
    // and the audit goes on without it.
    let started = (0..SCAN_THREADS).filter(|_| {
        let (walk, done) = (walk.clone(), done.clone());
        std::thread::Builder::new().name("scan".into()).spawn(move || walk.work(&done)).is_ok()
    });
    let started = started.count();
    drop(done);
    let mut whole = started > 0;
    for _ in 0..started {
        // (one that panicked closes its end without a word)
        let wait = end.saturating_duration_since(std::time::Instant::now()) + SCAN_GRACE;
        whole &= ended.recv_timeout(wait).is_ok();
    }
    let h = std::mem::take(&mut *walk.hits.lock().unwrap_or_else(|e| e.into_inner()));
    let paths = |f: Found<(bool, String)>| {
        let mut v: Vec<String> = f.first.into_iter().map(|(_, p)| p).collect();
        v.sort();
        v
    };
    let mut caps: Vec<(String, u64, bool)> = h.caps.first.into_iter().map(|(_, p, set, eff)| (p, set, eff)).collect();
    caps.sort();
    let count = ScanCount { ww_files: h.ww_files.count, ww_dirs: h.ww_dirs.count, suid: h.suid.count, sgid: h.sgid.count, sysbin: h.sysbin.count, caps: h.caps.count };
    let truncated = !whole || walk.queue().stop;
    FsScan { ww_files: paths(h.ww_files), ww_dirs: paths(h.ww_dirs), suid: paths(h.suid), sgid: paths(h.sgid), sysbin: h.sysbin.first.into_sorted_vec(), caps, count, scanned: walk.seen.load(Relaxed), truncated, unread: walk.unread.load(Relaxed), snapshots: walk.snapshots.load(Relaxed) }
}

/// In a tree the walk never enters.
fn scan_skips(p: &str) -> bool {
    SCAN_SKIP.iter().any(|s| under(p, s))
}

/// Everything else goes first: the threads of the walk take the disk and the processor when
/// nobody waits for them. On a machine that does nothing else they are as fast as before. (Best
/// effort at its lowest, not idle: that class may never get its turn on a busy disk, and the walk
/// has only so long.)
fn step_back() {
    // include/uapi/linux/ioprio.h: IOPRIO_WHO_PROCESS, and a class in the top three bits
    const WHO_PROCESS: libc::c_int = 1;
    const BEST_EFFORT_LOWEST: libc::c_int = 2 << 13 | 7;
    // SAFETY: calls with numbers only, about the calling thread (0). A failure changes nothing.
    unsafe {
        if libc::syscall(libc::SYS_ioprio_get, WHO_PROCESS, 0) >> 13 != 3 {
            libc::syscall(libc::SYS_ioprio_set, WHO_PROCESS, 0, BEST_EFFORT_LOWEST);
        }
        if libc::getpriority(libc::PRIO_PROCESS, 0) < 10 {
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        }
    }
}

/// Whether the btrfs subvolume at `p` is a snapshot: it has a parent (struct
/// btrfs_ioctl_get_subvol_info_args in include/uapi/linux/btrfs.h). No where the kernel can't say.
fn is_snapshot(p: &std::path::Path) -> bool {
    use std::os::fd::AsRawFd;
    // _IOR(0x94, 60, 504 bytes): five numbers and a name come before the uuid and the parent's
    const GET_SUBVOL_INFO: u32 = 0x81F8_943C;
    const PARENT_UUID: std::ops::Range<usize> = 312..328;
    let Ok(d) = std::fs::File::open(p) else { return false };
    let mut info = [0u64; 63];
    // SAFETY: an open directory and a buffer of the size the number says. (1 is an answer too: there
    // was no other item after it.)
    let ok = unsafe { libc::ioctl(d.as_raw_fd(), GET_SUBVOL_INFO as _, info.as_mut_ptr()) } >= 0;
    ok && info[PARENT_UUID.start / 8..PARENT_UUID.end / 8].iter().any(|b| *b != 0)
}

/// What the threads of one walk share.
struct Walk {
    root: crate::fsys::Root,
    /// The devices it stays on, and whether each is a btrfs.
    devs: HashMap<u64, bool>,
    /// The mount points left out, by the directory they are in.
    apart: HashMap<String, Vec<String>>,
    uid_min: u32,
    budget: usize,
    end: std::time::Instant,
    /// The memory the queue may take.
    queued: usize,
    /// Directory entries looked at, directories that can't be, and snapshots left out.
    seen: AtomicUsize,
    unread: AtomicUsize,
    snapshots: AtomicUsize,
    hits: std::sync::Mutex<Hits>,
    queue: std::sync::Mutex<ScanQueue>,
    more: std::sync::Condvar,
}

impl Walk {
    fn queue(&self) -> std::sync::MutexGuard<'_, ScanQueue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One thread's part: read directories until none is left, then say so to `done`.
    fn work(&self, done: &std::sync::mpsc::Sender<()>) {
        /// Counts the thread as busy no more, also when it panicked: the others wait for it.
        struct Busy<'a>(&'a Walk, bool);
        impl Drop for Busy<'_> {
            fn drop(&mut self) {
                let mut q = self.0.queue();
                q.busy -= 1;
                q.stop |= !self.1;
                self.0.more.notify_all();
            }
        }
        step_back();
        let mut subs = Vec::new();
        let mut q = self.queue();
        while !q.stop {
            let Some(d) = q.dirs.pop() else {
                if q.busy == 0 {
                    break;
                }
                q = self.more.wait(q).unwrap_or_else(|e| e.into_inner());
                continue;
            };
            q.size -= d.size();
            q.busy += 1;
            drop(q);
            let mut busy = Busy(self, false);
            busy.1 = self.dir(&d, &mut subs);
            // before it isn't busy any more, or the others would find nothing left and end
            self.queue().add(&mut subs, self.queued);
            drop(busy);
            q = self.queue();
        }
        drop(q);
        let _ = done.send(());
    }

    /// Look at each entry of one directory; the directories in it go to `subs`. False once the
    /// budget or the time is used up.
    fn dir(&self, d: &ScanDir, subs: &mut Vec<ScanDir>) -> bool {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let here: std::sync::Arc<std::path::Path> = if d.name.is_empty() { d.parent.clone() } else { d.parent.join(&*d.name).into() };
        // on the disk, and as it is shown
        let real = self.root.0.join(here.strip_prefix("/").unwrap_or(&here));
        let dir = here.to_string_lossy();
        let rd = match std::fs::read_dir(&real) {
            Ok(rd) => rd,
            Err(e) => {
                self.unread.fetch_add(usize::from(e.kind() == std::io::ErrorKind::PermissionDenied), Relaxed);
                return true;
            }
        };
        let hits = || self.hits.lock().unwrap_or_else(|e| e.into_inner());
        // (mount points come sanitized)
        let apart = if self.apart.is_empty() { None } else { self.apart.get(&crate::util::sanitize(&dir)) };
        // whether the directory is in a tree of system commands and libraries, worked out once
        // for its entries: one of them is in one when the directory is, or when it is the tree
        let sys_dir = SYS_TREES.iter().any(|t| under(&dir, t));
        for e in rd.flatten() {
            if self.seen.fetch_add(1, Relaxed) >= self.budget || std::time::Instant::now() >= self.end {
                return false;
            }
            let own = e.file_name();
            let name = own.to_string_lossy();
            let path = format!("{}/{name}", dir.trim_end_matches('/'));
            // a link is never followed: the type from the directory itself saves a stat
            if scan_skips(&path) || e.file_type().is_ok_and(|t| t.is_symlink()) || apart.is_some_and(|a| a.contains(&crate::util::sanitize(&name))) {
                continue;
            }
            let Ok(md) = e.metadata() else { continue };
            // DirEntry::metadata doesn't follow links, so a link is seen as one and skipped
            if md.file_type().is_symlink() {
                continue;
            }
            // Entries on other devices are skipped too. A subvolume of a btrfs has a number of its own
            // without being mounted; its top directory is always inode 256.
            let mut btrfs = d.btrfs;
            if md.dev() != d.dev && !self.devs.is_empty() {
                match self.devs.get(&md.dev()) {
                    Some(b) => btrfs = *b,
                    None if !(d.btrfs && md.is_dir() && md.ino() == 256) => continue,
                    None if is_snapshot(&real.join(&own)) => {
                        self.snapshots.fetch_add(1, Relaxed);
                        continue;
                    }
                    None => {}
                }
            }
            let mode = md.permissions().mode();
            let theirs = md.uid() >= self.uid_min;
            if sys_dir || SYS_TREES.contains(&path.as_str()) {
                let mut why = Vec::new();
                // a directory with the sticky bit protects its files from other writers
                if mode & 0o022 != 0 && !(md.is_dir() && mode & 0o1000 != 0) {
                    why.push(if mode & 0o002 != 0 { "world-writable" } else { "group-writable" }.to_string());
                }
                if theirs && md.uid() != 65534 {
                    why.push(format!("owned by uid {}", md.uid()));
                }
                if !why.is_empty() {
                    hits().sysbin.add((path.clone(), format!("{}, mode {:04o}", why.join(", "), mode & 0o7777)));
                }
            }
            if md.is_dir() {
                // World-writable without the sticky bit: anyone can delete or rename anyone's files in it.
                if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                    hits().ww_dirs.add((theirs, path));
                }
                subs.push(ScanDir { parent: here.clone(), name: own.into(), dev: md.dev(), btrfs });
            } else if md.is_file() {
                if mode & 0o002 != 0 {
                    hits().ww_files.add((theirs, path.clone()));
                }
                if mode & 0o4000 != 0 {
                    hits().suid.add((theirs, path.clone()));
                }
                if mode & 0o2000 != 0 {
                    hits().sgid.add((theirs, path.clone()));
                }
                if mode & 0o111 != 0
                    && let Some((set, eff)) = file_caps(&real.join(&own))
                {
                    hits().caps.add((theirs, path, set, eff));
                }
            }
        }
        // the system trees first (the queue pops from the end), so a budget that runs out leaves out
        // homes and data, not the commands and libraries
        if d.name.is_empty() {
            const FIRST: [&str; 9] = ["usr", "bin", "sbin", "lib", "lib64", "lib32", "etc", "boot", "opt"];
            subs.sort_by_key(|s| FIRST.iter().position(|f| **f == *s.name).map_or(0, |i| FIRST.len() - i));
        }
        true
    }
}

/// `p` is the path `t` or a path under it.
fn under(p: &str, t: &str) -> bool {
    p.strip_prefix(t).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// The trees of system commands and libraries (the STIG's binary and library directories):
/// what root runs and loads.
const SYS_TREES: [&str; 13] = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/local/bin", "/usr/local/sbin", "/lib", "/lib32", "/lib64", "/usr/lib", "/usr/lib32", "/usr/lib64"];

/// A file's capabilities (the security.capability attribute, which `setcap` writes): the
/// permitted set and the effective flag. None when it has none.
fn file_caps(path: &std::path::Path) -> Option<(u64, bool)> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let name = c"security.capability";
    let mut buf = [0u8; 32];
    // SAFETY: both names are NUL-terminated and buf is writable for its length; lgetxattr writes
    // at most that many bytes and returns how many, or -1.
    let n = unsafe { libc::lgetxattr(p.as_ptr(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return None;
    }
    decode_caps(&buf[..n as usize])
}

/// struct vfs_cap_data (include/uapi/linux/capability.h): a little-endian magic word whose top
/// byte is the revision (1: one 32-bit set; 2 and 3: two, 3 adding a root uid) and whose bit 0
/// is the effective flag, then permitted and inheritable words for each 32 capabilities.
pub fn decode_caps(raw: &[u8]) -> Option<(u64, bool)> {
    let word = |i: usize| raw.get(i..i + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
    let magic = word(0)?;
    let lo = word(4)?;
    let set = match magic & 0xFF00_0000 {
        0x0100_0000 => lo,
        0x0200_0000 | 0x0300_0000 => lo | (word(12)? << 32),
        _ => return None,
    };
    Some((set, magic & 1 == 1))
}

/// Capability names by number (include/uapi/linux/capability.h, Linux 6.12).
pub const CAP_NAMES: [&str; 41] = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap", "linux_immutable",
    "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot",
    "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease",
    "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read",
    "perfmon", "bpf", "checkpoint_restore",
];

/// A capability set as `getcap` writes it: cap_net_raw,cap_setuid.
pub fn cap_list(set: u64) -> String {
    (0..64).filter(|b| set & (1 << b) != 0).map(|b| CAP_NAMES.get(b).map_or(format!("cap_{b}"), |n| format!("cap_{n}"))).collect::<Vec<_>>().join(",")
}

/// The first KEEP items, then a line saying how many more there are.
fn capped(v: &[String]) -> Vec<String> {
    capped_of(v, v.len())
}

/// [`capped`] for the start of a list of `count`.
pub(super) fn capped_of(v: &[String], count: usize) -> Vec<String> {
    let mut out: Vec<String> = v.iter().take(KEEP).cloned().collect();
    if count > out.len() {
        out.push(format!("... and {} more", count - out.len()));
    }
    out
}

/// A note for the findings when the walk stopped early.
fn scan_note(s: &FsScan) -> String {
    if s.truncated { format!(" (scan stopped after {} entries; results are partial)", s.scanned) } else { String::new() }
}

/// No world-writable files on local file systems.
pub fn ww_files_detect(ctx: &Ctx, _: &Check) -> Finding {
    let s = fs_scan(ctx);
    if s.ww_files.is_empty() {
        s.clean("no world-writable files on local filesystems")
    } else {
        Finding::fail(format!("{} world-writable file(s): any user can change them{}", s.count.ww_files, scan_note(s))).items(capped_of(&s.ww_files, s.count.ww_files))
    }
}

/// Remove write permission for others; at most KEEP files per fix.
pub fn ww_files_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    for f in fs_scan(ctx).ww_files.iter().take(KEEP) {
        if let Some(m) = ctx.root.stat(f) {
            plan.steps.push(Step::Chmod { path: f.clone(), mode: m.mode & !0o002 });
        }
    }
    plan.notes.push("removes write access for 'other' only; owners and groups keep theirs".into());
    Ok(plan)
}

/// Every world-writable directory must have the sticky bit.
pub fn sticky_detect(ctx: &Ctx, _: &Check) -> Finding {
    let s = fs_scan(ctx);
    if s.ww_dirs.is_empty() {
        s.clean("every world-writable directory has the sticky bit")
    } else {
        Finding::fail(format!("{} world-writable director(ies) without the sticky bit: users can delete each other's files{}", s.count.ww_dirs, scan_note(s))).items(capped_of(&s.ww_dirs, s.count.ww_dirs))
    }
}

/// Add the sticky bit; at most KEEP directories per fix.
pub fn sticky_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    for d in fs_scan(ctx).ww_dirs.iter().take(KEEP) {
        if let Some(m) = ctx.root.stat(d) {
            plan.steps.push(Step::Chmod { path: d.clone(), mode: m.mode | 0o1000 });
        }
    }
    Ok(plan)
}

/// Information only: setuid and setgid programs are normal, and the list is there to review.
pub fn suid_detect(ctx: &Ctx, _: &Check) -> Finding {
    let s = fs_scan(ctx);
    let mut items: Vec<String> = s.suid.iter().map(|p| format!("setuid {p}")).collect();
    items.extend(s.sgid.iter().map(|p| format!("setgid {p}")));
    Finding::info(format!("{} setuid and {} setgid programs: review anything you don't recognize{}", s.count.suid, s.count.sgid, scan_note(s))).items(capped_of(&items, s.count.suid + s.count.sgid))
}

/// How many findings have each status, in the order the summary line shows them.
pub fn status_counts(findings: &[Finding]) -> [(Status, usize); 6] {
    let n = |s: Status| findings.iter().filter(|f| f.status == s).count();
    [(Status::Fail, n(Status::Fail)), (Status::Warn, n(Status::Warn)), (Status::Pass, n(Status::Pass)), (Status::Info, n(Status::Info)), (Status::Na, n(Status::Na)), (Status::Error, n(Status::Error))]
}

// ------------------------------------------------------------------------------- loader and rootkit indicators

use crate::sys::modules as kmods;
use crate::sys::preload::{self, Hit, Level as HitLevel};

/// Findings from the preload and module scanners as items: place, what, and why it matters.
fn hit_items(hits: &[Hit]) -> Vec<String> {
    capped(&hits.iter().map(|h| format!("{}: {} ({})", h.place, h.what, h.note)).collect::<Vec<_>>())
}

/// The most serious level among the hits (levels sort Alert first, so it is the minimum).
fn worst(hits: &[&Hit]) -> Option<HitLevel> {
    hits.iter().map(|h| h.level).min()
}

/// /etc/ld.so.preload should be absent or list nothing: each library in it is loaded into
/// every program. It also fails when others can write the file, or when it reads differently
/// through libc than through the kernel (something hiding its own line).
pub fn preload_file_detect(ctx: &Ctx, _: &Check) -> Finding {
    let hits = preload::preload_file(&ctx.root);
    if hits.is_empty() {
        return Finding::pass(format!("{} is absent or lists no library", preload::PRELOAD_FILE));
    }
    let libs = hits.iter().filter(|h| h.kind == "preload file" && !h.what.starts_with("owner")).count();
    let hidden = hits.iter().any(|h| h.kind == "hidden");
    let detail = match (hidden, libs) {
        (true, _) => "the file reads differently through libc than through the kernel: something is hiding in it".to_string(),
        (false, 0) => "the file is writable by someone other than root".to_string(),
        (false, n) => format!("{n} librar{} loaded into every program: make sure you know what each one is", if n == 1 { "y" } else { "ies" }),
    };
    Finding::fail(detail).items(hit_items(&hits))
}

/// Rename the file out of the way (see `preload::off_plan`).
pub fn preload_file_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    preload::off_plan(&ctx.root)
}

/// No login, shell, systemd or user setting may set LD_PRELOAD or LD_AUDIT. LD_LIBRARY_PATH
/// alone isn't judged here.
pub fn preload_env_detect(ctx: &Ctx, _: &Check) -> Finding {
    let env = ctx.cmd(&["systemctl", "show-environment"]);
    let all = preload::settings(&ctx.root, env.ok().then_some(env.out.as_str()));
    let hits: Vec<&Hit> = all.iter().filter(|h| h.kind == "setting" && !h.what.contains("LD_LIBRARY_PATH")).collect();
    let owned: Vec<Hit> = hits.iter().map(|h| (*h).clone()).collect();
    match worst(&hits) {
        None => Finding::pass("no login, shell, systemd or user setting sets LD_PRELOAD or LD_AUDIT").unless_blocked(ctx.blocked(preload::homes(&ctx.root).iter().map(|h| format!("{h}/.bashrc")).chain(["/etc/sudoers".to_string()]))),
        Some(HitLevel::Alert) => Finding::fail(format!("{} setting(s) preload a library another user could have planted", hits.iter().filter(|h| h.level == HitLevel::Alert).count())).items(hit_items(&owned)),
        Some(_) => Finding::warn(format!("{} setting(s) preload a library: memory allocators and profilers do this; anything else, find out who put it there", hits.len())).items(hit_items(&owned)),
    }
}

/// Running programs started with LD_PRELOAD or LD_AUDIT (information, or a failure when the
/// library sits where other users can write), and programs running code from a temporary
/// directory.
pub fn preload_running_detect(ctx: &Ctx, _: &Check) -> Finding {
    let s = preload::processes(&ctx.root);
    let hits: Vec<&Hit> = s.hits.iter().filter(|h| (h.kind == "process" && !h.what.starts_with("LD_LIBRARY_PATH=")) || (h.kind == "mapping" && h.level == HitLevel::Alert)).collect();
    let owned: Vec<Hit> = hits.iter().map(|h| (*h).clone()).collect();
    let partial = if s.unreadable > 0 { format!(" ({} of {} processes couldn't be read; run as root to see them all)", s.unreadable, s.processes) } else { String::new() };
    match worst(&hits) {
        None => Finding::pass(format!("no running program was started with LD_PRELOAD or LD_AUDIT, or runs code from a temporary directory{partial}")).unless_blocked(ctx.blocked_processes()),
        Some(HitLevel::Alert) => Finding::fail(format!("running programs load code from places another user can write{partial}")).items(hit_items(&owned)),
        Some(_) => Finding::info(format!("{} group(s) of programs were started with a preload library{partial}", hits.len())).items(hit_items(&owned)),
    }
}

/// sudo must not let callers pass loader variables to the commands it runs.
pub fn sudo_env_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !sudoers::installed(ctx) {
        return Finding::na("sudo isn't installed");
    }
    if sudoers::Sudoers::of_both(ctx).is_none() {
        return Finding::error("can't read the sudoers file (needs root)");
    }
    let hits = preload::sudo(&ctx.root);
    let refs: Vec<&Hit> = hits.iter().collect();
    match worst(&refs) {
        None => Finding::pass("sudo drops LD_PRELOAD and the other loader variables (env_reset and its built-in list)"),
        Some(HitLevel::Alert) => Finding::fail("sudo lets callers pass LD_PRELOAD to the commands it runs").items(hit_items(&hits)),
        Some(_) => Finding::warn("some sudo rules let users set variables (SETENV) for their commands").items(hit_items(&hits)),
    }
}

/// Every directory in the dynamic linker's search path, and each file that names one, must be
/// writable by root only.
pub fn lib_path_detect(ctx: &Ctx, _: &Check) -> Finding {
    let hits: Vec<Hit> = preload::search_path(&ctx.root).into_iter().filter(|h| h.level == HitLevel::Alert).collect();
    if hits.is_empty() {
        Finding::pass("every directory in /etc/ld.so.conf, and the files that list them, can only be changed by root")
    } else {
        Finding::fail("someone other than root can add libraries that every program finds").items(hit_items(&hits))
    }
}

/// Lists processes through libc and through direct kernel reads: a difference means a
/// preloaded library filters what programs see.
pub fn hidden_procs_detect(ctx: &Ctx, _: &Check) -> Finding {
    let hits: Vec<Hit> = preload::self_check(&ctx.root);
    if hits.iter().any(|h| h.kind == "hidden") {
        Finding::fail("this program's view through libc differs from the kernel's: a preloaded library is hiding something").items(hit_items(&hits))
    } else if !hits.is_empty() {
        Finding::warn("a preloaded library is loaded into this program, so what it reads through libc may be filtered; the direct reads found nothing hidden").items(hit_items(&hits))
    } else {
        Finding::pass("libc and the kernel list the same processes, and this program has no preloaded library in it")
    }
}

// ------------------------------------------------------------------------------- rootkit scan (sys::rootscan)

/// A rootkit-scan check's finding from its hits: an alert fails; a review warns (`warn`) or is
/// listed as information (inventories such as eBPF programs, which security agents load too).
/// Nothing found because nothing could be looked at (`summary` says why) is unknown, not a pass.
fn rk_finding(hits: &[Hit], summary: &str, pass: &str, warn: bool) -> Finding {
    let alerts: Vec<&Hit> = hits.iter().filter(|h| h.level == HitLevel::Alert).collect();
    if let Some(a) = alerts.first() {
        return Finding::fail(format!("{}: {} ({} alert{})", a.place, a.what, alerts.len(), if alerts.len() == 1 { "" } else { "s" })).items(hit_items(hits));
    }
    let reviews = hits.iter().filter(|h| h.level == HitLevel::Review).count();
    if reviews > 0 {
        let msg = format!("{reviews} item(s) to review; nothing that only a rootkit explains");
        return if warn { Finding::warn(msg) } else { Finding::info(msg) }.items(hit_items(hits));
    }
    if summary.starts_with(crate::sys::rootscan::UNCHECKED) { Finding::error(summary) } else { Finding::pass(pass) }
}

/// The kernel-wide checks belong to the host when this runs in a container, and need root.
fn rk_kernel_na(ctx: &Ctx) -> Option<Finding> {
    if ctx.in_container {
        return Some(Finding::na("the kernel belongs to the container host: check it there"));
    }
    if !ctx.is_root && !ctx.is_fake() {
        return Some(Finding::na("needs root"));
    }
    None
}

/// Mounts over /proc/PID.
pub fn rk_proc_mounts_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::rootscan::proc_mount_hits(ctx);
    rk_finding(&hits, &summary, "nothing is mounted over a process's /proc directory", true)
}

/// Sockets netlink reports and /proc/net doesn't.
pub fn rk_sockets_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.have("ss") {
        return Finding::na("ss (iproute2) isn't installed");
    }
    let (hits, summary) = crate::sys::rootscan::hidden_sockets(ctx);
    rk_finding(&hits, &summary, "/proc/net and netlink list the same TCP and UDP sockets", true)
}

/// Packet sockets with BPFDoor's filter constants, or filters held by unusual programs.
pub fn rk_packet_filters_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.have("ss") {
        return Finding::na("ss (iproute2) isn't installed");
    }
    let (hits, summary) = crate::sys::rootscan::packet_filters(ctx);
    rk_finding(&hits, &summary, &format!("no packet filter carries BPFDoor's constants ({summary})"), true)
}

/// eBPF programs hidden from the kernel's list, LinkPro's maps, bpf_probe_write_user.
pub fn rk_ebpf_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let log = crate::sys::hiding::kernel_log(ctx).text();
    let (hits, summary) = crate::sys::rootscan::ebpf(ctx, &log);
    rk_finding(&hits, &summary, &format!("no hidden eBPF program or rootkit map ({summary})"), false)
}

/// ftrace callbacks that can redirect sensitive kernel functions.
pub fn rk_ftrace_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let (hits, summary) = crate::sys::rootscan::ftrace(ctx);
    rk_finding(&hits, &summary, &format!("no ftrace hook on a system call, directory or /proc function ({summary})"), false)
}

/// Known rootkit files, and directories whose link count says their listing hides something.
pub fn rk_files_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (mut hits, summary) = crate::sys::rootscan::known_files(ctx);
    hits.extend(crate::sys::rootscan::dir_links(ctx).0);
    rk_finding(&hits, &summary, "no file from the public reports, and every directory's link count matches its listing", true).unless_blocked(ctx.blocked(["/root"]))
}

/// Force-loaded modules, and modules a taint message named that are gone or hiding.
pub fn rk_taint_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let log = crate::sys::hiding::kernel_log(ctx).text();
    let (hits, summary) = crate::sys::rootscan::taint(ctx, &log);
    rk_finding(&hits, &summary, &summary, true)
}

/// The kernel log cleared since boot, worse when what was cleared says a module tainted it.
pub fn rk_kernel_log_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let (hits, summary) = crate::sys::hiding::log_cleared(&crate::sys::hiding::kernel_log(ctx));
    rk_finding(&hits, &summary, &summary, true)
}

/// eBPF programs that call bpf_probe_write_user, bpf_override_return or bpf_send_signal.
pub fn rk_ebpf_helpers_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let (hits, summary) = crate::sys::hiding::ebpf_helpers(ctx);
    rk_finding(&hits, &summary, &format!("no eBPF program can write into a process's memory ({summary})"), false)
}

/// Kprobes on system calls, listing and /proc functions, or on the symbol lookup.
pub fn rk_kprobes_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let (hits, summary) = crate::sys::hiding::kprobes(ctx);
    rk_finding(&hits, &summary, &format!("no kprobe on a system call, listing or /proc function ({summary})"), false)
}

/// Modules ftrace knows that /proc/modules doesn't list.
pub fn rk_hidden_modules_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = no_modules(ctx) {
        return f;
    }
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    let (hits, summary) = crate::sys::hiding::hidden_modules(ctx);
    rk_finding(&hits, &summary, &format!("every module with code in ftrace's list is in /proc/modules ({summary})"), true)
}

/// Mounts over /proc/PID and files mounted over programs, in every mount namespace.
pub fn rk_mount_ns_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::hiding::mount_namespaces(ctx);
    rk_finding(&hits, &summary, &format!("no mount hides a process or replaces a program ({summary})"), true).unless_blocked(ctx.blocked_processes())
}

/// The dynamic loader still names /etc/ld.so.preload, and the core programs share it.
pub fn rk_loader_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::hiding::loader(ctx);
    rk_finding(&hits, &summary, &format!("the loader names /etc/ld.so.preload and the core programs use it ({summary})"), true)
}

/// wtmp, btmp and lastlog: no blanked or cut records, no logins in the future.
pub fn rk_login_records_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::hiding::login_records(ctx, crate::util::now_epoch() as i64);
    if summary.starts_with("no wtmp") || summary.starts_with("logins are kept in wtmpdb") {
        return Finding::na(summary);
    }
    rk_finding(&hits, &summary, &format!("the login records are whole ({summary})"), true)
}

/// Sockets hidden from /proc/net inside other network namespaces.
pub fn rk_netns_sockets_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::netns_sockets(ctx);
    rk_finding(&hits, &summary, &summary, true).unless_blocked(ctx.blocked_processes())
}

/// Netfilter hooks owned by a module /proc/modules doesn't list.
pub fn rk_nf_hooks_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = rk_kernel_na(ctx) {
        return f;
    }
    if !ctx.have("nft") {
        return Finding::na("nft isn't installed");
    }
    let (hits, summary) = crate::sys::footholds::nft_hooks(ctx);
    rk_finding(&hits, &summary, &format!("every netfilter hook's module is in /proc/modules ({summary})"), true)
}

/// Programs using io_uring that no package installed.
pub fn rk_io_uring_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::io_uring(ctx);
    rk_finding(&hits, &summary, &summary, false).unless_blocked(ctx.blocked_processes())
}

/// NSS modules no package installed.
pub fn rk_nss_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::nss(ctx);
    if summary.contains("no package database") {
        return Finding::na(summary);
    }
    rk_finding(&hits, &summary, &format!("every NSS module is a package's ({summary})"), true)
}

/// polkit rules that grant without a password.
pub fn rk_polkit_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::polkit(ctx);
    rk_finding(&hits, &summary, &format!("no polkit rule grants everyone, and none that grants some is unpackaged ({summary})"), true)
        .unless_blocked(ctx.blocked(["/etc/polkit-1/rules.d", "/etc/polkit-1/localauthority", "/var/lib/polkit-1/localauthority"]))
}

/// D-Bus system services no package installed, or run from odd places.
pub fn rk_dbus_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::dbus(ctx);
    rk_finding(&hits, &summary, &format!("every D-Bus system service is a package's ({summary})"), true)
}

/// init= and rdinit=, and the boot files no package installed.
pub fn rk_boot_chain_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the boot chain belongs to the container host");
    }
    let (hits, summary) = crate::sys::footholds::boot_chain(ctx);
    rk_finding(&hits, &summary, &format!("the kernel starts the usual first program, and every boot hook is a package's ({summary})"), true).unless_blocked(ctx.blocked(["/etc/grub.d", "/etc/default/grub"]))
}

/// Programs in the system's program directories that no package installed.
pub fn rk_unpackaged_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::unpackaged(ctx);
    if summary.starts_with("no package database") {
        return Finding::na(summary);
    }
    rk_finding(&hits, &summary, &format!("every program in the system's directories is a package's ({summary})"), true)
}

/// Hooks of the package managers, logrotate, sleep, Python and sudo that no package brought.
pub fn rk_hooks_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::footholds::hooks(ctx);
    if summary.starts_with("no package database") {
        return Finding::na(summary);
    }
    rk_finding(&hits, &summary, &format!("every hook that runs code on its own is a package's ({summary})"), true)
}

/// Processes that disguise what they run.
pub fn rk_masquerade_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.is_root && !ctx.is_fake() {
        return Finding::na("needs root to read every process");
    }
    let (hits, summary) = crate::sys::rootscan::process_signs(ctx);
    rk_finding(&hits, &summary, &format!("no process disguises what it runs ({summary})"), true)
}

/// Immutable or append-only persistence files.
pub fn rk_immutable_detect(ctx: &Ctx, _: &Check) -> Finding {
    let (hits, summary) = crate::sys::rootscan::immutable(ctx);
    rk_finding(&hits, &summary, &format!("none of the {summary} is locked with chattr"), true).unless_blocked(ctx.blocked(crate::sys::rootscan::persistence_files(ctx).iter().chain(&["/var/spool/cron".to_string()])))
}

/// N/A for the module checks: in a container, or on a kernel without loadable modules.
fn no_modules(ctx: &Ctx) -> Option<Finding> {
    if ctx.in_container {
        return Some(Finding::na("kernel modules belong to the container host"));
    }
    if !ctx.exists("/proc/modules") {
        return Some(Finding::na("this kernel has no loadable module support"));
    }
    None
}

/// kernel.modprobe is the program the kernel runs as root to load a module on demand: it must
/// be the real modprobe, or empty, which turns autoloading off.
pub fn autoload_helper_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = no_modules(ctx) {
        return f;
    }
    let Some(h) = ctx.file("/proc/sys/kernel/modprobe") else { return Finding::na("kernel.modprobe isn't readable") };
    let hits = kmods::helper(&ctx.root, h.trim());
    match hits.first().map(|h| h.level) {
        Some(HitLevel::Alert) => Finding::fail(format!("the kernel runs {} as root to load modules on demand", h.trim())).items(hit_items(&hits)),
        Some(HitLevel::Review) => Finding::warn(format!("{} doesn't exist", h.trim())).items(hit_items(&hits)),
        _ if h.trim().is_empty() => Finding::pass("module autoloading is off (kernel.modprobe is empty)"),
        _ => Finding::pass(format!("the kernel runs {} to load modules on demand", h.trim())),
    }
}

/// modprobe.d install and remove lines must only block a module or run modprobe; anything else
/// runs as root whenever the module is asked for.
pub fn install_hooks_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = no_modules(ctx) {
        return f;
    }
    let runs: Vec<String> = kmods::directives(&ctx.root)
        .into_iter()
        .filter(|d| d.shadowed_by.is_none() && d.verdict == Some(kmods::Verdict::Runs))
        .map(|d| format!("{}: {} {} {}", d.place(), d.cmd, d.module, d.args))
        .collect();
    if runs.is_empty() {
        Finding::pass("install and remove lines in modprobe.d only block modules or run modprobe")
    } else {
        Finding::fail(format!("{} modprobe.d line(s) run a command as root whenever a module is asked for", runs.len())).items(capped(&runs))
    }
}

/// /proc/modules and /sys/module must list the same modules, and each taint flag must have a
/// loaded module to explain it; a module that hides itself breaks one of these.
pub fn hidden_modules_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = no_modules(ctx) {
        return f;
    }
    let hits = kmods::visibility(&ctx.root);
    let refs: Vec<&Hit> = hits.iter().collect();
    match worst(&refs) {
        None => Finding::pass("/proc/modules and /sys/module agree, and every taint flag has a loaded module to account for it"),
        Some(HitLevel::Alert) => Finding::fail("a loaded module is missing from one of the kernel's two module lists").items(hit_items(&hits)),
        Some(_) => Finding::warn("the kernel is tainted by a module that is no longer listed").items(hit_items(&hits)),
    }
}

/// Module files in the running kernel's tree must be indexed by depmod and come from a
/// package, and each loaded module should have its file.
pub fn module_files_detect(ctx: &Ctx, _: &Check) -> Finding {
    if let Some(f) = no_modules(ctx) {
        return f;
    }
    let inv = kmods::inventory(&ctx.root);
    if inv.dir.is_none() {
        return Finding::warn(format!("no module directory for the running kernel {}", inv.release));
    }
    let hits: Vec<Hit> = inv.findings.into_iter().filter(|h| h.kind == "module file").collect();
    let refs: Vec<&Hit> = hits.iter().collect();
    match worst(&refs) {
        None => Finding::pass("every module file is indexed by depmod and every loaded module has its file"),
        Some(HitLevel::Alert) => Finding::fail("a module file in the kernel's own tree didn't come through depmod").items(hit_items(&hits)),
        Some(_) => Finding::warn("module files or loaded modules that didn't come from a package").items(hit_items(&hits)),
    }
}
