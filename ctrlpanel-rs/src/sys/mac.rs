// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Mandatory access control: SELinux (RHEL family, Fedora) and AppArmor (Debian, Ubuntu,
//! SUSE). The mode, SELinux's booleans, AppArmor's profiles, and the changes an administrator
//! makes most: a boolean on or off, a profile in complain or enforce mode, the SELinux mode.
//!
//! | What | Read from | Change with (undo) | Reference |
//! |---|---|---|---|
//! | SELinux mode now | `getenforce` | `setenforce 0/1` (the other) | setenforce(8) |
//! | SELinux mode at boot | /etc/selinux/config SELINUX= | the file (its old text) | selinux_config(5) |
//! | SELinux booleans | `getsebool -a` | `setsebool -P NAME on/off` (the other) | setsebool(8) |
//! | SELinux port labels | `semanage port -l` (`-C`: the local ones) | `semanage port -a`/`-m`/`-d` (the opposite) | semanage-port(8) |
//! | SELinux file contexts | `semanage fcontext -l -C` (the local rules) | `semanage fcontext -a`/`-m`/`-d`, then `restorecon -RF` on the path (the opposite, relabelled after) | semanage-fcontext(8), restorecon(8) |
//! | SELinux permissive domains | `semanage permissive -l` | `semanage permissive -a`/`-d` (the other) | semanage-permissive(8) |
//! | SELinux policy modules | `semodule --list-modules=full` | `semodule -e`/`-d` (the other); a local one (priority 400) `-X 400 -i FILE` / `-X 400 -r` (saved first with `-X 400 --cil -E`, which rollback installs again) | semodule(8) |
//! | AppArmor profiles | /sys/kernel/security/apparmor/profiles, /etc/apparmor.d/disable | `aa-complain`/`aa-enforce`/`aa-disable FILE` (the file and its links as they were, loaded again) | aa-complain(8), aa-enforce(8), aa-disable(8) |
//! | AppArmor profiles of ctrlpanel's | /etc/apparmor.d/ctrlpanel.NAME | written, checked with `apparmor_parser -Q -K`, loaded with `apparmor_parser -r` (unloaded with `-R`, removed) | apparmor_parser(8) |
//! | LSMs | /sys/kernel/security/lsm (active), CONFIG_LSM in /boot/config-RELEASE (built-in order) | the `lsm=` kernel parameter (Startup > Boot's plan) | admin-guide/LSM/index.rst |
//!
//! Turning SELinux off for good is the `selinux=0` kernel argument on RHEL 9 and later
//! (Startup > Boot adds kernel parameters); SELINUX=disabled in the config no longer turns it
//! off there.

use crate::engine::{Plan, Step};

/// One SELinux port type's ports for one protocol, as `semanage port -l` lists them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PortLabel {
    /// The port type, such as http_port_t.
    pub ty: String,
    /// tcp, udp, dccp or sctp.
    pub proto: String,
    /// The ports and ranges, comma-separated as semanage prints them.
    pub ports: String,
    /// The ports among them that are local customizations (semanage port -l -C), which `-d`
    /// can remove; the rest are the policy's.
    pub local: String,
}

/// `semanage port -l` output ("SELinux Port Type  Proto  Port Number" and rows of type, protocol
/// and a comma-separated list), with the local customizations from `semanage port -l -C` marked.
pub fn parse_ports(all: &str, local: &str) -> Vec<PortLabel> {
    let rows = |text: &str| -> Vec<(String, String, String)> {
        text.lines()
            .filter(|l| !l.starts_with("SELinux Port Type") && !l.trim().is_empty())
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                let (ty, proto) = (w.next()?, w.next()?);
                matches!(proto, "tcp" | "udp" | "dccp" | "sctp").then(|| (crate::util::sanitize(ty), proto.to_string(), crate::util::sanitize(&w.collect::<Vec<_>>().join(" "))))
            })
            .collect()
    };
    let local: Vec<(String, String, String)> = rows(local);
    rows(all).into_iter().map(|(ty, proto, ports)| {
        let mine = local.iter().find(|(t, p, _)| *t == ty && *p == proto).map(|x| x.2.clone()).unwrap_or_default();
        PortLabel { ty, proto, ports, local: mine }
    }).collect()
}

/// Port labels and their local customizations, read now (semanage is slow to start: call it in
/// the background).
pub fn ports() -> Result<Vec<PortLabel>, String> {
    if !crate::util::which("semanage") {
        return Err("semanage isn't installed (policycoreutils-python-utils)".into());
    }
    let all = crate::util::run(&["semanage", "port", "-l"]);
    if !all.ok() {
        return Err(all.reason());
    }
    Ok(parse_ports(&all.out, &crate::util::run(&["semanage", "port", "-l", "-C"]).out))
}

/// Whether `port` (a number or a low-high range) is among a row's comma-separated ports.
fn has_port(list: &str, port: &str) -> bool {
    list.split(',').map(str::trim).any(|p| p == port)
}

/// The plan that labels `port` (N or N-M) for `proto` with port type `ty`: `-a` for a port the
/// policy doesn't label, `-m` for one it labels otherwise; either is undone by `-d`, which puts
/// the policy's label back, but a port with a local label already gets that one back. Removing (`add` false) a local label is undone by adding it again.
pub fn port_plan(labels: &[PortLabel], ty: &str, proto: &str, port: &str, add: bool) -> Result<Plan, String> {
    let ty = ty.trim();
    let port = port.trim();
    if !(ty.ends_with("_t") && ty.len() <= 64 && ty.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')) {
        return Err("Type: a port type such as http_port_t or ssh_port_t".into());
    }
    if !matches!(proto, "tcp" | "udp" | "dccp" | "sctp") {
        return Err("Protocol: tcp, udp, dccp or sctp".into());
    }
    let ok_port = |p: &str| p.parse::<u16>().is_ok_and(|n| n > 0);
    if !(ok_port(port) || port.split_once('-').is_some_and(|(a, b)| ok_port(a) && ok_port(b))) {
        return Err("Port: a number or a range such as 8080 or 8080-8089".into());
    }
    if !add {
        if !labels.iter().any(|l| l.ty == ty && l.proto == proto && has_port(&l.local, port)) {
            return Err(format!("{ty} {proto} {port} isn't a local label: the policy's own can't be removed, only relabelled"));
        }
        return Ok(Plan::new(format!("Remove the SELinux port label {ty} {proto} {port}"), "security").step(Step::run_undo(&["semanage", "port", "-d", "-t", ty, "-p", proto, port], &["semanage", "port", "-a", "-t", ty, "-p", proto, port])));
    }
    if labels.iter().any(|l| l.ty == ty && l.proto == proto && has_port(&l.ports, port)) {
        return Err(format!("{proto} {port} is {ty} already"));
    }
    let other = labels.iter().find(|l| l.proto == proto && has_port(&l.ports, port));
    let local = labels.iter().find(|l| l.proto == proto && has_port(&l.local, port));
    let flag = if other.is_some() { "-m" } else { "-a" };
    let (back, was) = local.map_or(("-d", ty), |l| ("-m", l.ty.as_str()));
    let mut p = Plan::new(format!("Label {proto} port {port} as {ty}"), "security").step(Step::run_undo(&["semanage", "port", flag, "-t", ty, "-p", proto, port], &["semanage", "port", back, "-t", was, "-p", proto, port]));
    if let Some(l) = local {
        p.notes.push(format!("it has the local label {0} now: services confined to {0} lose it, and a rollback gives it back", l.ty));
    } else if let Some(o) = other {
        p.notes.push(format!("the policy labels it {0} now: services confined to {0} lose it", o.ty));
    }
    p.notes.push("services confined to the type can bind the port once it is labelled (a service on a non-standard port needs this, e.g. sshd on 2222 needs ssh_port_t)".into());
    Ok(p)
}

/// What the kernel enforces.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Mac {
    /// "selinux", "apparmor", or "" for neither.
    pub kind: String,
    /// SELinux: Enforcing, Permissive, Disabled. AppArmor: enabled.
    pub mode: String,
    /// SELinux: the mode at boot from /etc/selinux/config.
    pub boot_mode: String,
    /// SELinux booleans (name, on) or AppArmor profiles (name, enforced).
    pub rules: Vec<Rule>,
}

/// A boolean or a profile.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rule {
    /// The SELinux boolean's or the AppArmor profile's name.
    pub name: String,
    /// SELinux: on/off. AppArmor: enforce, complain, kill, unconfined.
    pub state: String,
    /// AppArmor: the file the profile is defined in, when found.
    pub file: String,
}

/// `getsebool -a`: "httpd_can_network_connect --> off".
pub fn parse_getsebool(out: &str) -> Vec<Rule> {
    out.lines().filter_map(|l| l.split_once(" --> ")).map(|(n, s)| Rule { name: n.trim().into(), state: s.trim().into(), file: String::new() }).collect()
}

/// /sys/kernel/security/apparmor/profiles: "/usr/sbin/cupsd (enforce)".
pub fn parse_profiles(text: &str) -> Vec<Rule> {
    let mut v: Vec<Rule> = text
        .lines()
        .filter_map(|l| {
            let (n, m) = l.rsplit_once(" (")?;
            Some(Rule { name: n.to_string(), state: m.trim_end_matches(')').to_string(), file: String::new() })
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// The SELINUX= value of /etc/selinux/config.
pub fn config_mode(text: &str) -> String {
    text.lines().find_map(|l| l.trim().strip_prefix("SELINUX=")).unwrap_or("").trim().to_string()
}

/// `text` (an /etc/selinux/config) with SELINUX= set to `mode`.
pub fn set_config_mode(text: &str, mode: &str) -> String {
    let mut done = false;
    let mut out: String = text
        .lines()
        .map(|l| {
            if !done && l.trim_start().starts_with("SELINUX=") {
                done = true;
                format!("SELINUX={mode}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    if !done {
        out.push_str(&format!("SELINUX={mode}\n"));
    }
    out
}

/// The file in /etc/apparmor.d that defines profile `name` (a path-named profile's file is
/// named after the path with / as .; a named profile is found by its `profile NAME` line).
pub fn profile_file(name: &str, files: &[(String, String)]) -> Option<String> {
    let by_path = name.trim_start_matches('/').replace('/', ".");
    files
        .iter()
        .find(|(f, _)| f.rsplit('/').next() == Some(by_path.as_str()))
        .or_else(|| files.iter().find(|(_, t)| t.lines().any(|l| {
            let l = l.trim();
            l.starts_with(&format!("profile {name} ")) || l.starts_with(&format!("profile {name}{{")) || l.starts_with(&format!("{name} {{")) || l.starts_with(&format!("{name} flags="))
        })))
        .map(|(f, _)| f.clone())
}

/// What this machine enforces now.
pub fn read() -> Mac {
    if crate::util::which("getenforce") && std::path::Path::new("/sys/fs/selinux").exists() {
        let mode = crate::util::run(&["getenforce"]).out.trim().to_string();
        let boot_mode = config_mode(&crate::util::read("/etc/selinux/config"));
        let rules = parse_getsebool(&crate::util::run(&["getsebool", "-a"]).out);
        return Mac { kind: "selinux".into(), mode, boot_mode, rules };
    }
    if crate::util::read("/sys/module/apparmor/parameters/enabled").trim() == "Y" {
        let mut rules = parse_profiles(&crate::util::read("/sys/kernel/security/apparmor/profiles"));
        let files: Vec<(String, String)> = std::fs::read_dir("/etc/apparmor.d")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_file())
            .map(|e| (e.path().to_string_lossy().into_owned(), std::fs::read_to_string(e.path()).unwrap_or_default()))
            .collect();
        for r in &mut rules {
            r.file = profile_file(&r.name, &files).unwrap_or_default();
        }
        // disabled ones aren't loaded, so the kernel's list doesn't have them
        let off: Vec<(String, String)> = std::fs::read_dir("/etc/apparmor.d/disable")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let file = format!("/etc/apparmor.d/{}", e.file_name().to_string_lossy());
                files.iter().find(|(f, _)| *f == file).cloned()
            })
            .filter(|(f, _)| !rules.iter().any(|r| r.file == *f))
            .collect();
        rules.extend(disabled_profiles(&off));
        return Mac { kind: "apparmor".into(), mode: "enabled".into(), boot_mode: String::new(), rules };
    }
    Mac::default()
}

/// Where the kernel shows the policy's booleans, a file each.
pub const BOOLEANS: &str = "/sys/fs/selinux/booleans";

/// Err when the policy has no boolean `name` (a file in `dir`), or SELinux isn't active.
pub fn boolean_here(dir: &str, name: &str) -> Result<(), String> {
    let dir = std::path::Path::new(dir);
    if !dir.is_dir() {
        return Err("SELinux isn't active here".into());
    }
    if dir.join(name).is_file() { Ok(()) } else { Err(format!("no SELinux boolean {name} here (getsebool -a lists them)")) }
}

/// The plan that turns SELinux boolean `name` on or off, for good (-P), undone by the other.
pub fn boolean_plan(name: &str, on: bool) -> Result<Plan, String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("unexpected boolean name".into());
    }
    let (a, b) = if on { ("on", "off") } else { ("off", "on") };
    let mut p = Plan::new(format!("SELinux boolean {name}: {a}"), "security").step(Step::run_undo(&["setsebool", "-P", name, a], &["setsebool", "-P", name, b]));
    p.notes.push("-P keeps it across reboots; rebuilding the policy can take a few seconds".into());
    Ok(p)
}

/// aa-complain, aa-enforce and aa-disable come in apparmor-utils on Debian and Ubuntu (not
/// installed on a Debian 12 cloud image: found in a VM) and with apparmor on Arch: when they are
/// missing, a plan that uses them installs them first (removed again by a rollback).
fn with_aa_utils(mut p: Plan, have: bool, family: crate::distro::Family) -> Result<Plan, String> {
    if have {
        return Ok(p);
    }
    let pkg = if family == crate::distro::Family::Arch { "apparmor" } else { "apparmor-utils" };
    let inst = crate::sys::packages::install_argv(family, &[pkg]).ok_or("aa-complain isn't installed (apparmor-utils) and no supported package manager was found")?;
    let rm = crate::sys::packages::remove_argv(family, &[pkg]);
    p.steps.insert(0, Step::Run { argv: inst, undo: rm });
    p.notes.push(format!("{pkg} is installed first: aa-complain, aa-enforce and aa-disable come with it"));
    Ok(p)
}

/// Whether the aa-* tools are here, and the family to install them with.
fn aa_utils() -> (bool, crate::distro::Family) {
    (crate::util::which("aa-complain"), crate::distro::detect().family)
}

/// The plan that puts AppArmor profile `r` in complain (logs, allows) or enforce mode.
pub fn profile_plan(r: &Rule, enforce: bool) -> Result<Plan, String> {
    let (have, fam) = aa_utils();
    with_aa_utils(profile_plan_for(r, enforce)?, have, fam)
}

/// Whether a profile in this file allows its program everything (flags=(unconfined), or AppArmor 4's
/// default_allow): it is there to give the program a name, or user namespaces, and has no rules for
/// what it does. aa-enforce takes these flags out, which leaves a profile that allows next to
/// nothing.
fn allows_everything(text: &str) -> bool {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| l.ends_with('{')).filter_map(|l| l.rsplit_once('(')?.1.split_once(')')).any(|(flags, _)| flags.split([',', ' ']).any(|f| matches!(f, "unconfined" | "default_allow")))
}

/// `name` in the folder `sub` (disable, force-complain) beside profile file `file`: a link there
/// keeps the profile from loading, or has it loaded in complain mode (apparmor_parser(8)).
fn aa_link(file: &str, sub: &str) -> String {
    let (dir, name) = file.rsplit_once('/').unwrap_or(("", file));
    format!("{dir}/{sub}/{name}")
}

/// The sed script that makes a profile in complain mode an unconfined one, on the lines that open one.
const UNCONFINED_AGAIN: &str = r"/\{[[:space:]]*$/ { /unconfined/! s/\bcomplain\b/unconfined/; s/,[[:space:]]*complain\b|\bcomplain[[:space:]]*,[[:space:]]*// }";

/// The steps that run `tool` (aa-complain, aa-enforce, aa-disable) on the file of profile `r` such
/// that a rollback puts back exactly what was there. The tools rewrite the file's flags and take the
/// links in disable/ and force-complain/ away, and none of them undoes another: aa-enforce makes a
/// confined profile out of one that allowed everything. So the file is saved, the links are removed
/// as steps of their own, and last, once those are back, the kernel gets the profile again. A profile
/// edited since (aa-logprof writes what complain mode taught it there) only gets its mode back.
fn aa_steps(r: &Rule, tool: &str) -> Vec<Step> {
    let linked = |p: &str| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
    let loaded = r.state != "disabled";
    let mut v = Vec::new();
    if loaded {
        // the first step's undo runs last
        v.push(Step::run_undo(&["true"], &["apparmor_parser", "-r", &r.file]));
    }
    let disable = aa_link(&r.file, "disable");
    if tool == "aa-disable" {
        let undo: Vec<&str> = if linked(&disable) { vec!["true"] } else { vec!["rm", "-f", "--", &disable] };
        v.push(Step::run_undo(&[tool, &r.file], &undo));
        return v;
    }
    v.push(Step::SnapshotExact { path: r.file.clone() });
    v.extend([disable].into_iter().chain((tool == "aa-enforce").then(|| aa_link(&r.file, "force-complain"))).filter(|l| linked(l)).map(|path| Step::Unlink { path }));
    let undo: Vec<&str> = match r.state.as_str() {
        "disabled" => vec!["apparmor_parser", "-R", &r.file],
        "enforce" => vec!["aa-enforce", &r.file],
        "complain" => vec!["aa-complain", &r.file],
        // no tool sets that mode: the flag aa-complain wrote becomes the one that was there again
        _ if tool == "aa-complain" => vec!["sed", "-i", "-E", UNCONFINED_AGAIN, &r.file],
        _ => vec!["true"],
    };
    v.push(Step::run_undo(&[tool, &r.file], &undo));
    v
}

fn profile_plan_for(r: &Rule, enforce: bool) -> Result<Plan, String> {
    if r.file.is_empty() {
        return Err(format!("{}: no file in /etc/apparmor.d defines it (a profile loaded by a program, such as a snap's, is managed by that program)", r.name));
    }
    if enforce && (r.state == "unconfined" || allows_everything(&crate::util::read(&r.file))) {
        return Err(format!("{} allows its program everything on purpose (flags=(unconfined) in {}): it has no rules for what the program does, so enforcing it would block nearly all of it", r.name, r.file));
    }
    let mut p = Plan::new(format!("AppArmor {}: {}", r.name, if enforce { "enforce" } else { "complain" }), "security");
    p.steps = aa_steps(r, if enforce { "aa-enforce" } else { "aa-complain" });
    p.notes.push(if enforce { "denials are blocked again: a program that needs more than its profile allows fails" } else { "the profile only logs what it would deny (journal: apparmor=\"ALLOWED\"): use it to find what a profile is missing" }.into());
    Ok(p)
}

/// The plan that sets the SELinux mode now and at boot (enforcing or permissive).
pub fn mode_plan(cur_now: &str, config: &str, mode: &str) -> Result<Plan, String> {
    let (now, other) = match mode {
        "enforcing" => ("1", "0"),
        "permissive" => ("0", "1"),
        _ => return Err("enforcing or permissive (turning SELinux off is the selinux=0 kernel parameter, in Startup > Boot)".into()),
    };
    let mut p = Plan::new(format!("SELinux: {mode}"), "security");
    if cur_now.eq_ignore_ascii_case("disabled") {
        p.notes.push("SELinux is off in this boot: the mode applies at the next boot, and the first boot relabels every file (it can take long)".into());
    } else if !cur_now.eq_ignore_ascii_case(mode) {
        p.steps.push(Step::run_undo(&["setenforce", now], &["setenforce", other]));
    }
    p.steps.push(Step::Write { path: "/etc/selinux/config".into(), content: set_config_mode(config, mode), mode: 0o644 });
    if mode == "enforcing" {
        p.notes.push("enforcing blocks what the policy doesn't allow at once: check the recent denials first (Logs > Journal, text avc:)".into());
    } else {
        p.notes.push("permissive only logs denials: the protection is off while it stays so".into());
    }
    Ok(p)
}

// ------------------------------------------------------------------------------- SELinux: names

/// An SELinux type name: lowercase letters, digits and _, ending in _t.
pub fn valid_type(t: &str) -> bool {
    t.ends_with("_t") && t.len() <= 96 && t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// A policy module name, as semodule prints them: letters, digits, _ and -.
pub fn valid_module(m: &str) -> bool {
    !m.is_empty() && m.len() <= 96 && !m.starts_with('-') && m.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

// ------------------------------------------------------------------------------- SELinux: file contexts

/// A local file-context rule (`semanage fcontext -l -C`): the path regex, the file type it
/// applies to ("all files", "directory"...) and the context it gives.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FContext {
    pub spec: String,
    pub ftype: String,
    pub context: String,
}

impl FContext {
    /// The type field of the context (system_u:object_r:TYPE:s0).
    pub fn ty(&self) -> &str {
        self.context.split(':').nth(2).unwrap_or("")
    }
}

/// semanage's file types and their -f letters (semanage-fcontext(8)); "all files" has none.
pub const FTYPES: [(&str, &str); 8] = [("all files", ""), ("regular file", "f"), ("directory", "d"), ("character device", "c"), ("block device", "b"), ("socket", "s"), ("symbolic link", "l"), ("named pipe", "p")];

/// `semanage fcontext -l -C`: a header, then "SPEC  FILE TYPE  CONTEXT" (the file type may be
/// two words).
pub fn parse_fcontexts(out: &str) -> Vec<FContext> {
    out.lines()
        .filter(|l| l.starts_with('/'))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() < 3 {
                return None;
            }
            Some(FContext { spec: crate::util::sanitize(w[0]), ftype: w[1..w.len() - 1].join(" "), context: crate::util::sanitize(w[w.len() - 1]) })
        })
        .collect()
}

/// The local file-context rules, read now (semanage is slow to start: call it in the
/// background).
pub fn fcontexts() -> Result<Vec<FContext>, String> {
    semanage(&["semanage", "fcontext", "-l", "-C"]).map(|o| parse_fcontexts(&o))
}

/// Run a semanage listing: its output, or why it failed.
fn semanage(argv: &[&str]) -> Result<String, String> {
    if !crate::util::which(argv[0]) {
        return Err(format!("{} isn't installed (policycoreutils-python-utils)", argv[0]));
    }
    let r = crate::util::run(argv);
    if r.ok() { Ok(r.out) } else { Err(r.reason()) }
}

/// A path regex ctrlpanel writes: absolute, no blanks, quotes or control characters.
fn valid_spec(s: &str) -> bool {
    s.starts_with('/') && s.len() <= 1024 && !s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"' || c == '`')
}

/// The directory or file to relabel for a rule: the literal part of the regex before its first
/// special character, cut back to the last whole path component ("/srv/web(/.*)?" -> /srv/web).
/// None for "/" or nothing (relabelling everything is a reboot's job: `fixfiles onboot`).
pub fn relabel_path(spec: &str) -> Option<String> {
    let (mut lit, mut rest) = (String::new(), spec);
    while let Some(c) = rest.chars().next() {
        let next = &rest[c.len_utf8()..];
        // a dot in a name (site.conf, a\.b) is meant as itself, unlike the one in .*
        let (c, after) = match c {
            '\\' if next.starts_with('.') => ('.', &next[1..]),
            '.' if !next.starts_with(['*', '+', '?', '{']) => (c, next),
            _ if "()[]{}.*+?^$|\\".contains(c) => break,
            _ => (c, next),
        };
        lit.push(c);
        rest = after;
    }
    // "/srv/web(/.*)?": the literal ends exactly at a component boundary, so keep it
    let whole = if rest.is_empty() || lit.ends_with('/') || rest.starts_with("(/") { lit.trim_end_matches('/').to_string() } else { lit.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default() };
    (!whole.is_empty() && whole != "/").then_some(whole)
}

/// The top directories the system itself runs from.
const SYSTEM_TOP: [&str; 14] = ["bin", "boot", "dev", "etc", "home", "lib", "lib64", "proc", "root", "run", "sbin", "sys", "usr", "var"];

/// Whether `dir` as a whole belongs to the system, or is somebody's home: a label for all that is in
/// it would take the files the system needs away from it (/etc/shadow, /usr/bin, ~/.ssh). A folder
/// further down (/etc/nginx/ssl, /var/www/app, /home/ann/www) can be one service's.
fn system_dir(dir: &str) -> bool {
    let parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        [] => true,
        [top] => SYSTEM_TOP.contains(top) || *top == "tmp",
        ["home" | "usr", _] | ["usr", "local", "bin" | "sbin" | "lib" | "lib64" | "libexec" | "etc"] => true,
        ["var", sub] => matches!(*sub, "cache" | "db" | "empty" | "lib" | "local" | "lock" | "log" | "mail" | "opt" | "run" | "spool" | "tmp"),
        _ => false,
    }
}

/// Whether `dir` is one of the system's, or in one: no place to suggest another label for, whoever
/// asks. (/var and /home hold data too: the folders in them count for themselves.)
pub fn in_system_dir(dir: &str) -> bool {
    let top = dir.split('/').find(|p| !p.is_empty()).unwrap_or("");
    system_dir(dir) || dir.split('/').any(|p| p == "..") || top == "tmp" || SYSTEM_TOP.contains(&top) && !matches!(top, "var" | "home") || dir.starts_with("/var/tmp/")
}

/// What to do with a file-context rule.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FcAction {
    Add,
    /// Change an existing local rule's type.
    Modify,
    Remove,
}

/// The plan for a local file-context rule, and the relabel of the files it covers (when they
/// exist: `exists` is checked by the caller). The rollback takes the rule back first and
/// relabels after, so the files return to the labels the policy gives them.
pub fn fcontext_plan(local: &[FContext], spec: &str, ftype: &str, ty: &str, action: FcAction, exists: bool) -> Result<Plan, String> {
    let spec = spec.trim();
    if !valid_spec(spec) {
        return Err("Path: an absolute path or regex, such as /srv/web(/.*)? (no blanks or quotes)".into());
    }
    if action != FcAction::Remove {
        if spec.split('/').any(|p| p == "..") {
            return Err("Path: without .. in it".into());
        }
        // (none: the rule would be about / itself)
        if let Some(d) = relabel_path(spec).map_or(Some("/".to_string()), |d| Some(d).filter(|d| system_dir(d))) {
            return Err(format!("{d} holds files the system needs, or is somebody's home: relabelling all of it breaks logins and services. Name the folder the service uses, such as {}", if d.starts_with("/home") { "/home/ann/www(/.*)?" } else { "/srv/web(/.*)?" }));
        }
    }
    let flag = FTYPES.iter().find(|(n, f)| *n == ftype || *f == ftype).map(|(_, f)| *f).ok_or("File type: all files, regular file, directory...")?;
    let fargs: Vec<&str> = if flag.is_empty() { vec![] } else { vec!["-f", flag] };
    let cur = local.iter().find(|c| c.spec == spec && (c.ftype == ftype || FTYPES.iter().any(|(n, f)| *f == flag && *n == c.ftype)));
    let cmd = |op: &str, t: Option<&str>| -> Vec<String> {
        let mut v = vec!["semanage".to_string(), "fcontext".into(), op.into()];
        v.extend(fargs.iter().map(|s| s.to_string()));
        if let Some(t) = t {
            v.extend(["-t".into(), t.to_string()]);
        }
        v.push(spec.to_string());
        v
    };
    let (title, fwd, back) = match action {
        FcAction::Add => {
            if !valid_type(ty) {
                return Err("Type: a file type such as httpd_sys_content_t".into());
            }
            if let Some(c) = cur {
                return Err(format!("{spec} has a local rule already ({}): change it instead", c.ty()));
            }
            (format!("SELinux: label {spec} {ty}"), cmd("-a", Some(ty)), cmd("-d", None))
        }
        FcAction::Modify => {
            let c = cur.ok_or_else(|| format!("{spec} has no local rule to change"))?;
            if !valid_type(ty) {
                return Err("Type: a file type such as httpd_sys_content_t".into());
            }
            if c.ty() == ty {
                return Err(format!("{spec} is {ty} already"));
            }
            (format!("SELinux: label {spec} {ty} (was {})", c.ty()), cmd("-m", Some(ty)), cmd("-m", Some(c.ty())))
        }
        FcAction::Remove => {
            let c = cur.ok_or_else(|| format!("{spec} has no local rule (the policy's own rules can't be removed, only overridden)"))?;
            (format!("SELinux: remove the label rule {spec}"), cmd("-d", None), cmd("-a", Some(c.ty())))
        }
    };
    let mut p = Plan::new(title, "security");
    let target = relabel_path(spec).filter(|_| exists);
    if let Some(t) = &target {
        // undone last: relabel once the rule is back as it was
        p.steps.push(Step::Run { argv: vec!["true".into()], undo: Some(vec!["restorecon".into(), "-RF".into(), "--".into(), t.clone()]) });
    }
    p.steps.push(Step::Run { argv: fwd, undo: Some(back) });
    if let Some(t) = &target {
        p.steps.push(Step::Run { argv: vec!["restorecon".into(), "-RF".into(), "--".into(), t.clone()], undo: Some(vec!["true".into()]) });
        p.notes.push(format!("restorecon relabels {t} now; files created there later get the label by themselves"));
    } else {
        p.notes.push("nothing to relabel now (the path doesn't exist yet, or the rule covers / ): files get the label when they are created, or with restorecon".into());
    }
    Ok(p)
}

// ------------------------------------------------------------------------------- SELinux: permissive domains

/// `semanage permissive -l`: the builtin permissive types and the customized ones.
pub fn parse_permissive(out: &str) -> (Vec<String>, Vec<String>) {
    let (mut builtin, mut custom) = (Vec::new(), Vec::new());
    let mut side = 0;
    for l in out.lines().map(str::trim) {
        if l.starts_with("Builtin Permissive Types") {
            side = 1;
        } else if l.starts_with("Customized Permissive Types") {
            side = 2;
        } else if valid_type(l) {
            if side == 1 {
                builtin.push(l.to_string());
            } else if side == 2 {
                custom.push(l.to_string());
            }
        }
    }
    (builtin, custom)
}

/// The permissive domains (builtin, customized), read now.
pub fn permissive() -> Result<(Vec<String>, Vec<String>), String> {
    semanage(&["semanage", "permissive", "-l"]).map(|o| parse_permissive(&o))
}

/// Make domain `ty` permissive (its denials logged, not enforced) or enforced again; only a
/// customized one can be taken back (the builtin ones are the policy's).
pub fn permissive_plan(custom: &[String], builtin: &[String], ty: &str, add: bool) -> Result<Plan, String> {
    let ty = ty.trim();
    if !valid_type(ty) {
        return Err("Domain: a process type such as httpd_t".into());
    }
    if add {
        if custom.iter().chain(builtin).any(|t| t == ty) {
            return Err(format!("{ty} is permissive already"));
        }
        let mut p = Plan::new(format!("SELinux: {ty} permissive"), "security").step(Step::run_undo(&["semanage", "permissive", "-a", ty], &["semanage", "permissive", "-d", ty]));
        p.notes.push(format!("only {ty} stops being enforced: its denials are logged (avc: ... permissive=1) while the rest of the system stays enforcing"));
        Ok(p)
    } else {
        if builtin.iter().any(|t| t == ty) {
            return Err(format!("{ty} is permissive in the policy itself; ctrlpanel takes back only its own"));
        }
        if !custom.iter().any(|t| t == ty) {
            return Err(format!("{ty} isn't permissive"));
        }
        Ok(Plan::new(format!("SELinux: {ty} enforced again"), "security").step(Step::run_undo(&["semanage", "permissive", "-d", ty], &["semanage", "permissive", "-a", ty])))
    }
}

// ------------------------------------------------------------------------------- SELinux: policy modules

/// A policy module (`semodule --list-modules=full`: "PRIORITY NAME KIND [disabled]").
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SeModule {
    pub prio: u32,
    pub name: String,
    pub kind: String,
    pub disabled: bool,
}

/// `semodule --list-modules=full`.
pub fn parse_semodules(out: &str) -> Vec<SeModule> {
    out.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let prio = w.first()?.parse().ok()?;
            let name = w.get(1).filter(|n| valid_module(n))?;
            Some(SeModule { prio, name: name.to_string(), kind: w.get(2).unwrap_or(&"").to_string(), disabled: w.get(3) == Some(&"disabled") })
        })
        .collect()
}

/// The policy modules, read now (semodule takes a few seconds).
pub fn semodules() -> Result<Vec<SeModule>, String> {
    if !crate::util::which("semodule") {
        return Err("semodule isn't installed (policycoreutils)".into());
    }
    let r = crate::util::run(&["semodule", "--list-modules=full"]);
    if r.ok() { Ok(parse_semodules(&r.out)) } else { Err(r.reason()) }
}

/// Where a removed local module is kept for its rollback.
pub const MODULE_STORE: &str = "/var/lib/ctrlpanel/selinux-modules";

/// What to do with a policy module.
#[derive(Clone, Debug, PartialEq)]
pub enum ModAction {
    Enable,
    Disable,
    /// Remove a local module (priority 400).
    Remove,
    /// Install a module file (.cil or .pp) at priority 400.
    Install(String),
}

/// The plan for a policy module. Disabling keeps it installed (its rules stop applying);
/// removing is for local modules only, which are saved first so the rollback installs them
/// again; installing goes to priority 400 (local customizations).
pub fn module_plan(mods: &[SeModule], name: &str, action: &ModAction, stamp: u64) -> Result<Plan, String> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
    if let ModAction::Install(path) = action {
        let file = path.trim();
        let stem = file.rsplit('/').next().unwrap_or("").trim_end_matches(".cil").trim_end_matches(".pp");
        if !file.starts_with('/') || !(file.ends_with(".cil") || file.ends_with(".pp")) || !valid_module(stem) || file.contains("..") {
            return Err("File: an absolute path to a compiled module, NAME.cil or NAME.pp (a .te needs building first: make -f /usr/share/selinux/devel/Makefile)".into());
        }
        if mods.iter().any(|m| m.name == stem && m.prio == 400) {
            return Err(format!("a local module {stem} is installed already: remove it first"));
        }
        let mut p = Plan::new(format!("SELinux: install module {stem}"), "security").step(Step::Run { argv: s(&["semodule", "-X", "400", "-i", file]), undo: Some(s(&["semodule", "-X", "400", "-r", stem])) });
        p.notes.push("installing rebuilds the policy (it can take a minute)".into());
        return Ok(p);
    }
    if !valid_module(name) {
        return Err("unexpected module name".into());
    }
    let here: Vec<&SeModule> = mods.iter().filter(|m| m.name == name).collect();
    let m = here.first().ok_or_else(|| format!("no module {name}"))?;
    let mut p = match action {
        ModAction::Disable => {
            if m.disabled {
                return Err(format!("{name} is disabled already"));
            }
            let mut p = Plan::new(format!("SELinux: disable module {name}"), "security").step(Step::Run { argv: s(&["semodule", "-d", name]), undo: Some(s(&["semodule", "-e", name])) });
            p.notes.push(format!("{name}'s rules stop applying: the programs and files it confines fall back to more general types, which may allow or deny more"));
            p
        }
        ModAction::Enable => {
            if !m.disabled {
                return Err(format!("{name} is enabled already"));
            }
            Plan::new(format!("SELinux: enable module {name}"), "security").step(Step::Run { argv: s(&["semodule", "-e", name]), undo: Some(s(&["semodule", "-d", name])) })
        }
        ModAction::Remove => {
            if !here.iter().any(|m| m.prio == 400) {
                return Err(format!("{name} isn't a local module (priority {}): the policy's own modules can be disabled, not removed", m.prio));
            }
            let dir = format!("{MODULE_STORE}/{stamp}");
            let saved = format!("{dir}/{name}.cil");
            let mut p = Plan::new(format!("SELinux: remove module {name}"), "security");
            // saved as CIL first (semodule -E writes to the current directory)
            p.steps.push(Step::Run { argv: s(&["sh", "-c", &format!("mkdir -p -m 700 {dir} && cd {dir} && semodule -X 400 --cil -E {name}")]), undo: Some(s(&["rm", "-f", "--", &saved])) });
            p.steps.push(Step::Run { argv: s(&["semodule", "-X", "400", "-r", name]), undo: Some(s(&["semodule", "-X", "400", "-i", &saved])) });
            p.notes.push(format!("a copy is kept in {saved} for the rollback"));
            p
        }
        ModAction::Install(_) => unreachable!(),
    };
    p.notes.push("semodule rebuilds the policy (it can take a minute)".into());
    Ok(p)
}

// ------------------------------------------------------------------------------- AppArmor: disable, new, remove

/// The profile name a file declares: `profile NAME ...` or a path-named `/usr/bin/x {` (the
/// first one, which is the file's main profile); None when there is neither.
pub fn declared_name(text: &str) -> Option<String> {
    text.lines().map(str::trim).filter(|l| !l.starts_with('#')).find_map(|l| {
        if let Some(rest) = l.strip_prefix("profile ") {
            return rest.split_whitespace().next().map(|n| crate::util::sanitize(n.trim_end_matches('{')));
        }
        (l.starts_with('/') && (l.ends_with('{') || l.contains(" flags="))).then(|| crate::util::sanitize(l.split_whitespace().next().unwrap_or("")))
    })
}

/// The plan that disables a profile (aa-disable) or enables a disabled one (aa-enforce).
pub fn disable_plan(r: &Rule, disable: bool) -> Result<Plan, String> {
    let (have, fam) = aa_utils();
    let p = disable_plan_for(r, disable)?;
    let uses = p.steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv[0].starts_with("aa-")));
    with_aa_utils(p, have || !uses, fam)
}

/// Profiles disabled through /etc/apparmor.d/disable (aa-disable links the profile's file
/// there, which keeps it from loading at boot): each (profile file, its text) as a rule named
/// by the profile it declares.
pub fn disabled_profiles(files: &[(String, String)]) -> Vec<Rule> {
    let mut v: Vec<Rule> = files
        .iter()
        .map(|(file, text)| Rule { name: declared_name(text).unwrap_or_else(|| file.rsplit('/').next().unwrap_or(file).to_string()), state: "disabled".into(), file: file.clone() })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// The site-specific override file a packaged profile includes (`include <local/NAME>` or
/// `#include <local/NAME>`, the Debian and Ubuntu way to add rules that package updates keep).
pub fn local_override(file: &str, text: &str) -> Option<String> {
    let base = file.rsplit('/').next()?;
    let inc = format!("<local/{base}>");
    text.lines().any(|l| l.trim_start().trim_start_matches('#').trim_start().starts_with("include") && l.contains(&inc)).then(|| format!("/etc/apparmor.d/local/{base}"))
}

/// Disable profile `r` (unloaded, and kept from loading at boot), undone by loading it again as it
/// was; or enable a disabled one, in enforce mode unless it allows everything.
fn disable_plan_for(r: &Rule, disable: bool) -> Result<Plan, String> {
    if r.file.is_empty() {
        return Err(format!("{}: no file in /etc/apparmor.d defines it (a profile loaded by a program, such as a snap's, is managed by that program)", r.name));
    }
    if disable {
        if r.state == "disabled" {
            return Err(format!("{} is disabled already", r.name));
        }
        let mut p = Plan::new(format!("AppArmor {}: disable", r.name), "security");
        p.steps = aa_steps(r, "aa-disable");
        p.notes.push("the program runs unconfined from its next start (aa-disable unloads the profile and keeps it from loading at boot)".into());
        Ok(p)
    } else {
        if r.state != "disabled" {
            return Err(format!("{} isn't disabled", r.name));
        }
        if allows_everything(&crate::util::read(&r.file)) {
            // as its file says: aa-enforce would confine a program the profile has no rules for
            return Ok(Plan::new(format!("AppArmor {}: enable (unconfined, as its file says)", r.name), "security")
                .step(Step::Unlink { path: aa_link(&r.file, "disable") })
                .step(Step::run_undo(&["apparmor_parser", "-r", &r.file], &["apparmor_parser", "-R", &r.file])));
        }
        let mut p = Plan::new(format!("AppArmor {}: enable (enforce)", r.name), "security");
        p.steps = aa_steps(r, "aa-enforce");
        Ok(p)
    }
}

/// A name for a new profile: letters, digits, _ . and -.
pub fn valid_profile_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with(['-', '.']) && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// The file of a profile ctrlpanel creates.
pub fn own_profile_file(name: &str) -> String {
    format!("/etc/apparmor.d/ctrlpanel.{name}")
}

/// A new profile for `program`, in complain mode: it allows everything and logs what it would
/// deny, the start the AppArmor documentation recommends before enforcing (aa-logprof turns the
/// log into rules). `abi` adds `abi <abi/3.0>,` where this AppArmor has it.
pub fn new_profile_text(name: &str, program: &str, abi: bool) -> String {
    format!(
        "# Created by ctrlpanel: a profile for {program} in complain mode (logs, doesn't block).\n# Build it up from the log with aa-logprof, then enforce it with aa-enforce.\n{}include <tunables/global>\n\nprofile {name} {program} flags=(complain) {{\n  include <abstractions/base>\n\n  # Site-specific additions and overrides go below.\n}}\n",
        if abi { "abi <abi/3.0>,\n\n" } else { "" }
    )
}

/// Create a profile for an executable: written, checked with `apparmor_parser -Q -K` (parses,
/// loads nothing; a failure undoes the write), loaded with `apparmor_parser -r`. The rollback
/// unloads it, then removes the file.
pub fn new_profile_plan(name: &str, program: &str, program_ok: bool, exists: bool, abi: bool) -> Result<Plan, String> {
    let name = name.trim();
    let program = program.trim();
    if !valid_profile_name(name) {
        return Err("Name: letters, digits, _ . and - (such as myapp)".into());
    }
    if !program.starts_with('/') || program.contains(char::is_whitespace) || program.chars().any(|c| "\"'`{}[]*?,".contains(c)) {
        return Err("Program: the absolute path of the executable, such as /usr/local/bin/myapp".into());
    }
    if !program_ok {
        return Err(format!("{program} isn't an executable file here"));
    }
    let file = own_profile_file(name);
    if exists {
        return Err(format!("{file} exists already"));
    }
    let mut p = Plan::new(format!("AppArmor: new profile {name} for {program}"), "security");
    p.steps.push(Step::Write { path: file.clone(), content: new_profile_text(name, program, abi), mode: 0o644 });
    p.steps.push(Step::Check { argv: vec!["apparmor_parser".into(), "-Q".into(), "-K".into(), file.clone()] });
    p.steps.push(Step::run_undo(&["apparmor_parser", "-r", &file], &["apparmor_parser", "-R", &file]));
    p.notes.push(format!("{program} is confined from its next start, in complain mode: run it, then aa-logprof turns what it logged into rules"));
    Ok(p)
}

/// Remove a profile ctrlpanel created (others belong to packages: disable those): unloaded,
/// then its file removed; the rollback puts the file back and loads it.
pub fn remove_profile_plan(r: &Rule) -> Result<Plan, String> {
    if !r.file.starts_with("/etc/apparmor.d/ctrlpanel.") {
        return Err(format!("{} comes with a package or was written by hand: disable it (d) instead of removing it", r.name));
    }
    let mut p = Plan::new(format!("AppArmor: remove profile {}", r.name), "security");
    if r.state != "disabled" {
        p.steps.push(Step::run_undo(&["apparmor_parser", "-R", &r.file], &["apparmor_parser", "-r", &r.file]));
    }
    p.steps.push(Step::Remove { path: r.file.clone() });
    Ok(p)
}

// ------------------------------------------------------------------------------- LSMs

/// The kernel's security modules.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lsm {
    /// Active now, in order (/sys/kernel/security/lsm).
    pub active: Vec<String>,
    /// The built-in order (CONFIG_LSM), empty when the kernel's config isn't readable.
    pub default: Vec<String>,
    /// Every LSM built into the kernel: the default order's, the active ones, and those its
    /// config builds in without enabling by default (Ubuntu builds in bpf, selinux, smack and
    /// tomoyo; lsm= can turn them on).
    pub builtin: Vec<String>,
    /// The lsm= the kernel booted with, if any.
    pub cmdline: String,
}

/// The "major" LSMs: at most one is active (admin-guide/LSM/index.rst); the kernel enables the
/// first of them in the list.
pub const MAJOR: [&str; 3] = ["selinux", "apparmor", "smack"];

/// Read the LSMs: /sys/kernel/security/lsm, CONFIG_LSM from /boot/config-RELEASE, lsm= from
/// /proc/cmdline.
pub fn read_lsm(root: &crate::fsys::Root) -> Lsm {
    let list = |t: &str| t.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let release = root.read_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let config = root.read_string(&format!("/boot/config-{release}")).unwrap_or_default();
    let default = config.lines().find_map(|l| l.strip_prefix("CONFIG_LSM=")).map(|v| list(v.trim_matches('"'))).unwrap_or_default();
    let cmdline = root.read_string("/proc/cmdline").unwrap_or_default().split_whitespace().find_map(|t| t.strip_prefix("lsm=")).unwrap_or("").to_string();
    let active = list(&root.read_string("/sys/kernel/security/lsm").unwrap_or_default());
    let mut builtin: Vec<String> = default.iter().chain(&active).cloned().collect();
    for (name, opt) in LSM_CONFIG {
        if config.lines().any(|l| l.strip_prefix(opt).is_some_and(|v| v == "=y")) {
            builtin.push(name.to_string());
        }
    }
    let mut seen = std::collections::HashSet::new();
    builtin.retain(|n| n != "capability" && seen.insert(n.clone()));
    Lsm { active, default, builtin, cmdline }
}

/// The LSMs a kernel config option builds in (security/*/Kconfig; DEFINE_LSM names them). ima,
/// evm and integrity are left to the default order and the active list: their names changed in
/// 6.9, when ima and evm became LSMs of their own.
const LSM_CONFIG: [(&str, &str); 11] = [
    ("selinux", "CONFIG_SECURITY_SELINUX"),
    ("apparmor", "CONFIG_SECURITY_APPARMOR"),
    ("smack", "CONFIG_SECURITY_SMACK"),
    ("tomoyo", "CONFIG_SECURITY_TOMOYO"),
    ("yama", "CONFIG_SECURITY_YAMA"),
    ("loadpin", "CONFIG_SECURITY_LOADPIN"),
    ("safesetid", "CONFIG_SECURITY_SAFESETID"),
    ("lockdown", "CONFIG_SECURITY_LOCKDOWN_LSM"),
    ("landlock", "CONFIG_SECURITY_LANDLOCK"),
    ("bpf", "CONFIG_BPF_LSM"),
    ("ipe", "CONFIG_SECURITY_IPE"),
];

/// Check a new LSM order for `lsm=`: known names only (the built-in list's and the active
/// ones), capability left out (it is always first), and the major LSM in use kept: leaving it
/// out would turn SELinux or AppArmor off at the next boot. Returns the cleaned list.
pub fn check_lsm_order(l: &Lsm, order: &str) -> Result<String, String> {
    let names: Vec<&str> = order.split(',').map(str::trim).filter(|s| !s.is_empty() && *s != "capability").collect();
    if names.is_empty() {
        return Err("Order: a comma-separated list such as landlock,lockdown,yama,integrity,apparmor,bpf".into());
    }
    let known: Vec<&str> = l.default.iter().chain(&l.active).chain(&l.builtin).map(String::as_str).collect();
    if let Some(bad) = names.iter().find(|n| !known.contains(n)) {
        return Err(format!("{bad} isn't an LSM this kernel has (it has: {})", { let mut k = known.clone(); k.sort(); k.dedup(); k.join(", ") }));
    }
    let mut seen = Vec::new();
    for n in &names {
        if seen.contains(n) {
            return Err(format!("{n} is listed twice"));
        }
        seen.push(*n);
    }
    if let Some(major) = l.active.iter().find(|a| MAJOR.contains(&a.as_str())) {
        if !names.contains(&major.as_str()) {
            return Err(format!("the order leaves out {major}, which this system uses: its policy would stop applying at the next boot"));
        }
        if let Some(first) = names.iter().find(|n| MAJOR.contains(n))
            && first != major
        {
            return Err(format!("{first} comes before {major}: only the first major LSM runs, so {major} would be off at the next boot"));
        }
    }
    Ok(names.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// semanage's listing with a local label; add, modify (a port the policy labels otherwise),
    /// remove a local one; the policy's own can't be removed; bad input refused.
    #[test]
    fn port_labels() {
        let all = "SELinux Port Type              Proto    Port Number\n\nhttp_port_t                    tcp      8080, 80, 81, 443\nssh_port_t                     tcp      2222, 22\nhttp_cache_port_t              tcp      8081, 3128\n";
        let local = "SELinux Port Type              Proto    Port Number\n\nssh_port_t                     tcp      2222\n";
        let l = parse_ports(all, local);
        assert_eq!(l.len(), 3);
        assert_eq!((l[1].local.as_str(), l[0].local.as_str()), ("2222", ""));
        assert_eq!(l[0].ports, "8080, 80, 81, 443");
        let p = port_plan(&l, "http_port_t", "tcp", "8888", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semanage port -a -t http_port_t -p tcp 8888" && u.join(" ") == "semanage port -d -t http_port_t -p tcp 8888"));
        let m = port_plan(&l, "http_port_t", "tcp", "3128", true).unwrap();
        assert!(matches!(&m.steps[0], Step::Run { argv, .. } if argv[2] == "-m") && m.notes[0].contains("http_cache_port_t"));
        // 2222 has a label of the administrator's: -d would leave it with none, and sshd off its port
        let p = port_plan(&l, "http_port_t", "tcp", "2222", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semanage port -m -t http_port_t -p tcp 2222" && u.join(" ") == "semanage port -m -t ssh_port_t -p tcp 2222"), "{:?}", p.steps[0]);
        assert!(p.notes[0].contains("local label ssh_port_t"), "{:?}", p.notes);
        assert!(port_plan(&l, "http_port_t", "tcp", "80", true).unwrap_err().contains("already"));
        assert!(port_plan(&l, "ssh_port_t", "tcp", "2222", false).is_ok());
        assert!(port_plan(&l, "ssh_port_t", "tcp", "22", false).unwrap_err().contains("isn't a local label"));
        assert!(port_plan(&l, "http_port_t;x", "tcp", "1", true).is_err() && port_plan(&l, "http_port_t", "icmp", "1", true).is_err() && port_plan(&l, "http_port_t", "tcp", "0", true).is_err());
    }

    /// The tools' output and the files.
    #[test]
    fn parses() {
        let b = parse_getsebool("httpd_can_network_connect --> off\nssh_sysadm_login --> on\n");
        assert_eq!((b[0].name.as_str(), b[0].state.as_str(), b[1].state.as_str()), ("httpd_can_network_connect", "off", "on"));
        let p = parse_profiles("/usr/sbin/cupsd (enforce)\nnvidia_modprobe (complain)\n/snap/snapd/x (enforce)\n");
        assert_eq!(p.len(), 3);
        assert_eq!((p[1].name.as_str(), p[1].state.as_str()), ("/usr/sbin/cupsd", "enforce"));
        let files = vec![("/etc/apparmor.d/usr.sbin.cupsd".to_string(), String::new()), ("/etc/apparmor.d/nvidia_modprobe".to_string(), "profile nvidia_modprobe flags=(complain) {\n}\n".to_string())];
        assert_eq!(profile_file("/usr/sbin/cupsd", &files).as_deref(), Some("/etc/apparmor.d/usr.sbin.cupsd"));
        assert_eq!(profile_file("nvidia_modprobe", &files).as_deref(), Some("/etc/apparmor.d/nvidia_modprobe"));
        assert!(profile_file("/snap/snapd/x", &files).is_none());
        let cfg = "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n";
        assert_eq!(config_mode(cfg), "enforcing");
        assert_eq!(set_config_mode(cfg, "permissive"), "# comment\nSELINUX=permissive\nSELINUXTYPE=targeted\n");
    }

    /// Plans and their undo.
    #[test]
    fn plans() {
        let p = boolean_plan("httpd_can_network_connect", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "setsebool -P httpd_can_network_connect on" && u.join(" ") == "setsebool -P httpd_can_network_connect off"));
        assert!(boolean_plan("x; rm", true).is_err());
        // one the policy doesn't have, and a system without SELinux
        let on = std::env::temp_dir().join(format!("cp-booleans-{}", std::process::id()));
        std::fs::create_dir_all(&on).unwrap();
        std::fs::write(on.join("httpd_can_network_connect"), "0 0").unwrap();
        let dir = on.to_str().unwrap();
        assert!(boolean_here(dir, "httpd_can_network_connect").is_ok());
        assert!(boolean_here(dir, "httpd_can_netwrok_connect").unwrap_err().contains("no SELinux boolean httpd_can_netwrok_connect"));
        assert!(boolean_here(&format!("{dir}/none"), "httpd_can_network_connect").unwrap_err().contains("isn't active"));
        std::fs::remove_dir_all(&on).unwrap();
        let r = Rule { name: "/usr/sbin/cupsd".into(), state: "enforce".into(), file: "/etc/apparmor.d/usr.sbin.cupsd".into() };
        assert!(profile_plan_for(&r, false).unwrap().steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv.join(" ") == "aa-complain /etc/apparmor.d/usr.sbin.cupsd")));
        assert!(profile_plan_for(&Rule { file: String::new(), ..r.clone() }, false).is_err());
        // Debian 12's cloud image has no aa-complain: apparmor-utils comes first, and goes on a rollback
        let p = with_aa_utils(profile_plan_for(&r, false).unwrap(), false, crate::distro::Family::Debian).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "apt-get -y install apparmor-utils" && u.iter().any(|w| w == "apparmor-utils")), "{:?}", p.steps[0]);
        assert_eq!(with_aa_utils(profile_plan_for(&r, false).unwrap(), true, crate::distro::Family::Debian).unwrap().steps, profile_plan_for(&r, false).unwrap().steps);
        let m = mode_plan("Enforcing", "SELINUX=enforcing\n", "permissive").unwrap();
        assert!(matches!(&m.steps[0], Step::Run { argv, .. } if argv.join(" ") == "setenforce 0"));
        assert!(mode_plan("Enforcing", "", "disabled").is_err());
    }

    /// A rule for a directory the system runs from, or a whole home, is refused: restorecon would
    /// relabel everything in it (/etc/shadow, ~/.ssh). What is in them can be labelled.
    #[test]
    fn whole_system_directories_are_not_relabelled() {
        for spec in ["/etc(/.*)?", "/etc/.*", "/etc", "/", "/.*", "/(.*)?", "/usr(/.*)?", "/usr/lib(/.*)?", "/var(/.*)?", "/var/lib(/.*)?", "/var/log/.*", "/home(/.*)?", "/home/ann(/.*)?", "/root(/.*)?", "/boot(/.*)?", "/lib64(/.*)?", "/etc/../etc(/.*)?"] {
            let e = fcontext_plan(&[], spec, "all files", "httpd_sys_content_t", FcAction::Add, true).unwrap_err();
            assert!(e.contains("system") || e.contains("home") || e.contains(".."), "{spec}: {e}");
            let cur = [FContext { spec: spec.into(), ftype: "all files".into(), context: "system_u:object_r:httpd_sys_content_t:s0".into() }];
            assert!(fcontext_plan(&cur, spec, "all files", "samba_share_t", FcAction::Modify, true).is_err(), "{spec}");
        }
        // one that is there can be taken back
        let cur = [FContext { spec: "/etc(/.*)?".into(), ftype: "all files".into(), context: "system_u:object_r:httpd_sys_content_t:s0".into() }];
        assert!(fcontext_plan(&cur, "/etc(/.*)?", "all files", "", FcAction::Remove, true).is_ok());
        for spec in ["/srv(/.*)?", "/srv/web(/.*)?", "/etc/nginx/ssl(/.*)?", "/home/ann/www(/.*)?", "/var/www/app(/.*)?", "/opt/app(/.*)?", "/etc/app.conf", "/usr/local/share/app(/.*)?"] {
            assert!(fcontext_plan(&[], spec, "all files", "httpd_sys_content_t", FcAction::Add, true).is_ok(), "{spec}");
        }
    }

    /// File-context rules from the real `semanage fcontext -l -C` of Fedora 44; the plans, with
    /// the relabel undone after the rule.
    #[test]
    fn file_contexts() {
        let out = "SELinux fcontext                                   type               Context\n\n/srv/cpweb(/.*)?                                   all files          system_u:object_r:httpd_sys_content_t:s0 \n/srv/cplogs                                        directory          system_u:object_r:var_log_t:s0 \n";
        let l = parse_fcontexts(out);
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].spec.as_str(), l[0].ftype.as_str(), l[0].ty()), ("/srv/cpweb(/.*)?", "all files", "httpd_sys_content_t"));
        assert_eq!((l[1].ftype.as_str(), l[1].ty()), ("directory", "var_log_t"));
        assert_eq!(relabel_path("/srv/cpweb(/.*)?").as_deref(), Some("/srv/cpweb"));
        assert_eq!(relabel_path("/srv/cplogs").as_deref(), Some("/srv/cplogs"));
        assert_eq!(relabel_path("/var/www/html/site[0-9]+(/.*)?").as_deref(), Some("/var/www/html"));
        assert_eq!(relabel_path("/(.*)"), None);
        // a dot in a name is itself, escaped or not: only that file, not all of /etc
        assert_eq!(relabel_path("/etc/app.conf").as_deref(), Some("/etc/app.conf"));
        assert_eq!(relabel_path("/srv/a\\.b(/.*)?").as_deref(), Some("/srv/a.b"));
        assert_eq!(relabel_path("/srv/web/.*").as_deref(), Some("/srv/web"));
        // add: no-op whose undo relabels, the rule, the relabel
        let p = fcontext_plan(&l, "/srv/app(/.*)?", "all files", "httpd_sys_content_t", FcAction::Add, true).unwrap();
        let argv = |i: usize| match &p.steps[i] { Step::Run { argv, undo } => (argv.join(" "), undo.clone().unwrap_or_default().join(" ")), _ => panic!() };
        assert_eq!(argv(0), ("true".into(), "restorecon -RF -- /srv/app".into()));
        assert_eq!(argv(1), ("semanage fcontext -a -t httpd_sys_content_t /srv/app(/.*)?".into(), "semanage fcontext -d /srv/app(/.*)?".into()));
        assert_eq!(argv(2).0, "restorecon -RF -- /srv/app");
        // the path doesn't exist yet: the rule only
        assert_eq!(fcontext_plan(&l, "/srv/new", "directory", "var_log_t", FcAction::Add, false).unwrap().steps.len(), 1);
        // modify and remove keep the file type
        let m = fcontext_plan(&l, "/srv/cplogs", "directory", "httpd_log_t", FcAction::Modify, true).unwrap();
        assert!(matches!(&m.steps[1], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semanage fcontext -m -f d -t httpd_log_t /srv/cplogs" && u.join(" ") == "semanage fcontext -m -f d -t var_log_t /srv/cplogs"));
        let r = fcontext_plan(&l, "/srv/cplogs", "directory", "", FcAction::Remove, true).unwrap();
        assert!(matches!(&r.steps[1], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semanage fcontext -d -f d /srv/cplogs" && u.join(" ") == "semanage fcontext -a -f d -t var_log_t /srv/cplogs"));
        // refusals
        assert!(fcontext_plan(&l, "/srv/cpweb(/.*)?", "all files", "x_t", FcAction::Add, true).unwrap_err().contains("local rule already"));
        assert!(fcontext_plan(&l, "srv/x", "all files", "x_t", FcAction::Add, true).is_err());
        assert!(fcontext_plan(&l, "/srv/x y", "all files", "x_t", FcAction::Add, true).is_err());
        assert!(fcontext_plan(&l, "/srv/x", "all files", "X;rm", FcAction::Add, true).is_err());
        assert!(fcontext_plan(&l, "/etc", "all files", "", FcAction::Remove, true).unwrap_err().contains("no local rule"));
    }

    /// Permissive domains and policy modules from Fedora 44's real listings.
    #[test]
    fn permissive_and_modules() {
        let out = "\nBuiltin Permissive Types \n\nsystemd_ssh_issue_t\ndhcpc_hook_t\n\nCustomized Permissive Types\n\nhttpd_t\n";
        let (b, c) = parse_permissive(out);
        assert_eq!((b.len(), c.as_slice()), (2, &["httpd_t".to_string()][..]));
        assert!(permissive_plan(&c, &b, "httpd_t", true).unwrap_err().contains("already"));
        let p = permissive_plan(&c, &b, "sshd_t", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semanage permissive -a sshd_t" && u.join(" ") == "semanage permissive -d sshd_t"));
        assert!(permissive_plan(&c, &b, "httpd_t", false).is_ok());
        assert!(permissive_plan(&c, &b, "dhcpc_hook_t", false).unwrap_err().contains("in the policy itself"));
        let mods = parse_semodules("400 extra_varrun         cil         \n400 permissive_httpd_t   cil         \n200 container            pp          \n100 tftp                 pp  disabled\n100 apache               pp          \n");
        assert_eq!(mods.len(), 5);
        assert!(mods[3].disabled && mods[3].name == "tftp" && mods[0].prio == 400);
        let d = module_plan(&mods, "apache", &ModAction::Disable, 1).unwrap();
        assert!(matches!(&d.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semodule -d apache" && u.join(" ") == "semodule -e apache"));
        assert!(module_plan(&mods, "tftp", &ModAction::Disable, 1).unwrap_err().contains("already"));
        assert!(module_plan(&mods, "tftp", &ModAction::Enable, 1).is_ok());
        let r = module_plan(&mods, "extra_varrun", &ModAction::Remove, 1700000000).unwrap();
        assert!(matches!(&r.steps[0], Step::Run { argv, .. } if argv[2].ends_with("cd /var/lib/ctrlpanel/selinux-modules/1700000000 && semodule -X 400 --cil -E extra_varrun")));
        assert!(matches!(&r.steps[1], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semodule -X 400 -r extra_varrun" && u.join(" ") == "semodule -X 400 -i /var/lib/ctrlpanel/selinux-modules/1700000000/extra_varrun.cil"));
        assert!(module_plan(&mods, "apache", &ModAction::Remove, 1).unwrap_err().contains("isn't a local module"));
        let i = module_plan(&mods, "", &ModAction::Install("/root/mymod.cil".into()), 1).unwrap();
        assert!(matches!(&i.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "semodule -X 400 -i /root/mymod.cil" && u.join(" ") == "semodule -X 400 -r mymod"));
        assert!(module_plan(&mods, "", &ModAction::Install("/root/mymod.te".into()), 1).unwrap_err().contains("building"));
        assert!(module_plan(&mods, "", &ModAction::Install("/root/extra_varrun.cil".into()), 1).unwrap_err().contains("installed already"));
        assert!(module_plan(&mods, "a;b", &ModAction::Disable, 1).is_err());
    }

    /// A rollback puts an AppArmor profile back as it was: the file with its flags, the links in
    /// disable/ and force-complain/ that the aa-* tools take away or make, and, once those are there,
    /// the profile the kernel had. Ubuntu 24.04 has some 90 profiles like runc's, which name a program
    /// and allow it everything (flags=(unconfined)): enforced, they block all it does, so that is
    /// refused, and enabling one again loads it as its file says.
    #[test]
    fn apparmor_rollback_restores_the_profile_exactly() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("ctrlpanel-aa-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["disable", "force-complain"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let f = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let runc = "abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile runc /usr/sbin/runc flags=(unconfined) {\n  userns,\n}\n";
        std::fs::write(f("runc"), runc).unwrap();
        std::fs::write(f("man"), "/usr/bin/man {\n  include <abstractions/base>\n}\n").unwrap();
        let rule = |n: &str, state: &str| Rule { name: n.into(), state: state.into(), file: f(n) };
        let run = |a: &[&str], u: &[&str]| Step::run_undo(a, u);
        let reload = |n: &str| run(&["true"], &["apparmor_parser", "-r", &f(n)]);

        let e = profile_plan_for(&rule("runc", "unconfined"), true).unwrap_err();
        assert!(e.contains("flags=(unconfined)") && e.contains("block"), "{e}");
        // the kernel may say another mode (a profile changed and not loaded yet): the file decides too
        assert!(profile_plan_for(&rule("runc", "complain"), true).is_err());
        let p = profile_plan_for(&rule("runc", "unconfined"), false).unwrap();
        assert_eq!(p.steps, [reload("runc"), Step::SnapshotExact { path: f("runc") }, run(&["aa-complain", &f("runc")], &["sed", "-i", "-E", UNCONFINED_AGAIN, &f("runc")])]);
        let p = disable_plan_for(&rule("runc", "unconfined"), true).unwrap();
        assert_eq!(p.steps, [reload("runc"), run(&["aa-disable", &f("runc")], &["rm", "-f", "--", &f("disable/runc")])]);

        symlink(f("runc"), f("disable/runc")).unwrap();
        let p = disable_plan_for(&rule("runc", "disabled"), false).unwrap();
        assert_eq!(p.steps, [Step::Unlink { path: f("disable/runc") }, run(&["apparmor_parser", "-r", &f("runc")], &["apparmor_parser", "-R", &f("runc")])]);
        assert!(p.title.contains("unconfined") && !p.title.contains("enforce"), "{}", p.title);

        // both links, as Debian's packages use them: aa-enforce takes them away
        symlink(f("man"), f("force-complain/man")).unwrap();
        let p = profile_plan_for(&rule("man", "complain"), true).unwrap();
        assert_eq!(p.steps, [reload("man"), Step::SnapshotExact { path: f("man") }, Step::Unlink { path: f("force-complain/man") }, run(&["aa-enforce", &f("man")], &["aa-complain", &f("man")])]);
        symlink(f("man"), f("disable/man")).unwrap();
        let p = disable_plan_for(&rule("man", "disabled"), false).unwrap();
        assert_eq!(p.steps, [Step::SnapshotExact { path: f("man") }, Step::Unlink { path: f("disable/man") }, Step::Unlink { path: f("force-complain/man") }, run(&["aa-enforce", &f("man")], &["apparmor_parser", "-R", &f("man")])]);
        // aa-complain leaves force-complain/ alone; aa-disable leaves a link that is there
        let p = profile_plan_for(&rule("man", "enforce"), false).unwrap();
        assert_eq!(p.steps, [reload("man"), Step::SnapshotExact { path: f("man") }, Step::Unlink { path: f("disable/man") }, run(&["aa-complain", &f("man")], &["aa-enforce", &f("man")])]);
        assert_eq!(disable_plan_for(&rule("man", "enforce"), true).unwrap().steps.last(), Some(&run(&["aa-disable", &f("man")], &["true"])));

        for (t, yes) in [("profile x flags = (attach_disconnected,unconfined) {", true), ("/usr/bin/x (default_allow) {", true), ("  profile x /usr/bin/x {  # unconfined (unconfined)", false), ("# profile x flags=(unconfined) {", false), ("profile \"a b\" flags=(complain) {", false), ("  change_profile -> unconfined,", false)] {
            assert_eq!(allows_everything(t), yes, "{t}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Complain mode is for finding out what a profile is missing, and aa-logprof writes what it learned
    /// into the profile itself: rolled back after that, the profile has the mode it had and keeps the
    /// rules. With nothing changed since, it is as it was to the byte.
    #[test]
    fn rules_learned_in_complain_mode_survive_the_rollback() {
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-aa-learned-{}", std::process::id())));
        // what the tools do to the file: aa-complain sets the flag, aa-enforce takes flags out
        let tools = "case $1 in aa-complain) sed -i -E '/\\{$/{s/ *flags=\\([^)]*\\)//; s/ *\\{$/ flags=(complain) {/}' \"$2\" ;; aa-enforce) sed -i -E '/\\{$/s/ *flags=\\([^)]*\\)//' \"$2\" ;; esac";
        for (state, header, enforce) in [("enforce", "/usr/sbin/app {", false), ("complain", "/usr/sbin/app  flags=(complain) {", true), ("unconfined", "profile app /usr/sbin/app flags=(unconfined) {", false)] {
            for learned in [false, true] {
                let _ = std::fs::remove_dir_all(&root.0);
                let before = format!("{header}\n  /etc/app.conf r,\n}}\n");
                root.write_atomic("/app", before.as_bytes(), 0o644, None).unwrap();
                let file = root.p("/app").to_string_lossy().into_owned();
                let mut plan = profile_plan_for(&Rule { name: "app".into(), state: state.into(), file: file.clone() }, enforce).unwrap();
                let stand_in = |a: &mut Vec<String>| if a[0].starts_with("aa-") { *a = crate::engine::owned(&["sh", "-c", tools, "sh", &a[0], &a[1]]) } else if a[0] == "apparmor_parser" { *a = crate::engine::owned(&["true"]) };
                for s in &mut plan.steps {
                    match s {
                        Step::Run { argv, undo } => { stand_in(argv); undo.iter_mut().for_each(stand_in) }
                        Step::SnapshotExact { path } => *path = "/app".into(),
                        _ => {}
                    }
                }
                let e = crate::engine::Engine::new(root.clone(), false);
                let rec = e.apply(&plan).unwrap();
                let now = root.read_string("/app").unwrap();
                assert_ne!(now, before, "{state}: the stand-in changes the mode");
                if learned {
                    root.write_atomic("/app", now.replace("}\n", "  /var/lib/app/** rwk,\n}\n").as_bytes(), 0o644, None).unwrap();
                }
                e.rollback(&rec.id).unwrap();
                let back = root.read_string("/app").unwrap();
                if learned {
                    let word = |t: &str| ["complain", "unconfined"].iter().find(|w| t.contains(*w)).copied();
                    assert_eq!((word(&back), back.contains("rwk,")), (word(&before), true), "{state}: {back}");
                } else {
                    assert_eq!(back, before, "{state}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// AppArmor: disable (undone to the mode it had), enable, a new profile, removing only
    /// ctrlpanel's own.
    #[test]
    fn apparmor_changes() {
        let r = Rule { name: "/usr/bin/man".into(), state: "complain".into(), file: "/etc/apparmor.d/usr.bin.man".into() };
        let d = disable_plan_for(&r, true).unwrap();
        assert!(matches!(d.steps.last(), Some(Step::Run { argv, undo: Some(u) }) if argv.join(" ") == "aa-disable /etc/apparmor.d/usr.bin.man" && u.join(" ") == "rm -f -- /etc/apparmor.d/disable/usr.bin.man"), "{:?}", d.steps);
        // Debian 12's tcpdump profile, disabled (aa-disable's link in disable/), and man's
        let off = disabled_profiles(&[
            ("/etc/apparmor.d/usr.bin.tcpdump".into(), "# vim:syntax=apparmor\n#include <tunables/global>\n\nprofile tcpdump /usr/bin/tcpdump {\n  #include <abstractions/base>\n  #include <local/usr.bin.tcpdump>\n}\n".into()),
            ("/etc/apparmor.d/usr.bin.man".into(), "#include <tunables/global>\n\n/usr/bin/man {\n  #include <abstractions/base>\n}\n".into()),
            ("/etc/apparmor.d/odd".into(), "# nothing declared\n".into()),
        ]);
        let names: Vec<&str> = off.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["/usr/bin/man", "odd", "tcpdump"]);
        assert!(off.iter().all(|r| r.state == "disabled"));
        let off: Vec<Rule> = off.into_iter().filter(|r| r.name == "tcpdump").collect();
        assert_eq!(local_override("/etc/apparmor.d/usr.bin.tcpdump", "  #include <local/usr.bin.tcpdump>\n").as_deref(), Some("/etc/apparmor.d/local/usr.bin.tcpdump"));
        assert_eq!(local_override("/etc/apparmor.d/x", "  include if exists <local/x>\n").as_deref(), Some("/etc/apparmor.d/local/x"));
        assert_eq!(local_override("/etc/apparmor.d/x", "  # see local/README\n"), None);
        assert!(matches!(disable_plan_for(&off[0], false).unwrap().steps.last(), Some(Step::Run { argv, undo: Some(u) }) if argv[0] == "aa-enforce" && u.join(" ") == "apparmor_parser -R /etc/apparmor.d/usr.bin.tcpdump"));
        assert!(disable_plan_for(&off[0], true).unwrap_err().contains("already"));
        let p = new_profile_plan("myapp", "/usr/local/bin/myapp", true, false, true).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { path, content, .. } if path == "/etc/apparmor.d/ctrlpanel.myapp" && content.contains("abi <abi/3.0>,") && content.contains("profile myapp /usr/local/bin/myapp flags=(complain) {")));
        assert_eq!(p.steps[1], Step::Check { argv: vec!["apparmor_parser".into(), "-Q".into(), "-K".into(), "/etc/apparmor.d/ctrlpanel.myapp".into()] });
        assert!(matches!(&p.steps[2], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "apparmor_parser -r /etc/apparmor.d/ctrlpanel.myapp" && u.join(" ") == "apparmor_parser -R /etc/apparmor.d/ctrlpanel.myapp"));
        assert!(!new_profile_text("x", "/bin/x", false).contains("abi"));
        assert!(new_profile_plan("my app", "/bin/x", true, false, true).is_err());
        assert!(new_profile_plan("x", "/bin/x{,y}", true, false, true).is_err());
        assert!(new_profile_plan("x", "/bin/x", false, false, true).unwrap_err().contains("isn't an executable"));
        assert!(new_profile_plan("x", "/bin/x", true, true, true).unwrap_err().contains("exists already"));
        let own = Rule { name: "myapp".into(), state: "complain".into(), file: "/etc/apparmor.d/ctrlpanel.myapp".into() };
        let rm = remove_profile_plan(&own).unwrap();
        assert!(matches!(&rm.steps[0], Step::Run { argv, .. } if argv.join(" ") == "apparmor_parser -R /etc/apparmor.d/ctrlpanel.myapp") && rm.steps[1] == Step::Remove { path: "/etc/apparmor.d/ctrlpanel.myapp".into() });
        assert!(remove_profile_plan(&r).unwrap_err().contains("disable it"));
    }

    /// LSM orders: Debian 12's and Fedora 44's real lists; the major LSM in use must stay, and
    /// stay the first major one.
    #[test]
    fn lsm_orders() {
        let deb = Lsm { active: "lockdown,capability,landlock,yama,apparmor,tomoyo,bpf".split(',').map(str::to_string).collect(), default: "landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf".split(',').map(str::to_string).collect(), builtin: vec![], cmdline: String::new() };
        assert_eq!(check_lsm_order(&deb, "landlock,lockdown,yama,apparmor,bpf").unwrap(), "landlock,lockdown,yama,apparmor,bpf");
        assert_eq!(check_lsm_order(&deb, "capability, yama ,apparmor").unwrap(), "yama,apparmor", "capability is always first: left out");
        assert!(check_lsm_order(&deb, "landlock,yama,bpf").unwrap_err().contains("leaves out apparmor"));
        assert!(check_lsm_order(&deb, "selinux,apparmor").unwrap_err().contains("only the first major LSM runs"));
        assert!(check_lsm_order(&deb, "apparmor,nosuch").unwrap_err().contains("isn't an LSM this kernel has"));
        assert!(check_lsm_order(&deb, "apparmor,apparmor").unwrap_err().contains("twice"));
        assert!(check_lsm_order(&deb, " , ").is_err());
        let fed = Lsm { active: "lockdown,capability,yama,selinux,bpf,landlock,ipe,ima,evm".split(',').map(str::to_string).collect(), default: vec![], builtin: vec![], cmdline: String::new() };
        assert!(check_lsm_order(&fed, "lockdown,yama,selinux,bpf,landlock,ipe,ima,evm").is_ok(), "without CONFIG_LSM, the active names are known");
        assert!(check_lsm_order(&fed, "lockdown,yama,bpf").unwrap_err().contains("selinux"));
        // Ubuntu 24.04: CONFIG_LSM leaves out bpf, which the kernel builds in all the same
        let dir = std::env::temp_dir().join(format!("cp-lsm-{}", std::process::id()));
        let root = crate::fsys::Root(dir.clone());
        for (p, c) in [
            ("/proc/sys/kernel/osrelease", "6.8.0-147-generic\n"),
            ("/boot/config-6.8.0-147-generic", "CONFIG_SECURITY_SELINUX=y\nCONFIG_SECURITY_TOMOYO=y\nCONFIG_BPF_LSM=y\n# CONFIG_SECURITY_LOADPIN is not set\nCONFIG_SECURITY_APPARMOR=y\nCONFIG_LSM=\"landlock,lockdown,yama,integrity,apparmor\"\n"),
            ("/sys/kernel/security/lsm", "lockdown,capability,landlock,yama,apparmor,ima,evm"),
            ("/proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro\n"),
        ] {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        let u = read_lsm(&root);
        assert!(u.builtin.contains(&"bpf".to_string()) && u.builtin.contains(&"tomoyo".to_string()) && !u.builtin.contains(&"loadpin".to_string()) && !u.builtin.contains(&"capability".to_string()), "{:?}", u.builtin);
        assert_eq!(check_lsm_order(&u, "landlock,lockdown,yama,apparmor,bpf").unwrap(), "landlock,lockdown,yama,apparmor,bpf");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
