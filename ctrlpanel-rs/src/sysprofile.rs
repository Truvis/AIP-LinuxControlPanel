// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! System profiles: chosen areas of this machine's configuration exported to a JSON file, and
//! loaded on this or another machine as one previewed change that can be rolled back. The areas
//! are the ones ctrlpanel already changes through reversible plans: kernel tuning, hardening
//! checks, blocked modules, package holds, service resource limits and firewall rules.
//!
//! Firewall rules load as a change of their own, because a firewall change waits to be kept
//! (its timer undoes only the firewall commands); everything else loads together.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::{self, catalog, Ctx, Status};
use crate::sys;

/// Where exported profiles are kept by default.
pub const DIR: &str = "/etc/ctrlpanel/system-profiles";

/// The areas a profile can hold: id, and what it holds, in words.
pub const AREAS: [(&str, &str); 6] = [
    ("tuning", "kernel tuning values that differ from the defaults"),
    ("checks", "the hardening checks that pass here (loading fixes them where they fail)"),
    ("modules", "the kernel modules ctrlpanel blocks"),
    ("holds", "packages held at their version"),
    ("limits", "service resource limits set with ctrlpanel"),
    ("firewall", "firewall rules (ufw or firewalld), loaded as a change of their own"),
];

/// A firewall rule as the panel's form takes it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FwEntry {
    /// allow, deny, reject or limit.
    pub action: String,
    /// A port, a range or a service name.
    pub port: String,
    /// tcp, udp or any.
    pub proto: String,
    /// An address or network; empty for anywhere.
    #[serde(default)]
    pub from: String,
}

/// A service's limits, by setting (memory, cpu, tasks, nice, nofile).
pub type LimitMap = BTreeMap<String, String>;

/// An exported profile.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SysProfile {
    /// The format version (1).
    pub ctrlpanel_profile: u32,
    /// Its name.
    pub name: String,
    /// When it was exported (local time).
    #[serde(default)]
    pub created: String,
    /// The machine it was exported from.
    #[serde(default)]
    pub host: String,
    /// That machine's distribution family.
    #[serde(default)]
    pub family: String,
    /// Kernel tuning: setting (sysctl key or /sys id) to value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tuning: BTreeMap<String, String>,
    /// Hardening check ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// Blocked module names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<String>,
    /// Held packages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<String>,
    /// Service unit to its limits.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub limits: BTreeMap<String, LimitMap>,
    /// Firewall rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FwEntry>,
}

/// A name for a profile file: letters, digits, - and _, 1 to 40 of them.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The module names blocked in ctrlpanel's modprobe.d file (its blacklist lines).
fn blocked_modules(ctx: &Ctx) -> Vec<String> {
    ctx.file(security::MODPROBE_FILE).unwrap_or_default().lines().filter_map(|l| l.trim().strip_prefix("blacklist ").map(|m| m.trim().to_string())).collect()
}

/// The units with ctrlpanel's limits drop-in, and their limits.
fn service_limits(ctx: &Ctx) -> BTreeMap<String, LimitMap> {
    let mut m = BTreeMap::new();
    for d in ctx.list("/etc/systemd/system").into_iter().filter(|d| d.ends_with(".service.d")) {
        let unit = d.trim_end_matches(".d").to_string();
        if let Some(t) = ctx.file(&sys::svclimits::path(&unit)) {
            let l = sys::svclimits::parse(&t);
            let mut v = LimitMap::new();
            for (k, x) in [("memory", l.memory_max), ("cpu", l.cpu_quota), ("tasks", l.tasks_max), ("nice", l.nice), ("nofile", l.nofile)] {
                if !x.is_empty() {
                    v.insert(k.to_string(), x);
                }
            }
            if !v.is_empty() {
                m.insert(unit, v);
            }
        }
    }
    m
}

/// Read the chosen `areas` of this machine into a profile named `name`.
pub fn export(ctx: &Ctx, family: Family, name: &str, areas: &[&str]) -> Result<SysProfile, String> {
    if !valid_name(name) {
        return Err("a profile name is letters, digits, - and _ (at most 40)".into());
    }
    let has = |a: &str| areas.contains(&a);
    let mut p = SysProfile {
        ctrlpanel_profile: 1,
        name: name.into(),
        created: crate::util::fmt_local(crate::util::now_epoch() as i64),
        host: crate::util::read("/proc/sys/kernel/hostname").trim().to_string(),
        family: family.label().to_string(),
        ..SysProfile::default()
    };
    if has("tuning") {
        // per-disk settings name this machine's disks: not carried to others
        p.tuning = sys::tuning::read(ctx).into_iter().filter(|r| r.dev.is_none() && r.changed()).filter_map(|r| r.value.clone().map(|v| (r.knob().id().to_string(), v))).collect();
    }
    if has("checks") {
        let cat = catalog::all();
        p.checks = cat.iter().filter(|c| c.has_fix() && security::evaluate(ctx, c).status == Status::Pass).map(|c| c.id.to_string()).collect();
    }
    if has("modules") {
        p.modules = blocked_modules(ctx);
    }
    if has("holds") {
        p.holds = sys::repos::holds(family);
    }
    if has("limits") {
        p.limits = service_limits(ctx);
    }
    if has("firewall")
        && let Ok((_, rules)) = sys::manage::fw_rules(ctx)
    {
        p.firewall = rules.iter().filter_map(|r| sys::manage::fw_fields(&r.text)).map(|(action, port, proto, from)| FwEntry { action, port, proto, from }).collect();
    }
    Ok(p)
}

/// The plan that writes a profile to `path` as JSON (mode 0640: it describes the machine's
/// defences).
pub fn export_plan(p: &SysProfile, path: &str) -> Result<Plan, String> {
    if !path.starts_with('/') || path.contains("/../") || !path.ends_with(".json") {
        return Err("save to an absolute path ending in .json".into());
    }
    let json = serde_json::to_string_pretty(p).map_err(|e| e.to_string())? + "\n";
    let dir = path.rsplit_once('/').map(|(d, _)| d).filter(|d| !d.is_empty()).unwrap_or("/");
    let mut plan = Plan::new(format!("Export system profile {}", p.name), "profile");
    plan.steps.push(Step::Mkdir { path: dir.into(), mode: 0o750 });
    plan.steps.push(Step::Write { path: path.into(), content: json, mode: 0o640 });
    plan.notes.push(format!(
        "holds {} tuning values, {} checks, {} blocked modules, {} holds, {} services' limits, {} firewall rules; load it with ctrlpanel profile load {path}",
        p.tuning.len(),
        p.checks.len(),
        p.modules.len(),
        p.holds.len(),
        p.limits.len(),
        p.firewall.len()
    ));
    Ok(plan)
}

/// Read a profile file.
/// A profile is applied as root, so as root only one that root alone could have written is read:
/// the file (after any link) and its directory owned by root and writable by neither group nor
/// others. Otherwise a user who can write the file, or replace it in its directory, chooses
/// what root changes.
pub fn trusted(path: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let real = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
    let dir = real.parent().unwrap_or(std::path::Path::new("/"));
    for (what, p) in [("the profile", real.as_path()), ("its directory", dir)] {
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!(
                "{} isn't loaded: {what} ({}) is {}: a profile is applied as root, so only one root alone can change is read (install -m 600 FILE {DIR}/ as root)",
                path,
                p.display(),
                if m.uid() != 0 { format!("owned by uid {}", m.uid()) } else { "writable by group or others".to_string() }
            ));
        }
    }
    Ok(())
}

/// A profile to load: as root, only one [`trusted`] allows.
pub fn read(path: &str) -> Result<SysProfile, String> {
    if crate::util::is_root() {
        trusted(path)?;
    }
    read_any(path)
}

/// A profile to look at (nothing is applied, so any readable file will do).
pub fn read_any(path: &str) -> Result<SysProfile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let p: SysProfile = serde_json::from_str(&text).map_err(|e| format!("{path}: not a ctrlpanel profile ({e})"))?;
    if p.ctrlpanel_profile != 1 {
        return Err(format!("{path}: profile format {} isn't one this ctrlpanel reads", p.ctrlpanel_profile));
    }
    Ok(p)
}

/// The profiles saved in `dir`: path, name, host, when. None when there is no such directory yet; one
/// that can't be read is an error (it is root's, so a user isn't told that nothing is saved).
pub fn list(dir: &str) -> Result<Vec<(String, SysProfile)>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(crate::util::unreadable(dir, &e)),
    };
    let mut v: Vec<(String, SysProfile)> = entries.flatten().filter_map(|e| {
        let p = e.path();
        let path = p.to_str()?.to_string();
        path.ends_with(".json").then(|| read(&path).ok().map(|x| (path, x))).flatten()
    }).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}

/// Add one sub-plan to the combined one: its steps (on the writes before it), follow-ups, notes
/// and restarts, and its lockout guard. Its first step starts the timer that undoes it: with the
/// guard lost, nobody was asked to keep the change, and a firewall that loading a profile had
/// turned on went off again three minutes later without a word.
fn merge(ctx: &Ctx, into: &mut Plan, p: Plan) {
    ctx.absorb(&p);
    into.steps.extend(p.steps);
    for a in p.after {
        if !into.after.contains(&a) {
            into.after.push(a);
        }
    }
    into.notes.extend(p.notes);
    into.restart.extend(p.restart);
    // one at most: of the parts of a profile only the checks can bring one (plan_fix sees to that)
    if p.keep.is_some() {
        into.keep = p.keep;
    }
}

/// The plan that brings this machine to the profile, everything but the firewall: tuning values
/// that differ, failing checks fixed, modules blocked, holds added, limits written. What is
/// already as the profile says is left out; what this machine doesn't have is noted.
pub fn load_plan(ctx: &Ctx, family: Family, p: &SysProfile) -> Result<Plan, String> {
    let mut plan = Plan::new(format!("Load system profile {} (from {})", p.name, if p.host.is_empty() { "?" } else { &p.host }), "profile");
    let mut skipped: Vec<String> = Vec::new();
    if !p.tuning.is_empty() {
        let rows = sys::tuning::read(ctx);
        let mut changes = Vec::new();
        for (k, v) in &p.tuning {
            match sys::tuning::knob_by_id(k) {
                Some(i) => changes.push((i, v.clone())),
                None => skipped.push(format!("tuning {k}: not a setting this ctrlpanel knows")),
            }
        }
        match sys::tuning::set_many_plan(ctx, &rows, &changes, true, "tuning") {
            Ok(t) => merge(ctx, &mut plan, t),
            Err(e) if e.contains("already") => {}
            Err(e) => skipped.push(format!("tuning: {e}")),
        }
    }
    if !p.checks.is_empty() {
        let cat = catalog::all();
        let mut fix: Vec<&security::Check> = Vec::new();
        for id in &p.checks {
            match cat.iter().find(|c| c.id == id) {
                Some(c) if matches!(security::evaluate(ctx, c).status, Status::Fail | Status::Warn) => fix.push(c),
                Some(_) => {}
                None => skipped.push(format!("check {id}: not in this ctrlpanel's catalog")),
            }
        }
        if !fix.is_empty() {
            match security::plan_fix(ctx, &fix) {
                Ok(f) => merge(ctx, &mut plan, f),
                Err(e) => skipped.push(format!("checks: {e}")),
            }
        }
    }
    let blocked = blocked_modules(ctx);
    let want: Vec<&str> = p.modules.iter().map(String::as_str).filter(|m| !blocked.iter().any(|b| b == m)).collect();
    if !want.is_empty() {
        match security::block_modules_plan(ctx, &want) {
            Ok(m) => merge(ctx, &mut plan, m),
            // already blocked, or not in this kernel
            Err(e) if e.contains("nothing to change") => {}
            Err(e) => skipped.push(format!("modules: {e}")),
        }
    }
    let held = sys::repos::holds(family);
    for h in p.holds.iter().filter(|h| !held.contains(h)) {
        match sys::repos::hold_plan(family, h, true) {
            Ok(x) => merge(ctx, &mut plan, x),
            Err(e) => skipped.push(format!("hold {h}: {e}")),
        }
    }
    for (unit, l) in &p.limits {
        let g = |k: &str| l.get(k).cloned().unwrap_or_default();
        let lim = sys::svclimits::Limits { memory_max: g("memory"), cpu_quota: g("cpu"), tasks_max: g("tasks"), nice: g("nice"), nofile: g("nofile") };
        let path = sys::svclimits::path(unit);
        match sys::svclimits::dropin(unit, &lim) {
            Ok(text) if ctx.file(&path).as_deref() != Some(text.as_str()) => merge(ctx, &mut plan, sys::confedit::plan(&path, &text, ctx.exists(&path))),
            Ok(_) => {}
            Err(e) => skipped.push(format!("limits of {unit}: {e}")),
        }
    }
    if !p.firewall.is_empty() {
        plan.notes.push(format!("{} firewall rules load as a change of their own (it waits to be kept): ctrlpanel profile load FILE firewall, or Load profile with Firewall rules", p.firewall.len()));
    }
    if plan.steps.is_empty() {
        return Err(if skipped.is_empty() { "this machine already matches the profile (firewall rules aside)".into() } else { format!("nothing to change (firewall rules aside); skipped: {}", skipped.join("; ")) });
    }
    for s in skipped {
        plan.notes.push(format!("skipped: {s}"));
    }
    Ok(security::coalesce(plan))
}

/// The plan that adds the profile's firewall rules this machine lacks, as one change that waits
/// to be kept (its timer removes them again unless confirmed).
pub fn firewall_plan(ctx: &Ctx, p: &SysProfile) -> Result<Plan, String> {
    let st = sys::firewall::state(ctx);
    let (_, have) = sys::firewall::rules(ctx, &st)?;
    let have: Vec<String> = have.iter().map(|r| r.text.clone()).collect();
    let mut add = Vec::new();
    let mut skipped = Vec::new();
    for e in &p.firewall {
        match sys::firewall::rule(ctx, &st, &e.action, &e.port, &e.proto, &e.from) {
            Ok(r) if have.contains(&r.text) || add.iter().any(|x: &sys::manage::Rule| x.text == r.text) => {}
            Ok(r) => add.push(r),
            Err(err) => skipped.push(format!("{} {}: {err}", e.action, e.port)),
        }
    }
    if add.is_empty() {
        return Err("this machine already has the profile's firewall rules".into());
    }
    // one change, one timer that undoes them all unless the change is kept, and the rules kept
    // across reboots the way the firewall in charge keeps them
    let mut plan = sys::firewall::batch_plan(ctx, &st, &[], &add, Some(format!("Load the firewall rules of system profile {}", p.name)), crate::util::systemd_timer())?;
    for s in skipped {
        plan.notes.push(format!("skipped: {s}"));
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A profile that turns the firewall on waits to be kept, as the fix by itself does.
    #[test]
    fn a_profile_that_turns_the_firewall_on_waits_to_be_kept() {
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("cp-profile-fw-{}", std::process::id())));
        root.write_atomic("/etc/default/ufw", b"DEFAULT_INPUT_POLICY=\"DROP\"\n", 0o644, None).unwrap();
        root.write_atomic("/etc/ssh/sshd_config", b"", 0o644, None).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("ufw status verbose", 0, "Status: inactive\n"), ("ufw show added", 0, "(None)\n"), ("sshd -T", 0, "port 22\n")]);
        let p = SysProfile { ctrlpanel_profile: 1, name: "t".into(), checks: vec!["svc-firewall".into()], ..SysProfile::default() };
        let plan = load_plan(&ctx, Family::Debian, &p).unwrap();
        let timers = plan.steps.iter().filter(|s| matches!(s, Step::Guard { argv } if argv[0] == "systemd-run")).count();
        assert_eq!((timers, plan.keep.as_ref().map(|k| k.secs)), (1, Some(180)));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A directory of profiles that can't be read says so: "none saved" is only for one that isn't
    /// there or is empty. A user got the latter, as the directory is root's (0750).
    #[test]
    fn an_unreadable_directory_is_not_an_empty_one() {
        let dir = std::env::temp_dir().join(format!("cp-profiles-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(list(dir.to_str().unwrap()).unwrap().is_empty());
        assert!(list(dir.join("missing").to_str().unwrap()).unwrap().is_empty());
        // a file in its place can't be listed by root either
        let file = dir.join("file");
        std::fs::write(&file, "").unwrap();
        let e = list(file.to_str().unwrap()).unwrap_err();
        assert!(e.contains("can't be read"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// As root, only a profile root alone can change is trusted: a group- or world-writable file
    /// or directory, or one another user owns, is refused.
    #[test]
    fn only_root_owned_profiles_are_trusted() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::util::is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("ctrlpanel-prof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = dir.join("p.json");
        std::fs::write(&f, "{}").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(trusted(f.to_str().unwrap()).is_ok());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(trusted(f.to_str().unwrap()).unwrap_err().contains("writable by group or others"));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted(f.to_str().unwrap()).unwrap_err().contains("its directory"));
        std::os::unix::fs::chown(&dir, Some(65534), None).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(trusted(f.to_str().unwrap()).unwrap_err().contains("owned by uid 65534"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A unit's limits from a profile whose unit name would write settings of its own into another
    /// unit's drop-in: skipped, and said, though nothing else is left to do.
    #[test]
    fn a_profile_unit_name_is_checked() {
        let limit = |unit: &str| SysProfile { ctrlpanel_profile: 1, name: "web".into(), limits: [(unit.to_string(), [("memory".to_string(), "2G".to_string())].into())].into(), ..SysProfile::default() };
        let ctx = Ctx::fake(crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-prof-unit-{}", std::process::id()))), Family::Debian, &[]);
        let e = load_plan(&ctx, Family::Debian, &limit("x\n[Service]\nExecStartPre=+/tmp/payload\n#/../../../ssh.service")).unwrap_err();
        assert!(e.contains("skipped: limits of") && e.contains("isn't a unit name"), "{e}");
        let p = load_plan(&ctx, Family::Debian, &limit("nginx.service")).unwrap();
        assert!(format!("{:?}", p.steps).contains("/etc/systemd/system/nginx.service.d/50-ctrlpanel-limits.conf"), "{:?}", p.steps);
    }

    /// A profile round-trips through JSON; empty areas are left out of the file; names are checked.
    #[test]
    fn round_trip() {
        let mut p = SysProfile { ctrlpanel_profile: 1, name: "web".into(), host: "a".into(), ..SysProfile::default() };
        p.tuning.insert("vm.swappiness".into(), "10".into());
        p.firewall.push(FwEntry { action: "allow".into(), port: "443".into(), proto: "tcp".into(), from: String::new() });
        let j = serde_json::to_string_pretty(&p).unwrap();
        assert!(!j.contains("\"checks\"") && j.contains("\"vm.swappiness\""));
        let back: SysProfile = serde_json::from_str(&j).unwrap();
        assert_eq!(back, p);
        assert!(valid_name("web-1_a") && !valid_name("../x") && !valid_name(""));
        let plan = export_plan(&p, "/etc/ctrlpanel/system-profiles/web.json").unwrap();
        assert!(format!("{plan:?}").contains("system-profiles/web.json"));
        assert!(export_plan(&p, "relative.json").is_err() && export_plan(&p, "/etc/x/../y.json").is_err());
    }
}
