// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! autofs: the master map (/etc/auto.master and the `.autofs` files it includes from
//! /etc/auto.master.d), the mount points it sets up, and the entries of their map files; new
//! automount directories (indirect maps), shares in them, direct mounts, and their removal.
//! Formats: auto.master(5) and autofs(5) (https://man7.org/linux/man-pages/man5/auto.master.5.html,
//! https://man7.org/linux/man-pages/man5/autofs.5.html).
//!
//! `automount -m` parses the maps without the daemon or the kernel module, but exits 0 even when
//! it drops a line it can't read: values are checked here, and after a change the plan verifies
//! that `automount -m` lists the new entry as it was meant.

use serde::Serialize;

use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;

/// The master map.
pub const MASTER: &str = "/etc/auto.master";
/// Where `+dir:` includes come from on Debian, Ubuntu, Fedora and RHEL.
pub const MASTER_D: &str = "/etc/auto.master.d";

/// One mount point the master map sets up.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Point {
    /// The file the line is in.
    pub file: String,
    /// The mount point (`/-` for direct maps).
    pub mount: String,
    /// The map as written (/etc/auto.home, -hosts, yp:auto.home...).
    pub map: String,
    /// Options for every entry of the map.
    pub options: String,
    /// file, program, hosts, or another source (yp, ldap, sss...).
    pub source: String,
    /// The map file, for file and program maps.
    pub map_file: String,
}

/// One entry of a map file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// The map file it is in.
    pub map: String,
    /// The key: a directory name under the mount point, or a full path in a direct map.
    pub key: String,
    /// Its options, without the leading -.
    pub options: String,
    /// Where it comes from (server:/export, :/local/path).
    pub location: String,
}

/// autofs as configured here.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// automount is installed.
    pub installed: bool,
    /// The service runs now.
    pub active: bool,
    /// The service starts at boot.
    pub enabled: bool,
    /// The master map includes /etc/auto.master.d.
    pub master_d: bool,
    /// The mount points.
    pub points: Vec<Point>,
    /// The entries of the file maps.
    pub entries: Vec<Entry>,
    /// What needs attention: executable maps, files others can write, a missing mount.nfs.
    pub warnings: Vec<String>,
}

/// The lines of a map or master file with comments and blank lines dropped and a trailing \
/// joining the next line.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let l = raw.trim_end();
        if cur.is_empty() && (l.trim().is_empty() || l.trim_start().starts_with('#')) {
            continue;
        }
        match l.strip_suffix('\\') {
            Some(head) => {
                cur.push_str(head);
                cur.push(' ');
            }
            None => {
                cur.push_str(l);
                out.push(cur.trim().to_string());
                cur.clear();
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// The source and map file of a master map's map field.
fn map_source(ctx: &Ctx, map: &str) -> (String, String) {
    if map == "-hosts" {
        return ("hosts".into(), String::new());
    }
    // [type[,format]:]map; a path without a type is a file, or a program when executable
    let (ty, name) = match map.split_once(':') {
        Some((t, n)) if !t.contains('/') => (t.split(',').next().unwrap_or("").to_string(), n.to_string()),
        _ => (String::new(), map.to_string()),
    };
    let path = if name.starts_with('/') { name.clone() } else { format!("/etc/{name}") };
    match ty.as_str() {
        "" | "file" => {
            if !name.starts_with('/') && !ctx.exists(&path) {
                // a bare name with no file here: the name service (NIS, LDAP, SSSD) has it
                return ("nsswitch".into(), String::new());
            }
            let exec = ctx.root.stat(&path).is_some_and(|m| m.mode & 0o111 != 0);
            (if exec && ty.is_empty() { "program".into() } else { "file".into() }, path)
        }
        "program" | "exec" => ("program".into(), path),
        t => (t.to_string(), String::new()),
    }
}

/// Read the master map, the files it includes, and the file maps.
pub fn read(ctx: &Ctx) -> State {
    let mut st = State { installed: ctx.have("automount"), ..Default::default() };
    st.active = ctx.cmd(&["systemctl", "is-active", "autofs"]).out.trim() == "active";
    st.enabled = ctx.cmd(&["systemctl", "is-enabled", "autofs"]).out.trim() == "enabled";
    let mut files = vec![MASTER.to_string()];
    let mut i = 0;
    while i < files.len() && i < 64 {
        let f = files[i].clone();
        i += 1;
        let Some(text) = ctx.file(&f) else { continue };
        check_file(ctx, &f, &mut st.warnings);
        for l in logical_lines(&text) {
            if let Some(dir) = l.strip_prefix("+dir:") {
                let dir = dir.trim().trim_end_matches('/');
                if dir == MASTER_D {
                    st.master_d = true;
                }
                // files ending in .autofs, dot files left out (auto.master(5))
                files.extend(ctx.glob(&format!("{dir}/*.autofs")).into_iter().filter(|p| !p.rsplit('/').next().unwrap_or("").starts_with('.')));
                continue;
            }
            if l.starts_with('+') {
                // +auto.master: the name service's master map (NIS, LDAP), not a file here
                continue;
            }
            let mut w = l.split_whitespace();
            let (Some(mount), Some(map)) = (w.next(), w.next()) else { continue };
            let (source, map_file) = map_source(ctx, map);
            st.points.push(Point { file: f.clone(), mount: mount.trim_end_matches('/').to_string(), map: map.to_string(), options: w.collect::<Vec<_>>().join(" "), source, map_file });
        }
    }
    // auto.master(5): a second entry for an indirect mount point is ignored
    for (i, p) in st.points.iter().enumerate() {
        if p.mount != "/-"
            && let Some(first) = st.points[..i].iter().find(|q| q.mount == p.mount)
        {
            st.warnings.push(format!("{} is listed twice: autofs uses {} (in {}) and ignores {} (in {})", p.mount, first.map, first.file, p.map, p.file));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in st.points.clone() {
        if p.source == "program" {
            st.warnings.push(format!("{} is executable, so autofs runs it as a program (as root) on every lookup under {}: if that isn't meant, chmod 644 it", p.map_file, p.mount));
        }
        if p.source != "file" || !seen.insert(p.map_file.clone()) {
            continue;
        }
        check_file(ctx, &p.map_file, &mut st.warnings);
        for l in logical_lines(&ctx.file(&p.map_file).unwrap_or_default()) {
            let mut w = l.split_whitespace();
            let Some(key) = w.next() else { continue };
            let rest: Vec<&str> = w.collect();
            let (options, loc) = match rest.first() {
                Some(o) if o.starts_with('-') => (o.trim_start_matches('-').to_string(), rest[1..].join(" ")),
                _ => (String::new(), rest.join(" ")),
            };
            st.entries.push(Entry { map: p.map_file.clone(), key: key.to_string(), options, location: loc });
        }
    }
    let nfs = st.entries.iter().any(|e| !e.location.starts_with(':') && !e.options.contains("fstype=") && e.location.contains(":/"));
    if nfs && !ctx.have("mount.nfs") {
        st.warnings.push("mount.nfs isn't installed (nfs-common on Debian and Ubuntu, nfs-utils on RHEL and Fedora): NFS shares won't mount".into());
    }
    st
}

/// A master or map file someone other than root can change: whoever can write it decides what
/// root mounts where.
fn check_file(ctx: &Ctx, path: &str, warnings: &mut Vec<String>) {
    if let Some(m) = ctx.root.stat(path)
        && (m.uid != 0 || m.mode & 0o022 != 0)
    {
        warnings.push(format!("{path} can be changed by someone other than root (mode {:o}, owner {}): they decide what root mounts", m.mode, m.uid));
    }
}

/// System directories an automount would hide.
const SYSTEM_DIRS: [&str; 15] = ["/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/tmp", "/usr", "/var"];

/// An absolute path autofs can use: no spaces, no //, no . or .. parts, not a system directory.
pub fn valid_mount(p: &str) -> Result<(), String> {
    let p = p.trim_end_matches('/');
    if !p.starts_with('/') || p.len() > 255 || p.chars().any(|c| c.is_whitespace() || c.is_control() || c == '#' || c == '\\') || p.contains("//") || p.split('/').any(|x| x == "." || x == "..") {
        return Err(format!("{p:?} isn't an absolute path autofs can use (no spaces, //, . or ..)"));
    }
    if SYSTEM_DIRS.contains(&p) {
        return Err(format!("{p} is a system directory: an automount there would hide it"));
    }
    Ok(())
}

/// A key of an indirect map: one directory name, or * for every name.
pub fn valid_key(k: &str) -> bool {
    k == "*" || (!k.is_empty() && k.len() <= 255 && !k.starts_with(['-', '.', '+']) && k.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
}

/// Mount options as a map takes them: comma-separated words and word=value pairs (the leading
/// - is added here).
pub fn valid_options(o: &str) -> bool {
    o.len() <= 512 && !o.starts_with(['-', ',']) && o.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | ',' | '.' | '_' | ':' | '/' | '+' | '-'))
}

/// A location: host:/path (an NFS export; the host a name, an address, or [IPv6]), or :/path (a
/// local path, for -fstype=bind and the like). & stands for the key in a * entry.
pub fn valid_location(l: &str) -> bool {
    let Some((host, path)) = l.rsplit_once(":/").map(|(h, p)| (h, format!("/{p}"))) else { return false };
    let host_ok = host.is_empty() || host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).map_or_else(|| host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')) && !host.starts_with('-'), |h| h.parse::<std::net::Ipv6Addr>().is_ok());
    // the characters export paths use; nothing a map or mount(8) would read as something else
    host_ok && l.len() <= 1024 && path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '~' | '+' | '@' | '%' | ',' | '=' | '&' | ':'))
}

/// The line a map gets.
fn entry_line(key: &str, options: &str, location: &str) -> String {
    if options.is_empty() { format!("{key} {location}") } else { format!("{key} -{options} {location}") }
}

/// How `automount -m` prints an entry it read.
fn dumped(key: &str, options: &str, location: &str) -> String {
    if options.is_empty() { format!("{key} | {location}") } else { format!("{key} | -{options} {location}") }
}

/// The steps every change ends with: `automount -m` must list what was added, and a running
/// autofs re-reads its maps (direct maps and the master map need it).
fn finish(st: &State, plan: &mut Plan, expect: Option<String>) {
    if let Some(e) = expect {
        plan.steps.push(Step::Verify { argv: owned(&["automount", "-m"]), expect: e });
    }
    if st.active {
        plan.after.push(owned(&["systemctl", "reload", "autofs"]));
    } else {
        plan.notes.push("autofs isn't running: s starts it (and starts it at boot)".into());
    }
}

/// A new automount directory: an indirect map /etc/auto.NAME for MOUNT, listed in
/// /etc/auto.master.d/NAME.autofs (or added to /etc/auto.master where it doesn't include that
/// directory). `timeout`: seconds a share stays mounted unused (empty: autofs's default,
/// --timeout in auto.master(5)); mount options go on each share. Shares are added afterwards.
pub fn add_point_plan(ctx: &Ctx, st: &State, mount: &str, name: &str, timeout: &str) -> Result<Plan, String> {
    let mount = mount.trim().trim_end_matches('/');
    let (name, timeout) = (name.trim(), timeout.trim());
    valid_mount(mount)?;
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) || name.starts_with(['.', '-']) {
        return Err(format!("{name:?} isn't a map name: letters, digits, . _ -, like home or shares"));
    }
    if !timeout.is_empty() && timeout.parse::<u32>().is_err() {
        return Err(format!("the timeout is a number of seconds, not {timeout:?}"));
    }
    if st.points.iter().any(|p| p.mount == mount) {
        return Err(format!("{mount} is already an automount point"));
    }
    let map = format!("/etc/auto.{name}");
    if ctx.exists(&map) {
        return Err(format!("{map} already exists: choose another name"));
    }
    let master_line = if timeout.is_empty() { format!("{mount} {map}") } else { format!("{mount} {map} --timeout={timeout}") };
    let mut plan = Plan::new(format!("Automount {mount} from {map}"), "storage");
    plan.steps.push(Step::Write { path: map.clone(), content: format!("# autofs map for {mount}: KEY [-OPTIONS] LOCATION, one per line, such as\n# share -rw,soft server.example.com:/export/share\n"), mode: 0o644 });
    if st.master_d {
        plan.steps.push(Step::Write { path: format!("{MASTER_D}/{name}.autofs"), content: format!("{master_line}\n"), mode: 0o644 });
    } else {
        let text = ctx.file(MASTER).unwrap_or_default();
        let sep = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
        plan.steps.push(Step::Write { path: MASTER.into(), content: format!("{text}{sep}{master_line}\n"), mode: 0o644 });
    }
    if ctx.root.stat(mount).is_some_and(|m| m.is_dir) && !ctx.list(mount).is_empty() {
        plan.notes.push(format!("{mount} isn't empty: while autofs runs, what is in it is hidden"));
    }
    plan.notes.push(format!("then a adds a share to it, reached as {mount}/KEY"));
    finish(st, &mut plan, Some(format!("Mount point: {mount}")));
    Ok(plan)
}

/// Add an entry to a file map: a share under an indirect map's mount point, or (direct) a full
/// path. A direct mount with no direct map yet gets /etc/auto.direct and a `/-` line.
pub fn add_entry_plan(ctx: &Ctx, st: &State, point: Option<&Point>, key: &str, options: &str, location: &str) -> Result<Plan, String> {
    let (key, options, location) = (key.trim().trim_end_matches('/'), options.trim().trim_start_matches('-'), location.trim());
    if !valid_options(options) {
        return Err(format!("{options:?} aren't mount options: comma-separated, like rw,soft or fstype=nfs4"));
    }
    if !valid_location(location) {
        return Err(format!("{location:?} isn't a location: server:/export/path, or :/local/path with fstype=bind"));
    }
    if location.contains('&') && key != "*" {
        return Err("& stands for the key in a * entry only".into());
    }
    let direct = point.is_none_or(|p| p.mount == "/-");
    if direct {
        valid_mount(key)?;
    } else if !valid_key(key) {
        return Err(format!("{key:?} isn't a key: one directory name (letters, digits, . _ -), or *"));
    }
    let line = entry_line(key, options, location);
    let mut plan = Plan::new(format!("Automount {} from {location}", if direct { key.to_string() } else { format!("{}/{key}", point.map(|p| p.mount.as_str()).unwrap_or("")) }), "storage");
    match point.or_else(|| st.points.iter().find(|p| p.mount == "/-" && p.source == "file")) {
        Some(p) => {
            if p.source != "file" {
                return Err(format!("{}'s map is a {} map ({}): only file maps are changed here", p.mount, p.source, p.map));
            }
            if st.entries.iter().any(|e| e.map == p.map_file && e.key == key) {
                return Err(format!("{} already has {key}", p.map_file));
            }
            if direct && st.entries.iter().any(|e| e.key == key && st.points.iter().any(|q| q.mount == "/-" && q.map_file == e.map)) {
                return Err(format!("{key} is already a direct mount"));
            }
            let text = ctx.file(&p.map_file).unwrap_or_default();
            let sep = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
            plan.steps.push(Step::Write { path: p.map_file.clone(), content: format!("{text}{sep}{line}\n"), mode: 0o644 });
        }
        None => {
            // the first direct mount: a direct map of its own
            let map = "/etc/auto.direct";
            if ctx.exists(map) {
                return Err(format!("{map} exists but the master map doesn't use it: add `/- {map}` to it, or edit the map (e)"));
            }
            plan.steps.push(Step::Write { path: map.into(), content: format!("# autofs direct map: FULL-PATH [-OPTIONS] LOCATION\n{line}\n"), mode: 0o644 });
            if st.master_d {
                plan.steps.push(Step::Write { path: format!("{MASTER_D}/direct.autofs"), content: format!("/- {map}\n"), mode: 0o644 });
            } else {
                let text = ctx.file(MASTER).unwrap_or_default();
                let sep = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
                plan.steps.push(Step::Write { path: MASTER.into(), content: format!("{text}{sep}/- {map}\n"), mode: 0o644 });
            }
        }
    }
    let nfs = !location.starts_with(':') && !options.contains("fstype=");
    if nfs && !ctx.have("mount.nfs") {
        plan.notes.push("mount.nfs isn't installed (nfs-common, nfs-utils): this share won't mount until it is".into());
    }
    finish(st, &mut plan, Some(dumped(key, options, location)));
    Ok(plan)
}

/// A map file's text without one entry (its continuation lines too).
pub fn without_entry(text: &str, key: &str) -> String {
    let mut out = Vec::new();
    let mut skipping = false;
    for raw in text.lines() {
        if skipping {
            skipping = raw.trim_end().ends_with('\\');
            continue;
        }
        let t = raw.trim_start();
        if !t.starts_with('#') && t.split_whitespace().next() == Some(key) {
            skipping = raw.trim_end().ends_with('\\');
            continue;
        }
        out.push(raw);
    }
    out.join("\n") + if out.is_empty() { "" } else { "\n" }
}

/// Remove one entry from its map.
pub fn remove_entry_plan(ctx: &Ctx, st: &State, e: &Entry) -> Result<Plan, String> {
    let text = ctx.file(&e.map).ok_or_else(|| format!("can't read {}", e.map))?;
    let mut plan = Plan::new(format!("Stop automounting {} ({})", e.key, e.map), "storage");
    plan.steps.push(Step::Write { path: e.map.clone(), content: without_entry(&text, &e.key), mode: 0o644 });
    plan.notes.push("a share mounted now stays mounted until it is idle (autofs's timeout) or unmounted".into());
    finish(st, &mut plan, None);
    Ok(plan)
}

/// Remove a mount point: its master line (the whole .autofs file when that is all it has), and
/// its map file when nothing else uses it and it has no entries left.
pub fn remove_point_plan(ctx: &Ctx, st: &State, p: &Point) -> Result<Plan, String> {
    let text = ctx.file(&p.file).ok_or_else(|| format!("can't read {}", p.file))?;
    let mut plan = Plan::new(format!("Stop automounting {}", if p.mount == "/-" { format!("the direct map {}", p.map) } else { p.mount.clone() }), "storage");
    let mut kept = Vec::new();
    for raw in text.lines() {
        let mut w = raw.split_whitespace();
        if !raw.trim_start().starts_with('#') && w.next().map(|m| m.trim_end_matches('/')) == Some(p.mount.as_str()) && w.next() == Some(p.map.as_str()) {
            continue;
        }
        kept.push(raw);
    }
    let left = kept.join("\n") + if kept.is_empty() { "" } else { "\n" };
    if p.file != MASTER && logical_lines(&left).is_empty() {
        plan.steps.push(Step::Remove { path: p.file.clone() });
    } else {
        plan.steps.push(Step::Write { path: p.file.clone(), content: left, mode: 0o644 });
    }
    let others = st.points.iter().filter(|q| q.map_file == p.map_file && q != &p).count();
    let entries = st.entries.iter().filter(|e| e.map == p.map_file).count();
    if p.source == "file" && others == 0 && entries == 0 && p.map_file.starts_with("/etc/auto.") && ctx.exists(&p.map_file) {
        plan.steps.push(Step::Remove { path: p.map_file.clone() });
    } else if p.source == "file" && entries > 0 {
        plan.notes.push(format!("{} stays, with its {entries} entr{}", p.map_file, if entries == 1 { "y" } else { "ies" }));
    }
    finish(st, &mut plan, None);
    Ok(plan)
}

/// Start autofs, and start it at boot; the undo puts both back as they were.
pub fn service_plan(st: &State) -> Result<Plan, String> {
    if !st.installed {
        return Err("autofs isn't installed".into());
    }
    let (argv, undo): (&[&str], &[&str]) = match (st.enabled, st.active) {
        (true, true) => return Err("autofs is running and starts at boot".into()),
        (true, false) => (&["systemctl", "start", "autofs"], &["systemctl", "stop", "autofs"]),
        (false, true) => (&["systemctl", "enable", "autofs"], &["systemctl", "disable", "autofs"]),
        (false, false) => (&["systemctl", "enable", "--now", "autofs"], &["systemctl", "disable", "--now", "autofs"]),
    };
    Ok(Plan::new("Start autofs (and at boot)", "storage").step(Step::run_undo(argv, undo)).note("autofs needs the kernel's autofs support; mounts happen when a path under a mount point is first used"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    /// A temporary root with these files, each with its mode.
    fn tree(tag: &str, files: &[(&str, &str, u32)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-autofs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c, m) in files {
            root.write_atomic(p, c.as_bytes(), *m, None).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.p(p), std::fs::Permissions::from_mode(*m)).unwrap();
        }
        root
    }

    /// Fedora's master map with an include, a home map with a continued line and a wildcard, a
    /// direct map, and an executable map.
    fn ctx(tag: &str) -> Ctx {
        let root = tree(
            tag,
            &[
                ("/etc/auto.master", "# master\n/misc\t/etc/auto.misc\n/net -hosts\n+dir:/etc/auto.master.d\n+auto.master\n", 0o644),
                ("/etc/auto.misc", "cd -fstype=iso9660,ro,nosuid,nodev :/dev/cdrom\n", 0o644),
                ("/etc/auto.master.d/home.autofs", "/rhome /etc/auto.rhome --timeout=60\n", 0o644),
                ("/etc/auto.master.d/.hidden.autofs", "/x /etc/auto.x\n", 0o644),
                ("/etc/auto.master.d/direct.autofs", "/- /etc/auto.direct\n", 0o644),
                ("/etc/auto.rhome", "# homes\nalice -rw,soft \\\n  nfs.example:/home/alice\n* -rw nfs.example:/home/&\n", 0o644),
                ("/etc/auto.direct", "/data/proj -ro srv:/export/proj\n", 0o644),
                ("/etc/auto.master.d/prog.autofs", "/prog /etc/auto.prog\n", 0o644),
                ("/etc/auto.prog", "#!/bin/sh\necho :/tmp\n", 0o755),
            ],
        );
        Ctx::fake(root, Family::Rhel, &[("systemctl is-active autofs", 0, "active\n"), ("systemctl is-enabled autofs", 0, "enabled\n"), ("automount -m", 0, "")])
    }

    /// Mount points from the master map and its includes (dot files skipped), sources, entries
    /// with continued lines, and the warnings.
    #[test]
    fn reads_the_maps() {
        let st = read(&ctx("read"));
        let pts: Vec<(&str, &str)> = st.points.iter().map(|p| (p.mount.as_str(), p.source.as_str())).collect();
        assert_eq!(pts, [("/misc", "file"), ("/net", "hosts"), ("/-", "file"), ("/rhome", "file"), ("/prog", "program")]);
        assert!(st.master_d && st.active && st.enabled && st.installed);
        let e: Vec<(&str, &str, &str)> = st.entries.iter().map(|e| (e.key.as_str(), e.options.as_str(), e.location.as_str())).collect();
        assert_eq!(e, [("cd", "fstype=iso9660,ro,nosuid,nodev", ":/dev/cdrom"), ("/data/proj", "ro", "srv:/export/proj"), ("alice", "rw,soft", "nfs.example:/home/alice"), ("*", "rw", "nfs.example:/home/&")]);
        assert!(st.warnings.iter().any(|w| w.contains("/etc/auto.prog is executable")), "{:?}", st.warnings);
        assert!(st.warnings.iter().any(|w| w.contains("mount.nfs")), "NFS entries and no mount.nfs: {:?}", st.warnings);
        assert!(!st.warnings.iter().any(|w| w.contains("twice")), "two /- lines are fine");
        let dup = tree("dup", &[("/etc/auto.master", "/d /etc/auto.d1
/d /etc/auto.d2
/- /etc/auto.x
/- /etc/auto.y
", 0o644)]);
        let w = read(&Ctx::fake(dup, Family::Rhel, &[])).warnings;
        assert_eq!(w.iter().filter(|x| x.contains("twice")).count(), 1, "{w:?}");
    }

    /// Values: mount points, keys, options and locations, and what would read as something else.
    #[test]
    fn values_are_checked() {
        assert!(valid_mount("/shares").is_ok() && valid_mount("/mnt/nfs/").is_ok());
        for bad in ["shares", "/", "/etc", "/a b", "/a//b", "/a/../b", "/x#y"] {
            assert!(valid_mount(bad).is_err(), "{bad}");
        }
        assert!(valid_key("alice") && valid_key("*") && valid_key("proj-1.x") && !valid_key("-rw") && !valid_key("a/b") && !valid_key("") && !valid_key("+x"));
        assert!(valid_options("") && valid_options("rw,soft,fstype=nfs4,sec=krb5p") && !valid_options("-rw") && !valid_options("rw soft") && !valid_options("rw;reboot"));
        for good in ["srv:/export", "10.0.0.5:/e", "[2001:db8::5]:/e", ":/srv/data", "srv:/home/&"] {
            assert!(valid_location(good), "{good}");
        }
        for bad in ["srv", "srv:export", "srv:/a b", "-o:/x", "a;b:/x", "[nope]:/x", "srv:/x;reboot", "srv:/$(id)", "srv:/a#b", "srv:/a\\b"] {
            assert!(!valid_location(bad), "{bad}");
        }
    }

    /// A new automount directory: the map and its .autofs file, both 0644 (an executable map
    /// would be run), a verify through automount -m, and a reload of the running daemon.
    #[test]
    fn new_point() {
        let c = ctx("point");
        let st = read(&c);
        let p = add_point_plan(&c, &st, "/shares/", "shares", "120").unwrap();
        assert!(add_point_plan(&c, &st, "/shares", "shares", "2m").unwrap_err().contains("seconds"));
        assert!(matches!(&p.steps[0], Step::Write { path, mode: 0o644, .. } if path == "/etc/auto.shares"));
        assert!(matches!(&p.steps[1], Step::Write { path, content, mode: 0o644 } if path == "/etc/auto.master.d/shares.autofs" && content == "/shares /etc/auto.shares --timeout=120\n"));
        assert!(matches!(&p.steps[2], Step::Verify { expect, .. } if expect == "Mount point: /shares"));
        assert_eq!(p.after, [owned(&["systemctl", "reload", "autofs"])]);
        assert!(add_point_plan(&c, &st, "/rhome", "x", "").unwrap_err().contains("already"));
        assert!(add_point_plan(&c, &st, "/new", "misc", "").unwrap_err().contains("exists"));
        assert!(add_point_plan(&c, &st, "/usr", "u", "").is_err() && add_point_plan(&c, &st, "/n", "a b", "").is_err());
        // no +dir: line: the master map itself gets the line
        let flat = State { master_d: false, ..st.clone() };
        let p2 = add_point_plan(&c, &flat, "/shares", "shares", "").unwrap();
        assert!(matches!(&p2.steps[1], Step::Write { path, content, .. } if path == "/etc/auto.master" && content.ends_with("+auto.master\n/shares /etc/auto.shares\n")));
    }

    /// Entries: a share in an indirect map, a direct mount into the existing direct map, and a
    /// first direct map; duplicates and bad values refused.
    #[test]
    fn new_entries() {
        let c = ctx("entry");
        let st = read(&c);
        let rhome = st.points.iter().find(|p| p.mount == "/rhome").unwrap();
        let p = add_entry_plan(&c, &st, Some(rhome), "bob", "rw,soft", "nfs.example:/home/bob").unwrap();
        assert!(matches!(&p.steps[0], Step::Write { path, content, mode: 0o644 } if path == "/etc/auto.rhome" && content.ends_with("nfs.example:/home/&\nbob -rw,soft nfs.example:/home/bob\n")));
        assert!(matches!(&p.steps[1], Step::Verify { expect, .. } if expect == "bob | -rw,soft nfs.example:/home/bob"));
        assert!(add_entry_plan(&c, &st, Some(rhome), "alice", "", "x:/y").unwrap_err().contains("already"));
        assert!(add_entry_plan(&c, &st, Some(rhome), "a/b", "", "x:/y").is_err() && add_entry_plan(&c, &st, Some(rhome), "c", "", "x y").is_err());
        assert!(add_entry_plan(&c, &st, Some(rhome), "c", "", "x:/home/&").unwrap_err().contains("&"));
        let d = add_entry_plan(&c, &st, None, "/data/web", "", ":/srv/web").unwrap();
        assert!(matches!(&d.steps[0], Step::Write { path, content, .. } if path == "/etc/auto.direct" && content.ends_with("/data/web :/srv/web\n")));
        assert!(add_entry_plan(&c, &st, None, "/data/proj", "", "x:/y").unwrap_err().contains("already"));
        // no direct map yet: one of its own
        let none = State { points: st.points.iter().filter(|p| p.mount != "/-").cloned().collect(), ..st.clone() };
        assert!(add_entry_plan(&c, &none, None, "/data/web", "", ":/srv/web").unwrap_err().contains("doesn't use it"), "/etc/auto.direct exists in this tree");
        let prog = st.points.iter().find(|p| p.mount == "/prog").unwrap();
        assert!(add_entry_plan(&c, &st, Some(prog), "k", "", ":/x").unwrap_err().contains("program"));
    }

    /// Removal: an entry with its continuation lines; a mount point's .autofs file and its map
    /// when nothing is left in it.
    #[test]
    fn removal() {
        assert_eq!(without_entry("# homes\nalice -rw,soft \\\n  nfs:/home/alice\n* -rw nfs:/home/&\n", "alice"), "# homes\n* -rw nfs:/home/&\n");
        let c = ctx("rm");
        let st = read(&c);
        let e = st.entries.iter().find(|e| e.key == "alice").unwrap();
        let p = remove_entry_plan(&c, &st, e).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if !content.contains("alice") && content.contains("* -rw")));
        let rhome = st.points.iter().find(|p| p.mount == "/rhome").unwrap();
        let r = remove_point_plan(&c, &st, rhome).unwrap();
        assert!(matches!(&r.steps[0], Step::Remove { path } if path == "/etc/auto.master.d/home.autofs"));
        assert_eq!(r.steps.len(), 1, "the map has entries: it stays");
        let misc = st.points.iter().find(|p| p.mount == "/misc").unwrap();
        let m = remove_point_plan(&c, &st, misc).unwrap();
        assert!(matches!(&m.steps[0], Step::Write { path, content, .. } if path == "/etc/auto.master" && !content.contains("/misc") && content.contains("/net -hosts")));
        let s = service_plan(&State { installed: true, ..Default::default() }).unwrap();
        assert!(matches!(&s.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "systemctl enable --now autofs" && u.join(" ") == "systemctl disable --now autofs"));
        assert!(service_plan(&st).is_err());
    }
}
