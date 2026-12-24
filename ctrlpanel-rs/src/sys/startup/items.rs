// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Everything that starts by itself besides system units: desktop autostart entries,
//! /etc/rc.local, kernel modules loaded at boot, lingering users, user units, cron entries and
//! the cron.* folders, and the other locations below.
//!
//! - rc.local runs only when it is executable (systemd-rc-local-generator(8)), so the toggle
//!   is chmod. systemd 260 removed that generator and rc-local.service; there, turning rc.local
//!   on writes a replacement /etc/systemd/system/rc-local.service and enables it.
//! - An autostart entry with `Hidden=true` is ignored, and a user's same-named file in
//!   ~/.config/autostart beats the one in /etc/xdg/autostart (XDG Autostart specification).
//! - A vendor modules-load.d file is disabled by a /dev/null symlink of the same name in /etc
//!   (modules-load.d(5)).
//! - cron and modules-load lines get a `#ctrlpanel-off# ` prefix, so turning them back on
//!   restores exactly what was there.

use std::collections::BTreeMap;

use serde::Serialize;

use super::*;
use crate::distro::Family;
use crate::engine::Step;
use crate::util::{ellipsize, sanitize};

/// What kind of autostart an item is. Serialized in kebab-case (`rc-local`, `user-unit`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    /// An XDG autostart entry (/etc/xdg/autostart, ~/.config/autostart).
    Desktop,
    /// /etc/rc.local.
    RcLocal,
    /// One module line of a modules-load.d file in /etc.
    Module,
    /// A vendor modules-load.d file, switched as a whole.
    ModuleFile,
    /// A user's service manager started at boot (`loginctl enable-linger`).
    Linger,
    /// A user unit enabled for every user (/etc/systemd/user).
    GlobalUnit,
    /// A user unit one user enabled (~/.config/systemd/user).
    UserUnit,
    /// A crontab entry.
    Cron,
    /// A script in /etc/cron.hourly, daily, weekly or monthly.
    Periodic,
    /// A systemd generator.
    Generator,
    /// An anacrontab job.
    Anacron,
    /// A queued at job.
    AtJob,
    /// A script login shells source from /etc/profile.d.
    LoginScript,
    /// /etc/ssh/sshrc and the users' ~/.ssh/rc, run by sshd at each SSH login.
    SshRc,
    /// A udev rule in /etc that runs a program (RUN or PROGRAM).
    UdevRule,
    /// A network hook script (ifupdown, NetworkManager dispatcher, networkd-dispatcher).
    NetHook,
    /// A cloud-init script (per boot, per instance or once).
    CloudInit,
    /// /etc/ld.so.preload.
    Preload,
    /// A System V init script this systemd no longer runs.
    SysvScript,
    /// A script in /etc/update-motd.d, run at each login to build the message of the day.
    MotdScript,
}

impl ItemKind {
    /// The kind as the Startup view's column shows it.
    pub fn label(self) -> &'static str {
        match self {
            ItemKind::Desktop => "desktop app",
            ItemKind::RcLocal => "boot script",
            ItemKind::Module | ItemKind::ModuleFile => "kernel module",
            ItemKind::Linger => "lingering",
            ItemKind::GlobalUnit => "user unit (all)",
            ItemKind::UserUnit => "user unit",
            ItemKind::Cron => "cron",
            ItemKind::Periodic => "periodic script",
            ItemKind::Generator => "generator",
            ItemKind::Anacron => "anacron",
            ItemKind::AtJob => "at job",
            ItemKind::LoginScript => "login script",
            ItemKind::SshRc => "ssh login script",
            ItemKind::UdevRule => "udev rule",
            ItemKind::NetHook => "network hook",
            ItemKind::CloudInit => "cloud-init script",
            ItemKind::Preload => "preload library",
            ItemKind::SysvScript => "SysV script",
            ItemKind::MotdScript => "motd script",
        }
    }
}

/// One thing that starts by itself, as the Startup view lists it and switches it.
#[derive(Clone, Debug, Serialize)]
pub struct Item {
    /// Stable id: the kind and what identifies it (`desktop:PATH`, `module:FILE:NAME`,
    /// `cron:FILE:HASH`, ...), used by `find_item` and on the command line.
    pub id: String,
    /// What kind of autostart it is.
    pub kind: ItemKind,
    /// Its name as shown (sanitized).
    pub name: String,
    /// Whether it is on now.
    pub enabled: bool,
    /// On or off in words, with how it is off when that matters.
    pub state: String,
    /// When it runs: boot, late boot, desktop login, a schedule, ...
    pub when: String,
    /// Who it applies to: system, all users, or user NAME.
    pub scope: String,
    /// More about it: the command, the file and line, where a link points.
    pub detail: String,
    /// The file a change goes to; empty for items a command changes.
    pub path: String,
    /// false when ctrlpanel won't change it (`note` says why).
    pub changeable: bool,
    /// A remark shown with it: why it's locked, or what to know before changing it.
    pub note: String,
}

impl Item {
    /// An item for the whole system, changeable, with its state in words from `enabled`; the
    /// name is sanitized.
    pub(crate) fn new(id: String, kind: ItemKind, name: impl Into<String>, enabled: bool) -> Item {
        Item {
            id,
            kind,
            name: sanitize(&name.into()),
            enabled,
            state: if enabled { "on".into() } else { "off".into() },
            when: String::new(),
            scope: "system".into(),
            detail: String::new(),
            path: String::new(),
            changeable: true,
            note: String::new(),
        }
    }

    /// Its lines on the command line: what it is, its id with how it is off, and its note if any.
    /// The id and the path keep the file name as it is, so that they find it: made harmless here,
    /// where they are printed.
    pub fn lines(&self) -> Vec<String> {
        let mut id = format!("id {}", self.id);
        if !self.state.is_empty() && self.state != "on" && self.state != "off" {
            id.push_str(&format!("  ({})", self.state));
        }
        let mut v = vec![format!("{:<16} {:<16} {:<14} {}", self.kind.label(), self.when, self.scope, self.name), id];
        if !self.note.is_empty() {
            v.push(self.note.clone());
        }
        v.iter().map(|l| sanitize(l)).collect()
    }

    /// Make it unchangeable, with the reason as its note.
    pub(crate) fn locked(mut self, why: impl Into<String>) -> Item {
        self.changeable = false;
        self.note = why.into();
        self
    }
}

/// Things that start at boot or login, other than system units and scheduled jobs.
pub fn autostart_items(root: &Root, family: Family) -> Vec<Item> {
    use super::hooks::*;
    let mut v = Vec::new();
    desktop_items(root, &mut v);
    rc_local_item(root, &mut v);
    sysv_items(root, &mut v);
    module_items(root, &mut v);
    generator_items(root, &mut v);
    profile_items(root, family, &mut v);
    sshrc_items(root, &mut v);
    linger_items(root, &mut v);
    user_unit_items(root, &mut v);
    udev_items(root, &mut v);
    nethook_items(root, family, &mut v);
    motd_items(root, family, &mut v);
    cloud_items(root, &mut v);
    preload_items(root, &mut v);
    v
}

/// Cron entries, anacron jobs, periodic scripts and at jobs (systemd timers come from
/// [`unit_files`]).
pub fn scheduled_items(root: &Root, family: Family) -> Vec<Item> {
    use super::hooks::*;
    let mut v = Vec::new();
    cron_items(root, family, &mut v);
    anacron_items(root, &mut v);
    periodic_items(root, family, &mut v);
    at_items(root, &mut v);
    v
}

/// Find an item by id among everything listed.
pub fn find_item(root: &Root, family: Family, id: &str) -> Option<Item> {
    autostart_items(root, family).into_iter().chain(scheduled_items(root, family)).find(|i| i.id == id)
}

/// The parts of an XDG desktop entry that matter for autostart.
#[derive(Debug, Default, PartialEq)]
pub struct Desktop {
    /// Name= (the unlocalized one).
    pub name: String,
    /// Exec=: the command it starts.
    pub exec: String,
    /// Hidden=true: the entry is ignored, as if it weren't there (XDG Autostart specification).
    pub hidden: bool,
    /// X-GNOME-Autostart-enabled=false: GNOME's own off switch.
    pub gnome_off: bool,
    /// OnlyShowIn=: the desktops it starts in, comma-separated for display.
    pub only: String,
    /// NotShowIn=: the desktops it doesn't start in.
    pub not: String,
}

/// The `[Desktop Entry]` group of a desktop file, or None when the file has none.
pub fn parse_desktop(text: &str) -> Option<Desktop> {
    let mut d = Desktop::default();
    let mut in_entry = false;
    let mut seen = false;
    for l in text.lines().map(str::trim) {
        if l.starts_with('[') {
            in_entry = l == "[Desktop Entry]";
            seen |= in_entry;
            continue;
        }
        if !in_entry {
            continue;
        }
        // localized keys (Name[de]) don't match the plain names below, so the unlocalized value is
        // the one kept
        let Some((k, v)) = l.split_once('=') else { continue };
        let v = v.trim().to_string();
        match k.trim() {
            "Name" => d.name = v,
            "Exec" => d.exec = v,
            "Hidden" => d.hidden = key_bool(&v) == Some(true),
            "X-GNOME-Autostart-enabled" => d.gnome_off = key_bool(&v) == Some(false),
            "OnlyShowIn" => d.only = v.trim_end_matches(';').replace(';', ", "),
            "NotShowIn" => d.not = v.trim_end_matches(';').replace(';', ", "),
            _ => {}
        }
    }
    seen.then_some(d)
}

/// Turn an autostart entry on or off. Off: `Hidden=true` right after the `[Desktop Entry]`
/// header. On: drop `Hidden` and flip GNOME's own `X-GNOME-Autostart-enabled=false`.
pub fn set_desktop_enabled(text: &str, enable: bool) -> Result<String, String> {
    let lines = split_lines(text);
    let eol = eol_of(&lines);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut in_entry = false;
    let mut seen = false;
    for (body, term) in lines {
        let t = body.trim();
        if t.starts_with('[') {
            in_entry = t == "[Desktop Entry]";
            if in_entry {
                seen = true;
                if !enable {
                    // A header at the very end without a newline gets one; the new line then
                    // takes over "no newline at the end".
                    let (head_term, new_term) = if term.is_empty() { (eol.clone(), String::new()) } else { (term.clone(), term.clone()) };
                    out.push((body.clone(), head_term));
                    out.push(("Hidden=true".to_string(), new_term));
                    continue;
                }
            }
            out.push((body, term));
            continue;
        }
        // inside the entry every Hidden line goes (off inserted its own after the header), and on
        // also flips GNOME's switch
        if in_entry && let Some((k, v)) = t.split_once('=') {
            match k.trim() {
                "Hidden" => continue,
                "X-GNOME-Autostart-enabled" if enable && key_bool(v) == Some(false) => {
                    out.push(("X-GNOME-Autostart-enabled=true".to_string(), term));
                    continue;
                }
                _ => {}
            }
        }
        out.push((body, term));
    }
    if !seen {
        return Err("not a desktop entry (no [Desktop Entry] section)".into());
    }
    // Removing a last "Hidden" line can leave the new last line without its terminator
    // decision; keep whatever the original file had at its end.
    if !text.ends_with('\n')
        && let Some(last) = out.last_mut()
    {
        last.1.clear();
    }
    Ok(join_lines(&out))
}

/// A desktop-entry boolean the way GLib's key-file parser reads it: "true"/"1" and
/// "false"/"0", case-sensitive, trailing white space ignored; anything else is invalid.
pub fn key_bool(v: &str) -> Option<bool> {
    match v.trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// The item for one autostart file, if it is a desktop entry. A file that is a symbolic link
/// is listed but locked.
fn desktop_item(root: &Root, path: &str, scope: &str) -> Option<Item> {
    let d = parse_desktop(&root.read_string(path)?)?;
    let file = path.rsplit('/').next().unwrap_or(path).to_string();
    let mut it = Item::new(format!("desktop:{path}"), ItemKind::Desktop, if d.name.is_empty() { file } else { d.name.clone() }, !d.hidden && !d.gnome_off);
    it.state = match (d.hidden, d.gnome_off) {
        (true, _) => "off (Hidden=true)".into(),
        (_, true) => "off (GNOME setting)".into(),
        _ => "on".into(),
    };
    it.when = "desktop login".into();
    it.scope = scope.into();
    let mut detail = d.exec.clone();
    if !d.only.is_empty() {
        detail.push_str(&format!("  [only in {}]", d.only));
    }
    if !d.not.is_empty() {
        detail.push_str(&format!("  [not in {}]", d.not));
    }
    it.detail = sanitize(&detail);
    it.path = path.into();
    if is_symlink(root, path) {
        it = it.locked("the file is a symbolic link; ctrlpanel won't write through it");
    }
    Some(it)
}

/// Autostart entries for all users (/etc/xdg/autostart) and each user's own
/// (~/.config/autostart); a user's file beats a system file of the same name.
fn desktop_items(root: &Root, v: &mut Vec<Item>) {
    let system: Vec<String> = root.list("/etc/xdg/autostart").into_iter().filter(|n| n.ends_with(".desktop")).collect();
    for n in &system {
        if let Some(it) = desktop_item(root, &format!("/etc/xdg/autostart/{n}"), "all users") {
            v.push(it);
        }
    }
    for (user, _, home) in humans(root) {
        let dir = format!("{home}/.config/autostart");
        for n in root.list(&dir).into_iter().filter(|n| n.ends_with(".desktop")) {
            let path = format!("{dir}/{n}");
            if let Some(mut it) = desktop_item(root, &path, &format!("user {user}")) {
                // a link anywhere under the home could make root's write land somewhere else: locked
                if crosses_link(root, &home, &path) {
                    it = it.locked(format!("a folder or file under {home} is a symbolic link; ctrlpanel won't write through it"));
                } else if system.contains(&n) {
                    it.note = format!("overrides /etc/xdg/autostart/{n} for {user}");
                }
                v.push(it);
            }
        }
    }
}

/// Where systemd's compatibility looks for the script upstream (`-Drc-local=` at build time).
/// Fedora and RHEL build systemd with /etc/rc.d/rc.local instead, and RHEL links /etc/rc.local
/// to it; [`rc_script`] reads which one this systemd uses.
const RC_LOCAL: &str = "/etc/rc.local";

/// The RHEL-family path (systemd.spec: `-Drc-local=/etc/rc.d/rc.local`).
const RC_LOCAL_RHEL: &str = "/etc/rc.d/rc.local";

/// The generator that pulls rc-local.service in when the script is executable
/// (systemd-rc-local-generator(8)), at its /usr-merged and older paths.
const RC_GENERATORS: [&str; 2] = ["/usr/lib/systemd/system-generators/systemd-rc-local-generator", "/lib/systemd/system-generators/systemd-rc-local-generator"];

/// Where ctrlpanel writes its replacement unit when the generator is gone.
const RC_UNIT: &str = "/etc/systemd/system/rc-local.service";

/// rc-local.service in the order systemd reads it: /etc first, then the vendor unit.
const RC_UNITS: [&str; 3] = [RC_UNIT, "/usr/lib/systemd/system/rc-local.service", "/lib/systemd/system/rc-local.service"];

/// The script systemd runs at boot: the `ConditionFileIsExecutable=` of rc-local.service, which
/// is the path the generator checks too (both come from the same build option). Without the
/// unit (systemd 260 and later), /etc/rc.local, or /etc/rc.d/rc.local where only that exists.
pub fn rc_script(root: &Root) -> String {
    for u in RC_UNITS {
        let text = root.read_string(u).unwrap_or_default();
        let found = text.lines().map(str::trim).find_map(|l| l.strip_prefix("ConditionFileIsExecutable=")).map(str::trim);
        if let Some(path) = found.filter(|p| p.starts_with('/') && !p.contains("..")) {
            return path.to_string();
        }
    }
    if !root.exists(RC_LOCAL) && root.exists(RC_LOCAL_RHEL) {
        return RC_LOCAL_RHEL.into();
    }
    RC_LOCAL.into()
}

/// What runs the rc.local script on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcLocal {
    /// The script systemd runs ([`rc_script`]): /etc/rc.local, or /etc/rc.d/rc.local on RHEL.
    pub script: String,
    /// The file shown: the script, or /etc/rc.local when only that is there.
    pub path: String,
    /// `path` after following links (RHEL: /etc/rc.local leads to /etc/rc.d/rc.local).
    pub real: String,
    /// Executable: the generator and the unit both run it only then (ConditionFileIsExecutable=).
    pub exec: bool,
    /// The file is /etc/rc.local, but this systemd runs another path (Fedora without the link):
    /// it never runs, whatever its mode.
    pub stray: bool,
    /// systemd's rc-local generator is installed (removed in systemd 260).
    pub generator: bool,
    /// /etc/systemd/system/rc-local.service exists.
    pub unit: bool,
    /// …and is enabled (a link in some /etc/systemd/system/*.wants).
    pub unit_enabled: bool,
}

impl RcLocal {
    /// It runs at boot: the script systemd looks for, executable, and the generator or an
    /// enabled unit starts it.
    pub fn runs(&self) -> bool {
        self.exec && !self.stray && (self.generator || self.unit_enabled)
    }
}

/// What runs rc.local here, or None when there is no such file (or it is a directory).
pub fn rc_local(root: &Root) -> Option<RcLocal> {
    let script = rc_script(root);
    let (path, meta) = match root.stat(&script) {
        Some(m) => (script.clone(), m),
        None => (RC_LOCAL.to_string(), root.stat(RC_LOCAL)?),
    };
    if meta.is_dir {
        return None;
    }
    let real = resolve(root, &path);
    let unit_enabled = wants_entries(root, "/etc/systemd/system").iter().any(|(_, u)| u == "rc-local.service");
    Some(RcLocal {
        stray: path != script && real != resolve(root, &script),
        script,
        path,
        real,
        exec: meta.mode & 0o111 != 0,
        generator: RC_GENERATORS.iter().any(|g| root.exists(g)),
        unit: root.exists(RC_UNIT),
        unit_enabled,
    })
}

/// Replacement for the rc-local.service that systemd 260 removed, modeled on the upstream unit,
/// for the script at `script`.
/// Type=forking with RemainAfterExit=yes: the script counts as started once it exits, what it
/// left running in the background stays in the unit, and the unit stays active.
/// GuessMainPID=no: there's no main process to guess. TimeoutSec=infinity: no time limit.
/// The `[Install]` section is ctrlpanel's addition: without the generator, enabling is what
/// pulls the unit in.
pub fn rc_unit_text(script: &str) -> String {
    format!(
        "\
# Created by ctrlpanel: runs {script} at boot. systemd 260 removed
# rc-local.service and systemd-rc-local-generator, which used to do this.
[Unit]
Description={script} compatibility (created by ctrlpanel)
ConditionFileIsExecutable={script}
After=network.target

[Service]
Type=forking
ExecStart={script} start
TimeoutSec=infinity
RemainAfterExit=yes
GuessMainPID=no

[Install]
WantedBy=multi-user.target
"
    )
}

/// The rc.local item: whether it runs, and its first few commands.
fn rc_local_item(root: &Root, v: &mut Vec<Item>) {
    let Some(rc) = rc_local(root) else { return };
    let mut it = Item::new("rc-local".into(), ItemKind::RcLocal, rc.path.clone(), rc.runs());
    it.state = match (rc.runs(), rc.exec, rc.generator) {
        _ if rc.stray => format!("off (systemd runs {})", rc.script),
        (true, _, true) => "on".into(),
        (true, _, false) => "on (rc-local.service)".into(),
        (false, true, false) => "off (systemd 260+)".into(),
        _ => "off (not executable)".into(),
    };
    it.when = "late boot".into();
    // the first three commands, without comments and the customary `exit 0`
    let cmds: Vec<String> = root
        .read_string(&rc.path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "exit 0")
        .take(3)
        .map(str::to_string)
        .collect();
    it.detail = sanitize(&if cmds.is_empty() { "(no commands)".to_string() } else { cmds.join("; ") });
    it.path = rc.path.clone();
    if rc.stray {
        it.note = format!("this systemd runs {}, not {}: move the script there for it to run at boot", rc.script, rc.path);
    } else if !rc.generator && !rc.unit_enabled {
        it.note = format!("systemd 260 and later no longer run {} by themselves; turning it on creates and enables rc-local.service", rc.path);
    }
    v.push(it);
}

/// Switch rc.local. On: chmod +x (on the file the link leads to), plus writing and enabling
/// rc-local.service where the generator is gone. Off: chmod -x where the generator runs it,
/// and disabling the unit where one is enabled. A stray /etc/rc.local (systemd runs another
/// path) is refused with where the script has to go.
fn rc_local_plan(root: &Root, enable: bool) -> Result<Plan, String> {
    let rc = rc_local(root).ok_or("there is no rc.local script")?;
    if rc.stray {
        return Err(if enable { format!("this systemd runs {}, not {}: move the script there, then turn it on", rc.script, rc.path) } else { format!("{} already doesn't run at boot (this systemd runs {})", rc.path, rc.script) });
    }
    let m = root.stat(&rc.real).ok_or_else(|| format!("can't read {}", rc.path))?;
    let mut plan = Plan::new(format!("{} {} at boot", if enable { "Run" } else { "Don't run" }, rc.path), "startup");
    if enable {
        if !rc.exec {
            plan.steps.push(Step::Chmod { path: rc.real.clone(), mode: m.mode | 0o111 });
        }
        if !rc.generator && !rc.unit_enabled {
            if !rc.unit {
                plan.steps.push(Step::Write { path: RC_UNIT.into(), content: rc_unit_text(&rc.script), mode: 0o644 });
            }
            plan.steps.push(Step::run_undo(&["systemctl", "enable", "rc-local.service"], &["systemctl", "disable", "rc-local.service"]));
            plan.notes.push(format!("this systemd no longer runs {} by itself (removed in systemd 260), so rc-local.service runs it", rc.path));
        }
    } else {
        if rc.generator && rc.exec {
            plan.steps.push(Step::Chmod { path: rc.real.clone(), mode: m.mode & !0o111 });
        }
        if rc.unit_enabled {
            plan.steps.push(Step::run_undo(&["systemctl", "disable", "rc-local.service"], &["systemctl", "enable", "rc-local.service"]));
        }
    }
    if plan.steps.is_empty() {
        return Err(format!("{} already {}", rc.path, if enable { "runs at boot" } else { "doesn't run at boot" }));
    }
    // daemon-reload reruns the generators, so the generator sees the new mode and systemd the
    // new unit
    plan.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
    plan.notes.push("takes effect at the next boot; nothing is run now".into());
    Ok(plan)
}

/// modules-load.d directories in priority order (modules-load.d(5)); /lib is the path from
/// before the /usr merge.
const MOD_DIRS: [&str; 5] = ["/etc/modules-load.d", "/run/modules-load.d", "/usr/local/lib/modules-load.d", "/usr/lib/modules-load.d", "/lib/modules-load.d"];

/// Module names in a modules-load.d file with whether each is active; `#ctrlpanel-off# `
/// lines are switched-off entries. Lines starting with # or ; are comments.
pub fn parse_modules(text: &str) -> Vec<(String, bool)> {
    let mut seen = std::collections::HashSet::new();
    text.lines()
        .filter_map(|l| {
            let (on, body) = match l.strip_prefix(MARK) {
                Some(rest) => (false, rest),
                None => (true, l),
            };
            let t = body.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                return None;
            }
            // the first word names the module; a module named twice is listed once, as its first line
            // has it
            let m = t.split_whitespace().next().unwrap_or(t).to_string();
            seen.insert(m.clone()).then_some((m, on))
        })
        .collect()
}

/// Modules systemd-modules-load loads at boot, with the file that names each: the first
/// directory in MOD_DIRS wins for a file name, and a /dev/null link turns the file off.
pub fn boot_modules(root: &Root) -> Vec<(String, String)> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in MOD_DIRS {
        for n in root.list(dir).into_iter().filter(|n| n.ends_with(".conf")) {
            // a file name in a higher-priority directory hides the same name further down
            by_name.entry(n.clone()).or_insert_with(|| format!("{dir}/{n}"));
        }
    }
    let mut out = Vec::new();
    for p in by_name.into_values() {
        if is_link_to_null(root, &p) {
            continue;
        }
        let real = resolve(root, &p);
        out.extend(parse_modules(&root.read_string(&real).unwrap_or_default()).into_iter().filter(|(_, on)| *on).map(|(m, _)| (m, real.clone())));
    }
    out
}

/// Boot modules as items: each module line of a file in /etc (switched line by line), each
/// vendor file elsewhere (switched as a whole), and the vendor files a /dev/null link in /etc
/// already switched off.
fn module_items(root: &Root, v: &mut Vec<Item>) {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in MOD_DIRS {
        for n in root.list(dir).into_iter().filter(|n| n.ends_with(".conf")) {
            by_name.entry(n.clone()).or_insert_with(|| format!("{dir}/{n}"));
        }
    }
    for (n, p) in by_name {
        // the file a /dev/null link in /etc hides, to show what it turned off
        let vendor = || MOD_DIRS[1..].iter().map(|d| format!("{d}/{n}")).find(|f| root.exists(f));
        if is_link_to_null(root, &p) {
            let mods = vendor().map(|f| parse_modules(&root.read_string(&f).unwrap_or_default()).into_iter().map(|(m, _)| m).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            let mut it = Item::new(format!("modfile:{n}"), ItemKind::ModuleFile, format!("{n}: {mods}"), false);
            it.state = "off (/dev/null override)".into();
            it.when = "boot".into();
            it.detail = format!("{p} -> /dev/null");
            it.path = p;
            v.push(it);
            continue;
        }
        let real = resolve(root, &p);
        let mods = parse_modules(&root.read_string(&real).unwrap_or_default());
        if mods.is_empty() {
            continue;
        }
        // a file in /etc is the administrator's: each module line can be switched
        if p.starts_with("/etc/") {
            for (m, on) in mods {
                let mut it = Item::new(format!("module:{real}:{m}"), ItemKind::Module, m.clone(), on);
                it.when = "boot".into();
                it.detail = if real == p { p.clone() } else { format!("{p} -> {real}") };
                it.path = real.clone();
                if !on {
                    it.state = "off (by ctrlpanel)".into();
                }
                // a link from /etc to a file elsewhere: that file belongs to a package, so it isn't edited
                if !real.starts_with("/etc/") {
                    it = it.locked(format!("{p} links to {real}, outside /etc; ctrlpanel won't edit it"));
                }
                v.push(it);
            }
        } else {
            // a vendor file: switched off as a whole by a /dev/null link of its name in /etc
            let names: Vec<String> = mods.iter().map(|(m, _)| m.clone()).collect();
            let mut it = Item::new(format!("modfile:{n}"), ItemKind::ModuleFile, format!("{n}: {}", names.join(", ")), true);
            it.when = "boot".into();
            it.detail = format!("vendor file {p}; turning it off links /etc/modules-load.d/{n} to /dev/null");
            it.path = p;
            v.push(it);
        }
    }
}

/// Lingering for each human account: logind starts a lingering user's service manager at boot
/// and keeps it after logout (loginctl(1), enable-linger), which shows as a file in
/// /var/lib/systemd/linger.
fn linger_items(root: &Root, v: &mut Vec<Item>) {
    let masked = logind_masked(root);
    for (user, ..) in humans(root) {
        let on = root.exists(&format!("/var/lib/systemd/linger/{user}"));
        let mut it = Item::new(format!("linger:{user}"), ItemKind::Linger, format!("{user}'s user services"), on && !masked);
        it.state = match (on, masked) {
            (_, true) => "off (logind masked)".into(),
            (true, _) => "on (start at boot)".into(),
            _ => "off (login only)".into(),
        };
        it.when = "boot".into();
        it.scope = format!("user {user}");
        it.detail = "the account's systemd --user services run without a login session".into();
        if masked {
            it.note = LOGIND_MASKED.into();
        }
        v.push(it);
    }
}

/// Why lingering can't be switched while logind is masked.
const LOGIND_MASKED: &str = "systemd-logind is masked here (container images often mask it): nothing starts user services at boot, and loginctl can't change lingering until it is unmasked";

/// systemd-logind is masked (a /dev/null link in /etc or /run): loginctl can't reach it, and
/// lingering does nothing, since logind is what starts a lingering user's manager.
fn logind_masked(root: &Root) -> bool {
    ["/etc/systemd/system/systemd-logind.service", "/run/systemd/system/systemd-logind.service"].iter().any(|p| is_link_to_null(root, p))
}

/// User units enabled for everyone (/etc/systemd/user, `systemctl --global enable`) and by each
/// user (~/.config/systemd/user).
fn user_unit_items(root: &Root, v: &mut Vec<Item>) {
    for (target, unit) in wants_entries(root, "/etc/systemd/user") {
        let mut it = Item::new(format!("global-unit:{unit}"), ItemKind::GlobalUnit, unit.clone(), true);
        it.state = "on for every user".into();
        it.when = format!("login ({target})");
        it.scope = "all users".into();
        it.detail = format!("/etc/systemd/user/{target}.wants/{unit}");
        it.path = it.detail.clone();
        v.push(it);
    }
    for (user, _, home) in humans(root) {
        let dir = format!("{home}/.config/systemd/user");
        for (target, unit) in wants_entries(root, &dir) {
            let mut it = Item::new(format!("user-unit:{user}:{unit}"), ItemKind::UserUnit, unit.clone(), true);
            it.when = format!("login ({target})");
            it.scope = format!("user {user}");
            it.detail = format!("{dir}/{target}.wants/{unit}");
            it.path = it.detail.clone();
            // a user's own units are theirs: changed with their own `systemctl --user`, not by root
            // writing into the home
            v.push(it.locked(format!("change it as {user}: systemctl --user disable {unit}")));
        }
    }
}

/// One entry of a crontab.
#[derive(Clone, Debug, PartialEq)]
pub struct CronLine {
    /// 1-based line number, for display (the hash, not the number, identifies the line).
    pub line_no: usize,
    /// The five time fields, or the @keyword.
    pub schedule: String,
    /// Who it runs as: the user field of a system crontab, else the crontab's owner (a user
    /// crontab is named after its user).
    pub user: String,
    /// The command, with its own spacing.
    pub command: String,
    /// false for a line ctrlpanel switched off (it starts with MARK).
    pub enabled: bool,
    /// `short_hash` of the line's text without the prefix: its id across toggles and edits
    /// elsewhere in the file.
    pub hash: String,
}

/// Split off `n` whitespace-separated fields; the rest keeps its own spacing.
fn split_fields(s: &str, n: usize) -> Option<(Vec<&str>, &str)> {
    let mut rest = s.trim_start();
    let mut f = Vec::with_capacity(n);
    for _ in 0..n {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            return None;
        }
        f.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    Some((f, rest.trim_end()))
}

/// Entries of a crontab. System crontabs (/etc/crontab, /etc/cron.d) have a user field.
pub fn parse_crontab(text: &str, system: bool, owner: &str) -> Vec<CronLine> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let (enabled, body) = match line.strip_prefix(MARK) {
            Some(rest) => (false, rest),
            None => (true, line),
        };
        let t = body.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // NAME=value lines set the environment (crontab(5)); a schedule starts with a digit, * or @
        let first = t.split_whitespace().next().unwrap_or("");
        if first.contains('=') && !first.starts_with('@') && !first.starts_with(|c: char| c.is_ascii_digit() || c == '*') {
            continue; // environment assignment
        }
        // @reboot, @daily and the rest stand for all five time fields
        let nsched = if first.starts_with('@') { 1 } else { 5 };
        // a system crontab has a user field after the schedule (crontab(5)); the rest of the line
        // is the command, spacing kept
        let Some((fields, rest)) = split_fields(t, nsched + usize::from(system)) else { continue };
        if rest.is_empty() {
            continue;
        }
        let user = if system { fields[nsched].to_string() } else { owner.to_string() };
        out.push(CronLine { line_no: i + 1, schedule: fields[..nsched].join(" "), user, command: rest.to_string(), enabled, hash: short_hash(t) });
    }
    out
}

/// The @keywords in words (crontab(5): @midnight is @daily, @annually is @yearly); five time
/// fields as written.
pub fn describe_schedule(s: &str) -> String {
    match s {
        "@reboot" => "at boot".into(),
        "@hourly" => "hourly".into(),
        "@daily" | "@midnight" => "daily".into(),
        "@weekly" => "weekly".into(),
        "@monthly" => "monthly".into(),
        "@yearly" | "@annually" => "yearly".into(),
        other => other.to_string(),
    }
}

/// Every crontab, with whether it has a user field and its default user: /etc/crontab and
/// /etc/cron.d (system format), and the users' crontabs in the spool.
fn cron_files(root: &Root) -> Vec<(String, bool, String)> {
    let mut files = vec![("/etc/crontab".to_string(), true, "root".to_string())];
    // hidden files and editor backups (~) aren't crontabs
    for n in root.list("/etc/cron.d").into_iter().filter(|n| !n.starts_with('.') && !n.ends_with('~')) {
        files.push((format!("/etc/cron.d/{n}"), true, "root".into()));
    }
    // user crontabs, named after their users: Debian keeps them in crontabs/, cronie (RHEL, Arch)
    // in /var/spool/cron itself; the directory test skips Debian's crontabs/ in its parent
    for dir in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
        for n in root.list(dir) {
            let p = format!("{dir}/{n}");
            if root.stat(&p).is_some_and(|m| !m.is_dir) && !n.starts_with('.') {
                files.push((p, false, n));
            }
        }
    }
    files
}

/// One item per crontab entry, its id made from the hash of its line so it survives other
/// edits to the file.
fn cron_items(root: &Root, family: Family, v: &mut Vec<Item>) {
    for (path, system, owner) in cron_files(root) {
        let Some(text) = root.read_string(&path) else { continue };
        let link = is_symlink(root, &path);
        // Debian's cron skips /etc/cron.d files with a dot in their name (cron(8), unless -l)
        let dotted = family == Family::Debian && path.starts_with("/etc/cron.d/") && path.rsplit('/').next().is_some_and(|n| n.contains('.'));
        for c in parse_crontab(&text, system, &owner) {
            let mut it = Item::new(format!("cron:{path}:{}", c.hash), ItemKind::Cron, c.command.clone(), c.enabled);
            if !c.enabled {
                it.state = "off (by ctrlpanel)".into();
            }
            it.when = describe_schedule(&c.schedule);
            it.scope = format!("user {}", sanitize(&c.user));
            it.detail = format!("{path}:{}", c.line_no);
            it.path = path.clone();
            if c.command.contains("run-parts") {
                it.note = "this line runs every script in a cron.* folder".into();
            }
            if dotted {
                it.note = "Debian's cron skips /etc/cron.d files whose names contain a dot (unless it runs with -l), so this line doesn't run".into();
            }
            if link {
                it = it.locked("the crontab is a symbolic link; ctrlpanel won't write through it");
            }
            v.push(it);
        }
    }
}

/// Toggle one crontab line (matched by the hash of its text) with the ctrlpanel prefix.
pub fn toggle_cron_line(text: &str, hash: &str, enable: bool) -> Result<String, String> {
    let matches = |body: &str| !body.trim().is_empty() && short_hash(body.trim()) == hash;
    if let Some(out) = toggle_marked(text, enable, matches) {
        return Ok(out);
    }
    // found, but already in the wanted state
    if toggle_marked(text, !enable, matches).is_some() {
        return Err(format!("already {}", if enable { "on" } else { "off" }));
    }
    Err("that line isn't there any more (the file changed); refresh and try again".into())
}

/// Add (off) or remove (on) the ctrlpanel prefix on the first line whose unprefixed text
/// matches and isn't in the wanted state yet. Every other byte of the file is kept.
pub(crate) fn toggle_marked(text: &str, enable: bool, matches: impl Fn(&str) -> bool) -> Option<String> {
    let mut v = split_lines(text);
    for (body, _) in v.iter_mut() {
        let (on, rest) = match body.strip_prefix(MARK) {
            Some(r) => (false, r.to_string()),
            None => (true, body.clone()),
        };
        if on != enable && matches(&rest) {
            *body = if enable { rest } else { format!("{MARK}{rest}") };
            return Some(join_lines(&v));
        }
    }
    None
}

/// The scripts in /etc/cron.hourly, daily, weekly and monthly: run-parts runs the executable
/// ones, so the switch is the x bit.
fn periodic_items(root: &Root, family: Family, v: &mut Vec<Item>) {
    for period in ["hourly", "daily", "weekly", "monthly"] {
        let dir = format!("/etc/cron.{period}");
        for n in root.list(&dir).into_iter().filter(|n| !n.starts_with('.') && !n.starts_with("README") && !n.ends_with('~')) {
            let p = format!("{dir}/{n}");
            let Some(m) = root.stat(&p) else { continue };
            if m.is_dir {
                continue;
            }
            let exec = m.mode & 0o111 != 0;
            let mut it = Item::new(format!("periodic:{p}"), ItemKind::Periodic, n.clone(), exec);
            it.state = if exec { "on".into() } else { "off (not executable)".into() };
            it.when = period.into();
            it.detail = p.clone();
            it.path = p.clone();
            // Debian's run-parts runs only names of letters, digits, _ and - (run-parts(8))
            if family == Family::Debian && n.contains('.') {
                it.note = "Debian's run-parts skips names with a dot, so this never runs".into();
            }
            if is_symlink(root, &p) {
                it = it.locked(format!("a symbolic link to {}; ctrlpanel won't change the file it points to", resolve(root, &p)));
            }
            v.push(it);
        }
    }
}

/// Plan to switch an item on or off.
pub fn toggle_plan(root: &Root, it: &Item, enable: bool) -> Result<Plan, String> {
    if !it.changeable {
        return Err(if it.note.is_empty() { "ctrlpanel can't change this item".into() } else { it.note.clone() });
    }
    if it.enabled == enable {
        return Err(format!("already {}", if enable { "on" } else { "off" }));
    }
    if it.kind == ItemKind::RcLocal {
        return rc_local_plan(root, enable);
    }
    let title = format!("{} {}: {}", if enable { "Turn on" } else { "Turn off" }, it.kind.label(), ellipsize(&it.name, 60));
    let mut plan = Plan::new(title, "startup");
    match it.kind {
        ItemKind::Desktop => {
            let text = root.read_string(&it.path).ok_or("can't read the file")?;
            let mode = root.stat(&it.path).map_or(0o644, |m| m.mode);
            plan.steps.push(Step::Write { path: it.path.clone(), content: set_desktop_enabled(&text, enable)?, mode });
            if it.scope == "all users" {
                let file = it.path.rsplit('/').next().unwrap_or("");
                plan.notes.push(format!("applies to every user; a package upgrade may ask about the change or put the file back. For one user only, copy it to ~/.config/autostart/{file} and turn that copy off"));
            }
            plan.notes.push("takes effect at the next desktop login".into());
        }
        ItemKind::Module => {
            let name = it.id.rsplit(':').next().unwrap_or("");
            let text = root.read_string(&it.path).ok_or("can't read the file")?;
            let mode = root.stat(&it.path).map_or(0o644, |m| m.mode);
            // the first line naming this module (not a comment) gets or loses the prefix
            let content = toggle_marked(&text, enable, |body| {
                let t = body.trim_start();
                !t.starts_with('#') && !t.starts_with(';') && t.split_whitespace().next() == Some(name)
            })
            .ok_or("that line isn't there any more; refresh and try again")?;
            plan.steps.push(Step::Write { path: it.path.clone(), content, mode });
            plan.notes.push(format!("takes effect at the next boot{}", if enable { "" } else { "; a loaded module stays loaded until it is unloaded or the machine reboots" }));
        }
        ItemKind::ModuleFile => {
            let name = it.id.strip_prefix("modfile:").unwrap_or("");
            let link = format!("/etc/modules-load.d/{name}");
            // on removes the /dev/null link, off creates it (modules-load.d(5))
            if enable {
                plan.steps.push(Step::Unlink { path: link });
            } else {
                plan.steps.push(Step::Symlink { path: link, target: "/dev/null".into() });
                plan.notes.push("this turns off every module listed in that file".into());
            }
            plan.notes.push("takes effect at the next boot".into());
        }
        ItemKind::Linger => {
            let user = it.id.strip_prefix("linger:").unwrap_or("");
            // the name comes from the item's id; a leading - would read as an option
            if user.is_empty() || user.starts_with('-') {
                return Err("unexpected user name".into());
            }
            if logind_masked(root) {
                return Err(LOGIND_MASKED.into());
            }
            let (a, b) = if enable { ("enable-linger", "disable-linger") } else { ("disable-linger", "enable-linger") };
            plan.steps.push(Step::run_undo(&["loginctl", a, user], &["loginctl", b, user]));
            if !enable {
                plan.notes.push(format!("{user}'s services stop when they have no login session"));
            }
        }
        ItemKind::GlobalUnit => {
            let unit = it.id.strip_prefix("global-unit:").unwrap_or("");
            if !valid_unit(unit) {
                return Err("unexpected unit name".into());
            }
            let (a, b) = if enable { ("enable", "disable") } else { ("disable", "enable") };
            plan.steps.push(Step::run_undo(&["systemctl", "--global", a, unit], &["systemctl", "--global", b, unit]));
            plan.notes.push("applies to every user from their next login".into());
        }
        ItemKind::UserUnit | ItemKind::RcLocal | ItemKind::SysvScript => return Err(it.note.clone()),
        ItemKind::Cron => {
            let hash = it.id.rsplit(':').next().unwrap_or("");
            let text = root.read_string(&it.path).ok_or("can't read the crontab")?;
            let m = root.stat(&it.path).ok_or("crontab not found")?;
            // cron rereads a crontab whose time changed, checking every minute; for the spool it
            // watches the directory's time (cron(8)), which the engine's write and rename also changes
            plan.steps.push(Step::Write { path: it.path.clone(), content: toggle_cron_line(&text, hash, enable)?, mode: m.mode });
            plan.notes.push("cron notices the change within a minute; the file keeps its owner and mode".into());
            if !it.note.is_empty() {
                plan.notes.push(it.note.clone());
            }
        }
        ItemKind::Periodic => {
            let m = root.stat(&it.path).ok_or("file not found")?;
            plan.steps.push(Step::Chmod { path: it.path.clone(), mode: if enable { m.mode | 0o111 } else { m.mode & !0o111 } });
            plan.notes.push("run-parts skips scripts that aren't executable".into());
        }
        // the kinds hooks.rs lists are switched there
        _ => {
            if !super::hooks::hook_plan(root, it, enable, &mut plan)? {
                return Err("ctrlpanel can't change this item".into());
            }
        }
    }
    Ok(plan)
}

/// Parsing and plans for these items, against temporary roots.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::*;

    /// Crontab lines: environment lines skipped, the user field, @keywords, a toggle that keeps
    /// the id and comes back byte for byte, and the errors for a repeat and a stale hash.
    #[test]
    fn crontab_parsing_and_toggling() {
        let sys = "SHELL=/bin/sh\nPATH=/usr/bin\n# m h dom mon dow user command\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n@reboot root /usr/local/bin/warmup --fast\n";
        let c = parse_crontab(sys, true, "root");
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].schedule.as_str(), c[0].user.as_str(), c[0].command.as_str()), ("17 * * * *", "root", "cd / && run-parts --report /etc/cron.hourly"));
        assert_eq!((c[1].schedule.as_str(), c[1].command.as_str()), ("@reboot", "/usr/local/bin/warmup --fast"));
        let off = toggle_cron_line(sys, &c[1].hash, false).unwrap();
        assert!(off.contains("#ctrlpanel-off# @reboot root /usr/local/bin/warmup --fast"));
        let again = parse_crontab(&off, true, "root");
        assert!(!again[1].enabled && again[1].hash == c[1].hash, "the id survives the toggle");
        assert_eq!(toggle_cron_line(&off, &c[1].hash, true).unwrap(), sys);
        assert!(toggle_cron_line(&off, &c[1].hash, false).unwrap_err().contains("already"));
        assert!(toggle_cron_line(sys, "deadbeef", false).unwrap_err().contains("isn't there"));
        let user = parse_crontab("MAILTO=me\n*/5 * * * * /home/alice/bin/sync  --quiet\n", false, "alice");
        assert_eq!((user[0].user.as_str(), user[0].command.as_str()), ("alice", "/home/alice/bin/sync  --quiet"));
    }

    /// What the command line prints of an item holds no escape sequence, wherever it came from: a file
    /// name in a home, a crontab.
    #[test]
    fn printed_items_are_plain_text() {
        let evil = "a\u{1b}]0;PWNED\u{7}\u{1b}[2Jb";
        let mut it = Item::new(format!("desktop:/home/bob/.config/autostart/{evil}.desktop"), ItemKind::Desktop, evil, false);
        (it.when, it.scope, it.state, it.note) = (evil.into(), evil.into(), evil.into(), evil.into());
        let lines = it.lines();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|l| !l.contains(char::is_control)), "{lines:?}");
        assert!(lines[1].starts_with("id desktop:/home/bob/.config/autostart/a") && lines[2].contains("PWNED"));
        let on = Item::new("rc-local".into(), ItemKind::RcLocal, "/etc/rc.local", true);
        assert_eq!(on.lines().len(), 2, "no note, no line for it");
    }

    /// Desktop entries: GNOME's switch, Hidden=true right after the header, other sections left
    /// alone, and back on.
    #[test]
    fn desktop_entries() {
        let t = "[Desktop Entry]\nType=Application\nName=Chat\nExec=chat --minimized\nX-GNOME-Autostart-enabled=false\n[Desktop Action New]\nName=New\nHidden=false\n";
        let d = parse_desktop(t).unwrap();
        assert!(d.gnome_off && !d.hidden && d.exec == "chat --minimized");
        let off = set_desktop_enabled(t, false).unwrap();
        assert!(off.starts_with("[Desktop Entry]\nHidden=true\n"));
        assert!(off.contains("[Desktop Action New]\nName=New\nHidden=false"), "other sections untouched");
        let d = parse_desktop(&set_desktop_enabled(&off, true).unwrap()).unwrap();
        assert!(!d.hidden && !d.gnome_off);
        assert!(set_desktop_enabled("Name=x\n", false).is_err());
    }

    /// The lists on a test tree (autostart overrides, a linked autostart folder locked, rc.local,
    /// modules through Debian's /etc/modules link, linger, global user units, cron, a dotted
    /// periodic script) and the plans for some of them.
    #[test]
    fn items_and_their_plans() {
        let root = tree(
            "items",
            &[
                ("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"),
                ("/etc/xdg/autostart/chat.desktop", "[Desktop Entry]\nName=Chat\nExec=chat\n"),
                ("/home/alice/.config/autostart/chat.desktop", "[Desktop Entry]\nName=Chat\nExec=chat\nHidden=true\n"),
                ("/etc/rc.local", "#!/bin/sh\n/usr/local/bin/fan-curve\nexit 0\n"),
                ("/usr/lib/systemd/system-generators/systemd-rc-local-generator", ""),
                ("/etc/modules", "# /etc/modules\nloop\nbr_netfilter\nloop\n"),
                ("/usr/lib/modules-load.d/vendor.conf", "vhost_net\n"),
                ("/etc/crontab", "@reboot root /bin/true\n"),
                ("/var/spool/cron/crontabs/alice", "@reboot /home/alice/up.sh\n"),
                ("/etc/cron.daily/logrotate", "#!/bin/sh\n"),
                ("/etc/cron.daily/backup.sh", "#!/bin/sh\n"),
                ("/etc/systemd/user/default.target.wants/.keep", ""),
                ("/etc/systemd/user/default.target.wants/pipewire.service", ""),
                ("/srv/elsewhere/evil.desktop", "[Desktop Entry]\nName=Evil\nExec=x\n"),
            ],
        );
        fs::create_dir_all(root.p("/etc/modules-load.d")).unwrap();
        std::os::unix::fs::symlink("../modules", root.p("/etc/modules-load.d/modules.conf")).unwrap();
        // bob's autostart folder is a link to somewhere else: listed, but locked
        fs::create_dir_all(root.p("/home/bob/.config")).unwrap();
        std::os::unix::fs::symlink(root.p("/srv/elsewhere"), root.p("/home/bob/.config/autostart")).unwrap();
        root.chmod("/etc/cron.daily/logrotate", 0o755).unwrap();
        let auto = autostart_items(&root, Family::Debian);
        let ids: Vec<&str> = auto.iter().map(|i| i.id.as_str()).collect();
        assert!(ids.contains(&"desktop:/etc/xdg/autostart/chat.desktop"));
        let user_chat = auto.iter().find(|i| i.id == "desktop:/home/alice/.config/autostart/chat.desktop").unwrap();
        assert!(!user_chat.enabled && user_chat.note.contains("overrides") && user_chat.changeable);
        let evil = auto.iter().find(|i| i.id == "desktop:/home/bob/.config/autostart/evil.desktop").unwrap();
        assert!(!evil.changeable && toggle_plan(&root, evil, false).unwrap_err().contains("symbolic link"));
        let rc = auto.iter().find(|i| i.id == "rc-local").unwrap();
        assert!(!rc.enabled && rc.detail == "/usr/local/bin/fan-curve" && rc.state.contains("not executable"));
        assert!(ids.contains(&"module:/etc/modules:br_netfilter"), "modules.conf symlink resolved to /etc/modules: {ids:?}");
        assert_eq!(ids.iter().filter(|i| **i == "module:/etc/modules:loop").count(), 1, "duplicates listed once");
        assert!(ids.contains(&"modfile:vendor.conf"));
        assert!(ids.contains(&"linger:alice"));
        assert!(ids.contains(&"global-unit:pipewire.service") && !ids.iter().any(|i| i.contains(".keep")));
        let sched = scheduled_items(&root, Family::Debian);
        assert!(sched.iter().any(|i| i.scope == "user alice" && i.when == "at boot"));
        let dotted = sched.iter().find(|i| i.id == "periodic:/etc/cron.daily/backup.sh").unwrap();
        assert!(!dotted.enabled && dotted.note.contains("dot"));

        // rc.local with the generator: chmod only
        let p = toggle_plan(&root, rc, true).unwrap();
        assert_eq!(p.steps, vec![Step::Chmod { path: "/etc/rc.local".into(), mode: 0o755 }]);
        assert_eq!(p.after, vec![vec!["systemctl".to_string(), "daemon-reload".to_string()]]);
        // modules: the first matching line gets the prefix
        let m = auto.iter().find(|i| i.id == "module:/etc/modules:loop").unwrap();
        let p = toggle_plan(&root, m, false).unwrap();
        let Step::Write { path, content, .. } = &p.steps[0] else { panic!() };
        assert_eq!((path.as_str(), content.as_str()), ("/etc/modules", "# /etc/modules\n#ctrlpanel-off# loop\nbr_netfilter\nloop\n"));
        let vf = auto.iter().find(|i| i.id == "modfile:vendor.conf").unwrap();
        assert_eq!(toggle_plan(&root, vf, false).unwrap().steps, vec![Step::Symlink { path: "/etc/modules-load.d/vendor.conf".into(), target: "/dev/null".into() }]);
        let sys_chat = auto.iter().find(|i| i.id == "desktop:/etc/xdg/autostart/chat.desktop").unwrap();
        let p = toggle_plan(&root, sys_chat, false).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if content.contains("Hidden=true")));
        assert!(toggle_plan(&root, sys_chat, true).unwrap_err().contains("already"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// rc.local without systemd's generator: the replacement unit is written and enabled, turning
    /// it off disables the unit, and on RHEL the chmod goes to /etc/rc.d/rc.local.
    #[test]
    fn rc_local_without_the_generator() {
        // systemd 260+: no generator, so turning rc.local on writes and enables a unit
        let root = tree("rc260", &[("/etc/rc.local", "#!/bin/sh\ntouch /run/x\n")]);
        root.chmod("/etc/rc.local", 0o755).unwrap();
        let rc = rc_local(&root).unwrap();
        assert!(rc.exec && !rc.generator && !rc.runs());
        let it = autostart_items(&root, Family::Debian).into_iter().find(|i| i.id == "rc-local").unwrap();
        assert!(!it.enabled && it.state == "off (systemd 260+)" && it.note.contains("260"));
        let p = toggle_plan(&root, &it, true).unwrap();
        assert_eq!(p.steps[0], Step::Write { path: RC_UNIT.into(), content: rc_unit_text("/etc/rc.local"), mode: 0o644 });
        assert_eq!(p.steps[1], Step::run_undo(&["systemctl", "enable", "rc-local.service"], &["systemctl", "disable", "rc-local.service"]));
        assert_eq!(p.steps.len(), 2, "already executable: no chmod");
        // once enabled, turning it off disables the unit and leaves the mode alone
        root.write_atomic(RC_UNIT, rc_unit_text("/etc/rc.local").as_bytes(), 0o644, None).unwrap();
        fs::create_dir_all(root.p("/etc/systemd/system/multi-user.target.wants")).unwrap();
        std::os::unix::fs::symlink(RC_UNIT, root.p("/etc/systemd/system/multi-user.target.wants/rc-local.service")).unwrap();
        let it = autostart_items(&root, Family::Debian).into_iter().find(|i| i.id == "rc-local").unwrap();
        assert!(it.enabled && it.state.contains("rc-local.service"));
        assert_eq!(toggle_plan(&root, &it, false).unwrap().steps, vec![Step::run_undo(&["systemctl", "disable", "rc-local.service"], &["systemctl", "enable", "rc-local.service"])]);
        // RHEL keeps the real file in /etc/rc.d: chmod goes to the link target
        let rhel = tree("rcrhel", &[("/etc/rc.d/rc.local", "#!/bin/bash\ntouch /var/lock/subsys/local\n"), ("/usr/lib/systemd/system-generators/systemd-rc-local-generator", "")]);
        std::os::unix::fs::symlink("rc.d/rc.local", rhel.p("/etc/rc.local")).unwrap();
        let it = autostart_items(&rhel, Family::Rhel).into_iter().find(|i| i.id == "rc-local").unwrap();
        assert_eq!(toggle_plan(&rhel, &it, true).unwrap().steps, vec![Step::Chmod { path: "/etc/rc.d/rc.local".into(), mode: 0o755 }]);
        let _ = fs::remove_dir_all(&root.0);
        let _ = fs::remove_dir_all(&rhel.0);
    }

    /// Fedora and RHEL build systemd to run /etc/rc.d/rc.local: the item follows the path in
    /// rc-local.service, and a lone /etc/rc.local there is reported as never running.
    #[test]
    fn rc_local_follows_the_unit_path() {
        let unit = ("/usr/lib/systemd/system/rc-local.service", "[Unit]\nConditionFileIsExecutable=/etc/rc.d/rc.local\n[Service]\nExecStart=/etc/rc.d/rc.local start\n");
        let generator = ("/usr/lib/systemd/system-generators/systemd-rc-local-generator", "");
        // Fedora with a hand-made /etc/rc.local: executable, but systemd never looks at it
        let fed = tree("rcfed", &[unit, generator, ("/etc/rc.local", "#!/bin/sh\ntouch /run/x\n")]);
        fed.chmod("/etc/rc.local", 0o755).unwrap();
        assert_eq!(rc_script(&fed), "/etc/rc.d/rc.local");
        let rc = rc_local(&fed).unwrap();
        assert!(rc.stray && rc.exec && !rc.runs() && rc.path == "/etc/rc.local");
        let it = autostart_items(&fed, Family::Rhel).into_iter().find(|i| i.id == "rc-local").unwrap();
        assert!(!it.enabled && it.state == "off (systemd runs /etc/rc.d/rc.local)" && it.note.contains("move the script"));
        assert!(toggle_plan(&fed, &it, true).unwrap_err().contains("/etc/rc.d/rc.local"));
        assert!(toggle_plan(&fed, &it, false).unwrap_err().contains("already"));
        // the script where systemd looks: shown and switched there
        fed.write_atomic("/etc/rc.d/rc.local", b"#!/bin/sh\ntouch /run/y\n", 0o644, None).unwrap();
        let it = autostart_items(&fed, Family::Rhel).into_iter().find(|i| i.id == "rc-local").unwrap();
        assert!(it.path == "/etc/rc.d/rc.local" && it.detail == "touch /run/y" && it.state == "off (not executable)");
        assert_eq!(toggle_plan(&fed, &it, true).unwrap().steps, vec![Step::Chmod { path: "/etc/rc.d/rc.local".into(), mode: 0o755 }]);
        // RHEL: /etc/rc.local is a link to the script, so nothing is stray
        let alma = tree("rcalma", &[unit, generator, ("/etc/rc.d/rc.local", "#!/bin/bash\ntouch /var/lock/subsys/local\n")]);
        std::os::unix::fs::symlink("rc.d/rc.local", alma.p("/etc/rc.local")).unwrap();
        let rc = rc_local(&alma).unwrap();
        assert!(!rc.stray && rc.path == "/etc/rc.d/rc.local" && rc.real == "/etc/rc.d/rc.local");
        // without the unit and the generator (systemd 260+), a lone /etc/rc.d/rc.local gets a
        // replacement unit that runs that path
        let new = tree("rc260rhel", &[("/etc/rc.d/rc.local", "#!/bin/sh\n")]);
        new.chmod("/etc/rc.d/rc.local", 0o755).unwrap();
        let it = autostart_items(&new, Family::Rhel).into_iter().find(|i| i.id == "rc-local").unwrap();
        let p = toggle_plan(&new, &it, true).unwrap();
        assert!(matches!(&p.steps[0], Step::Write { content, .. } if content.contains("ConditionFileIsExecutable=/etc/rc.d/rc.local\n") && content.contains("ExecStart=/etc/rc.d/rc.local start\n")));
        for r in [fed, alma, new] {
            let _ = fs::remove_dir_all(&r.0);
        }
    }

    /// With systemd-logind masked (container images), lingering reads as off and can't be
    /// switched: loginctl couldn't reach logind, and nothing would start the user's manager.
    #[test]
    fn linger_with_logind_masked() {
        let root = tree("lingermask", &[("/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"), ("/var/lib/systemd/linger/alice", "")]);
        let it = autostart_items(&root, Family::Rhel).into_iter().find(|i| i.id == "linger:alice").unwrap();
        assert!(it.enabled && it.state == "on (start at boot)" && it.note.is_empty());
        assert_eq!(toggle_plan(&root, &it, false).unwrap().steps, vec![Step::run_undo(&["loginctl", "disable-linger", "alice"], &["loginctl", "enable-linger", "alice"])]);
        fs::create_dir_all(root.p("/etc/systemd/system")).unwrap();
        std::os::unix::fs::symlink("/dev/null", root.p("/etc/systemd/system/systemd-logind.service")).unwrap();
        let it = autostart_items(&root, Family::Rhel).into_iter().find(|i| i.id == "linger:alice").unwrap();
        assert!(!it.enabled && it.state == "off (logind masked)" && it.note.contains("unmasked"));
        assert!(toggle_plan(&root, &it, true).unwrap_err().contains("masked"));
        let _ = fs::remove_dir_all(&root.0);
    }

    /// `resolve` follows a relative link to its target and leaves a plain file alone.
    #[test]
    fn symlink_resolution() {
        let root = tree("resolve", &[("/etc/modules", "loop\n")]);
        fs::create_dir_all(root.p("/etc/modules-load.d")).unwrap();
        std::os::unix::fs::symlink("../modules", root.p("/etc/modules-load.d/modules.conf")).unwrap();
        assert_eq!(resolve(&root, "/etc/modules-load.d/modules.conf"), "/etc/modules");
        assert_eq!(resolve(&root, "/etc/modules"), "/etc/modules");
        let _ = fs::remove_dir_all(&root.0);
    }
}
