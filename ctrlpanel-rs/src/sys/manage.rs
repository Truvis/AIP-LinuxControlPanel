// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Changes to accounts, /etc/fstab, packages and firewall rules, each through the system's own
//! tool (useradd, gpasswd, mount, apt-get/dnf/pacman, ufw/firewall-cmd), as plans with undo.
//! Tools that rewrite /etc/passwd and friends themselves get a copy of those files first, and a
//! rollback takes the change to that one account back out of them ([`merge`]).

pub mod merge;

use std::collections::BTreeSet;

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::security::admins::{Takes, leaves_an_admin};

/// `&[&str]` to owned strings.
fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// A list typed as words separated by commas or spaces.
fn list(s: &str) -> Vec<String> {
    s.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

// ------------------------------------------------------------------------------- accounts

/// The files useradd, userdel, groupdel and friends rewrite, snapshotted before them.
const ACCOUNT_FILES: [&str; 6] = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/subuid", "/etc/subgid"];

/// A login or group name useradd accepts everywhere (the Debian default NAME_REGEX, which is
/// stricter than shadow-utils itself).
pub fn valid_name(n: &str) -> bool {
    let mut c = n.chars();
    n.len() <= 32 && c.next().is_some_and(|f| f.is_ascii_lowercase() || f == '_') && c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_' || x == '-')
}

/// Save those of `files` that exist before a tool changes `name`'s lines in them (a group's, with `group`),
/// so that a rollback puts those lines back as they were, whatever the tool wrote, and nobody else's
/// ([`merge`]).
fn snapshot(plan: &mut Plan, ctx: &Ctx, files: &[&str], name: &str, group: bool) {
    plan.steps.extend(files.iter().filter(|f| ctx.exists(f)).map(|f| Step::SnapshotLines { path: f.to_string(), name: name.into(), group }));
}

/// Whether `path` is an account file, so that one account can be told from the others in it.
pub fn has_lines(path: &str) -> bool {
    ACCOUNT_FILES.contains(&path)
}

/// Every group name in /etc/group.
fn group_names(ctx: &Ctx) -> BTreeSet<String> {
    ctx.file("/etc/group").unwrap_or_default().lines().filter_map(|l| l.split(':').next()).filter(|n| !n.is_empty()).map(str::to_string).collect()
}

/// A user's /etc/passwd fields.
fn user_line(ctx: &Ctx, name: &str) -> Option<Vec<String>> {
    ctx.file("/etc/passwd")?.lines().map(|l| l.split(':').map(str::to_string).collect::<Vec<_>>()).find(|f| f.len() >= 7 && f[0] == name)
}

/// The group that gives sudo rights here: sudo on Debian and Ubuntu, wheel elsewhere.
pub fn admin_group(ctx: &Ctx) -> String {
    let g = group_names(ctx);
    // Debian's sudo group if it exists; elsewhere wheel, unless only sudo exists.
    if ctx.family == Family::Debian && g.contains("sudo") || !g.contains("wheel") && g.contains("sudo") { "sudo".into() } else { "wheel".into() }
}

/// The login shells /etc/shells allows.
pub fn shells(ctx: &Ctx) -> Vec<String> {
    ctx.file("/etc/shells").unwrap_or_default().lines().map(str::trim).filter(|l| l.starts_with('/')).map(str::to_string).collect()
}

/// The supplementary groups of `user` from /etc/group.
pub fn groups_of(ctx: &Ctx, user: &str) -> Vec<String> {
    ctx.file("/etc/group")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4 && f[3].split(',').any(|m| m == user)).then(|| f[0].to_string())
        })
        .collect()
}

/// Undoes useradd ($1: the account): its home directory goes with it only while it is as useradd made it
/// (or empty). One with files made since stays, and the failure says so.
const UNDO_USERADD: &str = "h=$(getent passwd \"$1\" | cut -d: -f6); if diff -r /etc/skel \"$h\" >/dev/null 2>&1 || { [ -d \"$h\" ] && [ -z \"$(ls -A \"$h\")\" ]; }; then exec userdel --remove -- \"$1\"; fi; userdel -- \"$1\" || exit; [ ! -d \"$h\" ] || { echo \"$h stays: files were made in it since\" >&2; exit 1; }";

/// Plan useradd for a new account: a home directory, a shell from /etc/shells, a full name,
/// supplementary groups (plus the admin group with `admin`). No password is set; that is
/// passwd's job, so ctrlpanel never handles one.
pub fn add_user(ctx: &Ctx, name: &str, full: &str, shell: &str, groups: &str, admin: bool) -> Result<Plan, String> {
    if !valid_name(name) {
        return Err(format!("{name:?} isn't a valid user name: lower-case letters, digits, _ and -, starting with a letter or _"));
    }
    if user_line(ctx, name).is_some() {
        return Err(format!("{name} already exists"));
    }
    // A : would break the passwd line, and a , separates the comment field's subfields.
    if full.contains([':', ',', '\n']) {
        return Err("the full name can't contain : or ,".into());
    }
    let shell = if shell.is_empty() { "/bin/bash" } else { shell };
    if !shells(ctx).iter().any(|s| s == shell) {
        return Err(format!("{shell} isn't in /etc/shells"));
    }
    let known = group_names(ctx);
    let mut gs = list(groups);
    if admin {
        gs.push(admin_group(ctx));
    }
    gs.sort();
    gs.dedup();
    if let Some(g) = gs.iter().find(|g| !known.contains(*g)) {
        return Err(format!("there is no group {g}"));
    }
    let mut plan = Plan::new(format!("Add the user {name}"), "users");
    snapshot(&mut plan, ctx, &ACCOUNT_FILES, name, false);
    let mut argv = owned(&["useradd", "--create-home", "--shell", shell]);
    if !full.is_empty() {
        argv.extend(["--comment".into(), full.to_string()]);
    }
    if !gs.is_empty() {
        argv.extend(["--groups".into(), gs.join(",")]);
    }
    argv.extend(["--".into(), name.to_string()]);
    plan.steps.push(Step::Run { argv, undo: Some(owned(&["sh", "-c", UNDO_USERADD, "sh", name])) });
    plan.notes.push(format!("a rollback removes {name}, and the home directory while it holds only what useradd put there (/etc/skel); with files made since it stays"));
    plan.notes.push(format!("{name} has no password yet: set one with `passwd {name}`, or add an SSH key; until then password logins are refused"));
    if admin {
        let g = admin_group(ctx);
        plan.notes.push(admin_note(ctx, name, &g).unwrap_or_else(|| format!("{name} can run commands as root with sudo (group {g})")));
    }
    Ok(plan)
}

/// When membership in the admin group `g` wouldn't let `name` become root: sudo isn't
/// installed, or sudoers doesn't grant the group (Arch ships its %wheel line commented out).
/// None when it does, or when sudoers can't be read to tell.
fn admin_note(ctx: &Ctx, name: &str, g: &str) -> Option<String> {
    let grants = crate::security::root_grants(ctx);
    if !grants.known {
        return (!ctx.exists("/usr/bin/sudo") && !ctx.exists("/usr/sbin/sudo") && !ctx.exists("/usr/bin/doas")).then(|| format!("sudo isn't installed, so group {g} doesn't let {name} run commands as root yet: install sudo and make sure sudoers grants %{g}"));
    }
    (!grants.groups.contains(g)).then(|| {
        format!("sudoers doesn't grant group {g} here{}, so {name} can't run commands as root with sudo yet: run visudo and enable the %{g} line", if grants.commented { " (its %group line is commented out)" } else { "" })
    })
}

/// Lock or unlock an account's password (`usermod -L` puts a ! in front of the hash, -U takes it
/// off; usermod(8)), undone by the opposite. Locking root is refused: the Security section's fix
/// first checks that another admin can log in.
pub fn lock_plan(ctx: &Ctx, name: &str, lock: bool) -> Result<Plan, String> {
    if !valid_name(name) || !ctx.file("/etc/passwd").unwrap_or_default().lines().any(|l| l.split(':').next() == Some(name)) {
        return Err(format!("no account named {name}"));
    }
    if name == "root" && lock {
        return Err("lock root from the Security section instead (it checks that another admin can log in)".into());
    }
    // a lock on a locked account, or an unlock on an open one, changes nothing: its undo would
    if let Some(p) = ctx.file("/etc/shadow").unwrap_or_default().lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':')?.split(':').next().map(str::to_string)) {
        match (lock, p.strip_prefix('!')) {
            (true, Some(_)) => return Err(format!("the password of {name} is locked already")),
            (false, None) => return Err(format!("the password of {name} isn't locked")),
            (false, Some("" | "!" | "*")) => return Err(format!("{name} has no password to unlock: set one (passwd {name})")),
            _ => {}
        }
    }
    let warning = if lock { leaves_an_admin(ctx, Takes::Password(name))? } else { None };
    let (a, b) = if lock { ("-L", "-U") } else { ("-U", "-L") };
    let mut plan = Plan::new(format!("{} the password of {name}", if lock { "Lock" } else { "Unlock" }), "users").step(Step::run_undo(&["usermod", a, "--", name], &["usermod", b, "--", name]));
    plan.notes.extend(warning);
    if lock {
        plan.notes.push("locking blocks password logins only; SSH keys keep working (expire the account with chage -E0 to block those)".into());
    }
    Ok(plan)
}

/// Plan userdel for a regular account; root, system accounts and the user running this through
/// sudo are refused. The home directory stays, so a rollback (the snapshot) brings the account
/// back whole.
pub fn delete_user(ctx: &Ctx, name: &str) -> Result<Plan, String> {
    let f = user_line(ctx, name).ok_or_else(|| format!("no user {name}"))?;
    let uid: u32 = f[2].parse().unwrap_or(0);
    if uid == 0 {
        return Err("the root account (UID 0) can't be deleted here".into());
    }
    if uid < ctx.uid_min() {
        return Err(format!("{name} is a system account (UID {uid}): packages rely on it"));
    }
    if std::env::var("SUDO_USER").is_ok_and(|u| u == name) {
        return Err(format!("{name} is running this ctrlpanel through sudo"));
    }
    let warning = leaves_an_admin(ctx, Takes::Login(name))?;
    let mut plan = Plan::new(format!("Delete the user {name}"), "users");
    plan.notes.extend(warning);
    snapshot(&mut plan, ctx, &ACCOUNT_FILES, name, false);
    plan.steps.push(Step::run(&["userdel", "--", name]));
    plan.notes.push(format!("the home directory {} and the files {name} owns elsewhere stay; a rollback brings the account back with the same UID ({uid})", f[5]));
    Ok(plan)
}

/// Make the user's supplementary groups exactly `groups`: gpasswd adds and deletes the
/// differences, each with its inverse.
pub fn set_groups(ctx: &Ctx, name: &str, groups: &str) -> Result<Plan, String> {
    user_line(ctx, name).ok_or_else(|| format!("no user {name}"))?;
    let known = group_names(ctx);
    let want: BTreeSet<String> = list(groups).into_iter().collect();
    if let Some(g) = want.iter().find(|g| !known.contains(*g)) {
        return Err(format!("there is no group {g}"));
    }
    let have: BTreeSet<String> = groups_of(ctx, name).into_iter().collect();
    if want == have {
        return Err("nothing changes".into());
    }
    let warning = leaves_an_admin(ctx, Takes::Groups(name, &want.iter().cloned().collect::<Vec<_>>()))?;
    let mut plan = Plan::new(format!("Groups of {name}: {}", if want.is_empty() { "none".into() } else { want.iter().cloned().collect::<Vec<_>>().join(", ") }), "users");
    for g in want.difference(&have) {
        plan.steps.push(Step::run_undo(&["gpasswd", "--add", name, g], &["gpasswd", "--delete", name, g]));
    }
    for g in have.difference(&want) {
        plan.steps.push(Step::run_undo(&["gpasswd", "--delete", name, g], &["gpasswd", "--add", name, g]));
    }
    let admin = admin_group(ctx);
    if have.contains(&admin) && !want.contains(&admin) && std::env::var("SUDO_USER").is_ok_and(|u| u == name) {
        plan.notes.insert(0, format!("you are taking yourself out of {admin}: your next sudo will be refused (this session keeps root)"));
    }
    if let Some(w) = warning {
        plan.notes.insert(0, w);
    }
    if want.contains(&admin)
        && !have.contains(&admin)
        && let Some(n) = admin_note(ctx, name, &admin)
    {
        plan.notes.push(n);
    }
    plan.notes.push("group changes apply at the user's next login".into());
    Ok(plan)
}

/// Change the login shell: one from /etc/shells, or nologin or /bin/false to stop interactive
/// logins.
pub fn set_shell(ctx: &Ctx, name: &str, shell: &str) -> Result<Plan, String> {
    let f = user_line(ctx, name).ok_or_else(|| format!("no user {name}"))?;
    let ok = shells(ctx).iter().any(|s| s == shell) || shell.ends_with("/nologin") || shell == "/bin/false";
    if !ok || !shell.starts_with('/') {
        return Err(format!("{shell} isn't in /etc/shells (or a nologin shell)"));
    }
    if f[6] == shell {
        return Err("nothing changes".into());
    }
    let warning = if shell.ends_with("nologin") || shell.ends_with("false") { leaves_an_admin(ctx, Takes::Login(name))? } else { None };
    let mut plan = Plan::new(format!("Shell of {name}: {shell}"), "users");
    plan.notes.extend(warning);
    snapshot(&mut plan, ctx, &["/etc/passwd"], name, false);
    Ok(plan.step(Step::run(&["usermod", "--shell", shell, "--", name])))
}

/// Plan groupadd.
pub fn add_group(ctx: &Ctx, name: &str) -> Result<Plan, String> {
    if !valid_name(name) {
        return Err(format!("{name:?} isn't a valid group name"));
    }
    if group_names(ctx).contains(name) {
        return Err(format!("{name} already exists"));
    }
    Ok(Plan::new(format!("Add the group {name}"), "users").step(Step::run_undo(&["groupadd", "--", name], &["groupdel", "--", name])))
}

/// Plan groupdel for a regular group that is nobody's primary group (groupdel(8) refuses those
/// too).
pub fn delete_group(ctx: &Ctx, name: &str) -> Result<Plan, String> {
    let line = ctx.file("/etc/group").unwrap_or_default().lines().find(|l| l.split(':').next() == Some(name)).map(str::to_string).ok_or_else(|| format!("no group {name}"))?;
    let gid = line.split(':').nth(2).unwrap_or("");
    if gid.parse::<u32>().unwrap_or(0) < ctx.uid_min() {
        return Err(format!("{name} is a system group (GID {gid})"));
    }
    if let Some(u) = ctx.file("/etc/passwd").unwrap_or_default().lines().find(|l| l.split(':').nth(3) == Some(gid)) {
        return Err(format!("{name} is the primary group of {}", u.split(':').next().unwrap_or("")));
    }
    let warning = leaves_an_admin(ctx, Takes::Group(name))?;
    let mut plan = Plan::new(format!("Delete the group {name}"), "users");
    plan.notes.extend(warning);
    snapshot(&mut plan, ctx, &["/etc/group", "/etc/gshadow"], name, true);
    plan.steps.push(Step::run(&["groupdel", "--", name]));
    Ok(plan)
}

// ------------------------------------------------------------------------------- fstab

/// One /etc/fstab entry.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Entry {
    /// Its line in the file, counted from 0, so exactly that line can be removed.
    pub line: usize,
    /// The device: a path, UUID=, LABEL=, or host:/path.
    pub spec: String,
    /// The mount point ("none" for swap).
    pub target: String,
    /// The file system type.
    pub fstype: String,
    /// The mount options ("defaults" when the field is missing); as JSON without the password an SMB
    /// share's can hold.
    #[serde(serialize_with = "shown_options")]
    pub options: String,
    /// The dump field (0 when missing).
    pub dump: String,
    /// The fsck order: 1 for /, 2 for the others, 0 never (0 when missing).
    pub pass: String,
    /// Mounted now (for swap: active).
    pub mounted: bool,
}

/// Mount options for a list that is passed on: see [`crate::engine::hide_passwords`].
pub fn shown_options<S: serde::Serializer>(options: &str, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&crate::engine::hide_passwords(options))
}

/// fstab(5): six whitespace-separated fields, `\040` for a space, `#` comments.
pub fn fstab(text: &str, mounted: &BTreeSet<String>) -> Vec<Entry> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .filter_map(|(n, l)| {
            let f: Vec<String> = l.split_whitespace().map(|x| x.replace("\\040", " ")).collect();
            if f.len() < 3 {
                return None;
            }
            let target = f[1].clone();
            // Swap counts as mounted when its device or file is in /proc/swaps.
            Some(Entry { line: n, mounted: mounted.contains(&target) || f[2] == "swap" && mounted.contains(&f[0]), spec: f[0].clone(), fstype: f[2].clone(), options: f.get(3).cloned().unwrap_or_else(|| "defaults".into()), dump: f.get(4).cloned().unwrap_or_else(|| "0".into()), pass: f.get(5).cloned().unwrap_or_else(|| "0".into()), target })
        })
        .collect()
}

/// /etc/fstab as it is now, with what is mounted.
/// Mount a mounted local file system again in place: `mount -o remount DIR`. Given only the
/// directory, mount reads /etc/fstab and applies its options ("does not read the fstab file if
/// both device ... and dir are specified", mount(8)); with no entry there, the options it has
/// now stay. `options_now` are its options as mounted, `fstab` the file's entries.
pub fn remount_plan(target: &str, fstype: &str, options_now: &str, fstab: &[Entry]) -> Result<Plan, String> {
    if crate::sys::storage::is_network(fstype) {
        return Err(format!("{target} is a network share ({fstype}): Storage > Shares reconnects it (M)"));
    }
    if !target.starts_with('/') {
        return Err(format!("{} isn't a mount point", crate::util::sanitize(target)));
    }
    let entry = fstab.iter().find(|e| e.target == target);
    let mut p = Plan::new(format!("Remount {target}"), "storage")
        .step(Step::run(&["mount", "-o", "remount", target]))
        .step(Step::check(&["findmnt", "-n", "--mountpoint", target]));
    match entry {
        Some(e) => p.notes.push(format!("applies /etc/fstab's options again: {}", if e.options.is_empty() { "defaults" } else { e.options.as_str() })),
        None => p.notes.push("not in /etc/fstab: it keeps the options it has now".into()),
    }
    let ro_now = options_now.split(',').any(|o| o == "ro");
    let ro_wanted = entry.is_some_and(|e| e.options.split(',').any(|o| o == "ro"));
    if ro_now && entry.is_some() && !ro_wanted {
        p.notes.push("it is read-only now though /etc/fstab doesn't ask for that: ext4 and others make a file system read-only after an error (errors=remount-ro, ext4(5)). Read the kernel log (dmesg) and check it (fsck, unmounted) before making it writable again".into());
    }
    p.notes.push("nothing is changed to roll back: the same options are applied again".into());
    Ok(p)
}

pub fn fstab_now() -> Vec<Entry> {
    fstab_of(&crate::fsys::Root::default())
}

/// [`fstab_now`] of the system under `root`.
fn fstab_of(root: &crate::fsys::Root) -> Vec<Entry> {
    // What is mounted (/proc/self/mounts) and which swap areas are on (/proc/swaps).
    let mut m: BTreeSet<String> = root.read_string("/proc/self/mounts").unwrap_or_default().lines().filter_map(|l| l.split_whitespace().nth(1)).map(|t| t.replace("\\040", " ")).collect();
    let swaps: Vec<String> = root.read_string("/proc/swaps").unwrap_or_default().lines().skip(1).filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
    m.extend(swaps.iter().cloned());
    let text = root.read_string("/etc/fstab").unwrap_or_default();
    // /proc/swaps has the kernel's name (/dev/dm-1), fstab usually another (UUID=, /dev/mapper/vg-swap):
    // the same when they lead to one device
    let node = |spec: &str| std::fs::canonicalize(root.p(&device_link(spec))).ok();
    let on: Vec<_> = swaps.iter().filter_map(|s| node(s)).collect();
    for e in fstab(&text, &m).into_iter().filter(|e| e.fstype == "swap" && !e.mounted) {
        if node(&e.spec).is_some_and(|n| on.contains(&n)) {
            m.insert(e.spec);
        }
    }
    fstab(&text, &m)
}

/// The path of the device a first field of fstab names: udev's link for UUID=, LABEL=, PARTUUID= and
/// PARTLABEL= (fstab(5), the value quoted or not), a path as it is.
fn device_link(spec: &str) -> String {
    let (tag, value) = spec.split_once('=').unwrap_or((spec, ""));
    let value = value.trim_matches('"');
    match tag {
        "UUID" => format!("/dev/disk/by-uuid/{value}"),
        "LABEL" => format!("/dev/disk/by-label/{value}"),
        "PARTUUID" => format!("/dev/disk/by-partuuid/{value}"),
        "PARTLABEL" => format!("/dev/disk/by-partlabel/{value}"),
        _ => spec.to_string(),
    }
}

/// Mount points that hold the running system: never removed or unmounted from here.
const SYSTEM_MOUNTS: [&str; 9] = ["/", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/proc", "/sys", "/dev"];

/// `findmnt --verify` errors (parse errors count too), from its summary line
/// "N parse errors, M errors, K warnings".
fn fstab_errors(out: &str) -> Option<u32> {
    let l = out.lines().rev().find(|l| l.contains("parse error"))?;
    let mut parts = l.split(',').map(|p| p.split_whitespace().next().and_then(|n| n.parse::<u32>().ok()).unwrap_or(0));
    Some(parts.next()? + parts.next().unwrap_or(0))
}

/// Writes /etc/fstab, checked by `findmnt --verify` (it may not report more errors than the
/// file had before), and reloads systemd's mount units.
fn fstab_write(ctx: &Ctx, plan: &mut Plan, content: String) {
    plan.steps.push(Step::Write { path: "/etc/fstab".into(), content, mode: 0o644 });
    if ctx.have("findmnt") {
        // The error count now: the check fails only if the new file has more, so a file that already
        // had errors can still be edited. On failure it prints the [E] lines with their entries.
        // (the summary is on stderr: read from stdout alone, the count was always 0, and an entry
        // already broken, such as Amazon Linux's LABEL=/ in a container, blocked every change)
        let v = ctx.cmd(&["findmnt", "--verify"]);
        let base = fstab_errors(&format!("{}\n{}", v.out, v.err)).unwrap_or(0);
        // findmnt prints each entry's problems on stdout and the summary on stderr
        let script = format!(
            r#"n=$(findmnt --verify 2>&1 >/dev/null | awk -F', ' '/parse error/ {{ split($1, a, " "); split($2, b, " "); n = a[1] + b[1] }} END {{ print n + 0 }}'); [ "$n" -le {base} ] || {{ findmnt --verify 2>/dev/null | awk '/^[^ ]/ {{ t = $0 }} /\[E\]/ {{ sub(/^ *\[E\] */, ""); print t ": " $0 }}' >&2; exit 1; }}"#
        );
        plan.steps.push(Step::Check { argv: vec!["sh".into(), "-c".into(), script, "findmnt --verify finds no new error in /etc/fstab".into()] });
    }
    if ctx.have("systemctl") {
        plan.after.push(owned(&["systemctl", "daemon-reload"]));
    }
}

/// Add an entry (creating the mount point), and mount it now if asked. pass is 2 for local
/// file systems and 0 for swap, network file systems and tmpfs. Without nofail a failed mount
/// stops the boot, so that gets a warning.
pub fn fstab_add(ctx: &Ctx, spec: &str, target: &str, fstype: &str, options: &str, mount: bool) -> Result<Plan, String> {
    let options = if options.trim().is_empty() { "defaults" } else { options.trim() };
    if spec.is_empty() || fstype.is_empty() || spec.contains(char::is_whitespace) || fstype.contains(char::is_whitespace) || options.contains(char::is_whitespace) {
        return Err("give the device (or UUID=, LABEL=, host:/path), the mount point and the type, with no spaces in them".into());
    }
    let swap = fstype == "swap";
    let target = if swap { "none" } else { target.trim() };
    if !swap && (!target.starts_with('/') || target.contains("..")) {
        return Err("the mount point is an absolute path".into());
    }
    let text = ctx.file("/etc/fstab").unwrap_or_default();
    let entries = fstab(&text, &BTreeSet::new());
    if !swap && entries.iter().any(|e| e.target == target) {
        return Err(format!("/etc/fstab already has {target}"));
    }
    let pass = if swap || fstype.starts_with("nfs") || fstype == "cifs" || fstype == "tmpfs" { "0" } else { "2" };
    // fstab(5) writes a space inside a field as \040.
    let line = format!("{spec} {} {fstype} {options} 0 {pass}", target.replace(' ', "\\040"));
    let mut content = text.clone();
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&line);
    content.push('\n');
    let mut plan = Plan::new(format!("Add {} to /etc/fstab", if swap { spec } else { target }), "storage");
    if !swap && !ctx.exists(target) {
        plan.steps.push(Step::Mkdir { path: target.to_string(), mode: 0o755 });
    }
    fstab_write(ctx, &mut plan, content);
    if mount {
        plan.steps.push(if swap { Step::run_undo(&["swapon", spec], &["swapoff", spec]) } else { Step::run_undo(&["mount", "--target", target], &["umount", target]) });
    }
    if !options.split(',').any(|o| o == "nofail") && !swap && !fstype.starts_with("nfs") {
        plan.notes.push("without nofail, the machine stops in emergency mode at boot if this can't be mounted".into());
    }
    Ok(plan)
}

/// Remove an entry's line, unmounting it (or turning swap off) first; the system's own mounts
/// are refused.
pub fn fstab_remove(ctx: &Ctx, e: &Entry) -> Result<Plan, String> {
    if SYSTEM_MOUNTS.contains(&e.target.as_str()) {
        return Err(format!("{} holds the system: edit /etc/fstab (e) if you really mean it", e.target));
    }
    let text = ctx.file("/etc/fstab").unwrap_or_default();
    let content: String = text.lines().enumerate().filter(|(n, _)| *n != e.line).map(|(_, l)| format!("{l}\n")).collect();
    let mut plan = Plan::new(format!("Remove {} from /etc/fstab", if e.fstype == "swap" { &e.spec } else { &e.target }), "storage");
    if e.mounted {
        plan.steps.push(if e.fstype == "swap" { Step::run_undo(&["swapoff", &e.spec], &["swapon", &e.spec]) } else { Step::run_undo(&["umount", &e.target], &["mount", "--target", &e.target]) });
    }
    fstab_write(ctx, &mut plan, content);
    Ok(plan)
}

/// Write an edited /etc/fstab, with the same check.
pub fn fstab_edit(ctx: &Ctx, content: &str) -> Plan {
    let mut plan = Plan::new("Edit /etc/fstab", "storage");
    fstab_write(ctx, &mut plan, content.to_string());
    plan
}

/// Mount or unmount an entry (swapon or swapoff for swap), with the opposite as the undo. The
/// system's mounts aren't unmounted.
pub fn mount_toggle(e: &Entry) -> Result<Plan, String> {
    if SYSTEM_MOUNTS.contains(&e.target.as_str()) && e.mounted {
        return Err(format!("{} holds the system", e.target));
    }
    let swap = e.fstype == "swap";
    let (on, off): (Vec<String>, Vec<String>) = if swap { (owned(&["swapon", &e.spec]), owned(&["swapoff", &e.spec])) } else { (owned(&["mount", "--target", &e.target]), owned(&["umount", &e.target])) };
    let what = if swap { e.spec.clone() } else { e.target.clone() };
    Ok(if e.mounted {
        Plan::new(format!("{} {what}", if swap { "Turn off swap" } else { "Unmount" }), "storage").step(Step::Run { argv: off, undo: Some(on) })
    } else {
        Plan::new(format!("{} {what}", if swap { "Turn on swap" } else { "Mount" }), "storage").step(Step::Run { argv: on, undo: Some(off) })
    })
}

// ------------------------------------------------------------------------------- packages

/// Search, install and remove commands, and the dry run that previews them.
struct Pm {
    /// The search command.
    search: Vec<&'static str>,
    /// Install, without prompting.
    install: Vec<&'static str>,
    /// Remove, without prompting.
    remove: Vec<&'static str>,
    /// The dry run of an install.
    sim_install: Vec<&'static str>,
    /// The dry run of a removal.
    sim_remove: Vec<&'static str>,
}

/// The commands of the package manager that is installed: apt, dnf or pacman, in that order.
/// `--` ends the options, so a package name is never taken for one; dnf5 (Fedora 41 on) refuses
/// `--` after install and remove, so dnf goes without: [`valid_package`] names never start with
/// a dash.
fn pm(ctx: &Ctx) -> Option<Pm> {
    if ctx.have("apt-get") {
        Some(Pm { search: vec!["apt-cache", "search", "--names-only"], install: vec!["apt-get", "install", "-y", "--"], remove: vec!["apt-get", "remove", "-y", "--"], sim_install: vec!["apt-get", "-s", "install", "--"], sim_remove: vec!["apt-get", "-s", "remove", "--"] })
    } else if ctx.have("dnf") {
        Some(Pm { search: vec!["dnf", "-q", "search"], install: vec!["dnf", "install", "-y"], remove: vec!["dnf", "remove", "-y"], sim_install: vec!["dnf", "install", "--assumeno"], sim_remove: vec!["dnf", "remove", "--assumeno"] })
    } else if ctx.have("pacman") {
        Some(Pm { search: vec!["pacman", "-Ss"], install: vec!["pacman", "-S", "--noconfirm", "--needed", "--"], remove: vec!["pacman", "-R", "--noconfirm", "--"], sim_install: vec!["pacman", "-S", "--print", "--needed", "--print-format", "%n %v", "--"], sim_remove: vec!["pacman", "-R", "--print", "--print-format", "%n %v", "--"] })
    } else {
        None
    }
}

/// A package name the three managers accept: letters, digits and + - . _ : @, starting with a
/// letter or a digit (never an option), at most 128 characters.
pub fn valid_package(p: &str) -> bool {
    !p.is_empty() && p.len() <= 128 && p.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && p.chars().all(|c| c.is_ascii_alphanumeric() || "+-._:@".contains(c))
}

/// Why a search failed, if it did (pacman says nothing and exits 1 where nothing matches).
fn search_failed(o: &crate::util::Output) -> Option<String> {
    (!o.ok() && o.out.trim().is_empty() && !o.err.trim().is_empty() && !o.err.contains("No matches found")).then(|| o.reason())
}

/// (name, summary) pairs for a search term. Err where the search itself failed: that isn't "nothing found".
pub fn search(ctx: &Ctx, term: &str) -> Result<Vec<(String, String)>, String> {
    if term.trim().is_empty() || term.contains(char::is_control) {
        return Err("type something to search for".into());
    }
    let pm = pm(ctx).ok_or("no package manager found (apt, dnf or pacman)")?;
    let mut argv = pm.search.clone();
    argv.push(term.trim());
    // the first query of the day downloads dnf's metadata, longer than a command usually may take
    let o = ctx.cmd_metadata(&argv);
    if let Some(why) = search_failed(&o) {
        return Err(why);
    }
    let mut out = Vec::new();
    let lines: Vec<&str> = o.out.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        if argv[0] == "pacman" {
            // core/bash 5.2.037-5 [installed]\n    The GNU Bourne Again shell
            if !l.starts_with(' ') && let Some(name) = l.split_whitespace().next().and_then(|n| n.rsplit('/').next()) {
                out.push((name.to_string(), lines.get(i + 1).map(|s| s.trim().to_string()).unwrap_or_default()));
            }
        } else if let Some((n, s)) = if argv[0] == "dnf" { l.split_once(" : ").or_else(|| l.starts_with(' ').then(|| l.split_once('\t')).flatten()) } else { l.split_once(" - ") } {
            // apt prints "name - summary"; dnf 4 "name.arch : summary", dnf5 " name.arch<TAB>summary"
            // under "Matched fields:" headers; the arch is dropped.
            let name = n.trim().rsplit_once('.').map(|(n, _)| n).filter(|_| argv[0] == "dnf").unwrap_or(n.trim());
            if valid_package(name) {
                out.push((name.to_string(), s.trim().to_string()));
            }
        }
        i += 1;
    }
    // A broad term matches thousands; the first 500 are enough to choose from.
    out.truncate(500);
    Ok(out)
}

/// What the package manager's dry run says it would install or remove; Err with its reason
/// when the dry run itself fails (so the real run would too).
/// A dry run: the packages it installs (or removes, for a removal), and for an install, what
/// apt removes to make room (a package the new one Breaks or Conflicts with: `apt-get install
/// -y` removes those without asking; dnf without --allowerasing and pacman with --noconfirm
/// refuse instead, and their dry runs fail).
fn simulated(ctx: &Ctx, sim: &[&str], pkg: &str, install: bool) -> Result<(Vec<String>, Vec<String>), String> {
    let mut argv = sim.to_vec();
    argv.push(pkg);
    let o = ctx.cmd_metadata(&argv);
    // dnf's --assumeno answers no and exits 1 after listing the transaction
    if !o.ok() && !(sim[0] == "dnf" && o.out.contains("Transaction Summary")) {
        let first = o.err.lines().chain(o.out.lines()).find(|l| l.starts_with("E:") || l.starts_with("error") || l.starts_with("Error"));
        return Err(match first {
            // dnf's "Error:" alone: the reason is on the next line, which reason() joins to it
            Some(l) if l.trim().ends_with(':') && !l.trim().contains(' ') => o.reason(),
            Some(l) => crate::util::sanitize(l),
            None => o.reason(),
        });
    }
    let text = format!("{}\n{}", o.out, o.err);
    Ok(sim_lists(sim[0], &text, install))
}

/// What a dry run's output lists. apt: the Inst or Remv lines (and, for an install, the Remv
/// lines too); pacman --print: "name version" lines; dnf: the indented package lines of its
/// transaction table.
fn sim_lists(tool: &str, text: &str, install: bool) -> (Vec<String>, Vec<String>) {
    let apt = |prefix: &str| -> Vec<String> {
        text.lines().filter_map(|l| l.strip_prefix(prefix)).map(|l| crate::util::sanitize(l.split(' ').next().unwrap_or(""))).filter(|n| !n.is_empty()).collect()
    };
    let mut v: Vec<String> = match tool {
        "apt-get" => apt(if install { "Inst " } else { "Remv " }),
        "pacman" => text.lines().filter(|l| l.split_whitespace().count() == 2).map(|l| l.split(' ').next().unwrap_or("").to_string()).collect(),
        _ => dnf_transaction(text),
    };
    v.retain(|n| !n.is_empty());
    let removed = if tool == "apt-get" && install { apt("Remv ") } else { Vec::new() };
    (v, removed)
}

/// The packages in dnf's transaction table: the indented rows under its section headings
/// ("Installing:", "Installing dependencies:", "Removing unused dependencies:"...), up to
/// "Transaction Summary". dnf 4 indents its column header (" Package  Architecture ..."), which
/// was counted as a package called Package; dnf5 doesn't.
fn dnf_transaction(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut in_section = false;
    for l in text.lines() {
        if l.starts_with("Transaction Summary") {
            break;
        }
        if !l.starts_with(' ') {
            in_section = l.trim_end().ends_with(':') && !l.trim().is_empty();
            continue;
        }
        if in_section && l.split_whitespace().count() >= 4 {
            let n = l.split_whitespace().next().unwrap_or("");
            if valid_package(n) {
                v.push(n.to_string());
            }
        }
    }
    v
}

/// The package files each family installs from: Debian's .deb, the RHEL family's .rpm, Arch's
/// .pkg.tar.zst and .pkg.tar.xz.
pub fn package_file_kind(family: crate::distro::Family, path: &str) -> bool {
    use crate::distro::Family;
    match family {
        Family::Debian => path.ends_with(".deb"),
        Family::Rhel => path.ends_with(".rpm"),
        Family::Arch => path.ends_with(".pkg.tar.zst") || path.ends_with(".pkg.tar.xz"),
        _ => false,
    }
}

/// Whether a package is installed, by the name the package manager gives it.
fn is_installed(ctx: &Ctx, pkg: &str) -> bool {
    match ctx.family {
        // i in the second column: rc is a package removed with its configuration left
        Family::Debian => ctx.cmd(&["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "--", pkg]).out.chars().nth(1) == Some('i'),
        // by what it provides too, as dnf takes a name: vim is vim-enhanced's
        Family::Rhel => ctx.cmd(&["rpm", "-q", "--whatprovides", "--", pkg]).ok(),
        Family::Arch => ctx.cmd(&["pacman", "-Q", "--", pkg]).ok(),
        _ => false,
    }
}

/// Err when a package isn't installed: there is nothing to remove, or to hold at its version.
pub fn not_installed(ctx: &Ctx, pkg: &str) -> Result<(), String> {
    if is_installed(ctx, pkg) { Ok(()) } else { Err(format!("{pkg} isn't installed")) }
}

/// Plan installing a package from a file on this machine (a download, a vendor's package): the
/// package manager installs it with what it depends on from the repositories (apt-get install
/// FILE, dnf install FILE, pacman -U FILE), and the undo removes it by the name the file
/// carries (dpkg-deb -f, rpm -qp, pacman -Qp), unless it was installed before.
pub fn install_file(ctx: &Ctx, path: &str) -> Result<Plan, String> {
    use crate::distro::Family;
    let path = path.trim();
    if !path.starts_with('/') || path.contains(char::is_control) || path.contains("/../") {
        return Err("give the package file's full path, such as /root/tool_1.2_amd64.deb".into());
    }
    if !package_file_kind(ctx.family, path) {
        return Err(format!("{path}: not a package file for this system ({})", match ctx.family {
            Family::Debian => ".deb",
            Family::Rhel => ".rpm",
            Family::Arch => ".pkg.tar.zst",
            _ => "no package manager known here",
        }));
    }
    if !ctx.exists(path) {
        return Err(format!("{path} doesn't exist"));
    }
    // the name and version inside the file, for the title and the undo
    let (name, version) = match ctx.family {
        Family::Debian => {
            let o = ctx.cmd(&["dpkg-deb", "-f", path, "Package", "Version"]);
            let get = |k: &str| o.out.lines().find_map(|l| l.strip_prefix(&format!("{k}: "))).unwrap_or("").trim().to_string();
            (get("Package"), get("Version"))
        }
        Family::Rhel => {
            let o = ctx.cmd(&["rpm", "-qp", "--qf", "%{NAME} %{VERSION}-%{RELEASE}", path]);
            let mut w = o.out.split_whitespace();
            (w.next().unwrap_or("").to_string(), w.next().unwrap_or("").to_string())
        }
        _ => {
            let o = ctx.cmd(&["pacman", "-Qp", path]);
            let mut w = o.out.split_whitespace();
            (w.next().unwrap_or("").to_string(), w.next().unwrap_or("").to_string())
        }
    };
    if !valid_package(&name) {
        return Err(format!("{path}: can't read the package's name from it (is it a damaged or foreign package?)"));
    }
    let pm = pm(ctx).ok_or("no package manager found (apt, dnf or pacman)")?;
    let inst: Vec<&str> = match ctx.family {
        Family::Debian => vec!["apt-get", "install", "-y", path],
        Family::Rhel => vec!["dnf", "install", "-y", path],
        _ => vec!["pacman", "-U", "--noconfirm", path],
    };
    let mut rm = pm.remove.clone();
    rm.push(&name);
    let had = is_installed(ctx, &name);
    let step = if had { Step::run(&inst) } else { Step::run_undo(&inst, &rm) };
    let mut plan = Plan::new(format!("{} {version} from {path}", if had { format!("Replace the installed {name} with") } else { format!("Install {name}") }), "packages").step(step);
    if ctx.family != Family::Arch {
        match simulated(ctx, &pm.sim_install, path, true) {
            Ok((pulled, removed)) => {
                removes_note(&mut plan, &removed);
                if !pulled.is_empty() {
                    plan.notes.push(format!("installs {} package(s): {}", pulled.len(), pulled.join(" ")));
                }
            }
            Err(e) => plan.notes.insert(0, dry_run_failed(ctx, &e)),
        }
    }
    plan.notes.push("a package from a file comes from outside the repositories: it gets no updates unless a repository carries it, and only its source vouches for it".into());
    plan.notes.push(if had { REPLACES.into() } else { "a rollback removes it again; what it pulled in stays until autoremove".into() });
    Ok(plan)
}

/// An install that removes packages says so first: the undo removes what was installed, and
/// doesn't bring those back.
/// The installed packages that depend on `pkg` (hard dependencies only): apt-cache rdepends on
/// Debian and Ubuntu, pacman's "Required By" on Arch. dnf's dry run already lists what a removal
/// takes with it, so the RHEL family has nothing here.
fn needed_by(ctx: &Ctx, pkg: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match ctx.family {
        Family::Debian => {
            let o = ctx.cmd(&["apt-cache", "rdepends", "--installed", "--no-recommends", "--no-suggests", "--no-enhances", "--no-conflicts", "--no-breaks", "--no-replaces", "--", pkg]);
            for l in o.out.lines().skip_while(|l| !l.starts_with("Reverse Depends:")).skip(1) {
                // "  |name" marks one of alternatives
                let n = l.trim().trim_start_matches('|').to_string();
                if !n.is_empty() && n != pkg && !out.contains(&n) {
                    out.push(n);
                }
            }
        }
        Family::Arch => {
            let o = ctx.cmd(&["pacman", "-Qi", "--", pkg]);
            if let Some(v) = o.out.lines().find_map(|l| l.strip_prefix("Required By").and_then(|r| r.trim_start().strip_prefix(':'))) {
                out.extend(v.split_whitespace().filter(|n| *n != "None").map(str::to_string));
            }
        }
        _ => {}
    }
    out
}

/// The note for a package manager's dry run that failed. pacman's "target not found" on Arch
/// most often means the package is only in the AUR, which pacman doesn't use.
fn dry_run_failed(ctx: &Ctx, e: &str) -> String {
    let aur = if ctx.family == Family::Arch && e.contains("target not found") { " (not in Arch's repositories: it may be in the AUR, which pacman doesn't install from)" } else { "" };
    format!("the package manager's dry run fails, so this will too: {e}{aur}")
}

fn removes_note(plan: &mut Plan, removed: &[String]) {
    if !removed.is_empty() {
        plan.notes.insert(0, format!("REMOVES {} package(s) to make room (they conflict with it): {}; a rollback doesn't install them again", removed.len(), removed.join(" ")));
    }
}

/// The note for a package that is installed already: removing it, which undoes an install, would undo what
/// this change didn't do.
const REPLACES: &str = "it is installed already: this replaces it, and a rollback can't bring the version it has now back";

/// Plan installing a package. The preview lists what the dry run says comes with it, and what
/// apt removes to make room; the undo removes the package again (what it pulled in stays). One that is
/// installed already is upgraded, which has no undo, or left alone when there is nothing newer.
pub fn install(ctx: &Ctx, pkg: &str) -> Result<Plan, String> {
    if !valid_package(pkg) {
        return Err(format!("{pkg:?} isn't a package name"));
    }
    let pm = pm(ctx).ok_or("no package manager found (apt, dnf or pacman)")?;
    let mut inst = pm.install.clone();
    inst.push(pkg);
    let mut rm = pm.remove.clone();
    rm.push(pkg);
    let had = is_installed(ctx, pkg);
    let step = if had { Step::run(&inst) } else { Step::run_undo(&inst, &rm) };
    let mut plan = Plan::new(format!("{} {pkg}", if had { "Upgrade" } else { "Install" }), "packages").step(step);
    match simulated(ctx, &pm.sim_install, pkg, true) {
        Ok((pulled, _)) if pulled.is_empty() => return Err(format!("{pkg} is installed already{}, and the repositories have nothing newer", if had { "" } else { ", maybe under another name" })),
        Ok((pulled, removed)) => {
            removes_note(&mut plan, &removed);
            plan.notes.push(format!("installs {} package(s): {}", pulled.len(), pulled.join(" ")));
        }
        Err(e) => plan.notes.insert(0, dry_run_failed(ctx, &e)),
    }
    plan.notes.push(if had { REPLACES.into() } else { "a rollback removes the package again; packages it pulled in stay until autoremove".into() });
    Ok(plan)
}

/// Plan removing a package. The preview lists what else the dry run says goes with it; the undo
/// installs it again.
pub fn remove(ctx: &Ctx, pkg: &str) -> Result<Plan, String> {
    if !valid_package(pkg) {
        return Err(format!("{pkg:?} isn't a package name"));
    }
    let pm = pm(ctx).ok_or("no package manager found (apt, dnf or pacman)")?;
    not_installed(ctx, pkg)?;
    let mut rm = pm.remove.clone();
    rm.push(pkg);
    let mut inst = pm.install.clone();
    inst.push(pkg);
    let mut plan = Plan::new(format!("Remove {pkg}"), "packages").step(Step::run_undo(&rm, &inst));
    match simulated(ctx, &pm.sim_remove, pkg, false) {
        Ok((gone, _)) => {
            let others: Vec<&str> = gone.iter().map(String::as_str).filter(|g| *g != pkg).collect();
            if !others.is_empty() {
                plan.notes.insert(0, format!("also removes what depends on it: {}", others.join(" ")));
            }
        }
        Err(e) => {
            plan.notes.insert(0, dry_run_failed(ctx, &e));
            // apt and pacman refuse without saying why: name the installed packages that need it
            let need = needed_by(ctx, pkg);
            if !need.is_empty() {
                plan.notes.insert(1, format!("installed packages that need it: {} (remove those first, or keep it)", need.join(" ")));
            }
        }
    }
    plan.notes.push("a rollback installs it again (the latest version, from the configured repositories); its configuration files stay on disk meanwhile".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- firewall rules

/// One firewall rule, with the commands that add and delete it.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Rule {
    /// as the tool shows it
    pub text: String,
    /// the command that adds it, and the one that deletes it
    pub add: Vec<Vec<String>>,
    /// the commands that delete it
    pub del: Vec<Vec<String>>,
}

/// `ufw show added` prints each rule as the command that added it.
/// Deleting one is the same command with `delete` after `ufw`, or after `ufw route` (ufw(8)).
pub fn ufw_rules(out: &str) -> Vec<Rule> {
    out.lines()
        .filter_map(|l| l.trim().strip_prefix("ufw "))
        .map(|r| {
            // a comment comes quoted ('web test'): one word, without its quotes
            let words: Vec<String> = crate::sys::firewall::shell_words(r);
            let mut add = vec!["ufw".to_string()];
            add.extend(words);
            Rule { text: r.to_string(), del: vec![ufw_delete(&add)], add: vec![add] }
        })
        .collect()
}

/// The command that deletes the rule `add` adds.
pub(crate) fn ufw_delete(add: &[String]) -> Vec<String> {
    let mut del = add.to_vec();
    del.insert(if add.get(1).is_some_and(|w| w == "route") { 2 } else { 1 }, "delete".into());
    del
}

/// firewalld's ports, services and rich rules in the default zone, each as a runtime and a
/// permanent command.
pub fn firewalld_rules(ports: &str, services: &str, rich: &str) -> Vec<Rule> {
    let both = |flag: &str, v: &str| -> Vec<Vec<String>> { vec![vec!["firewall-cmd".into(), format!("{flag}={v}")], vec!["firewall-cmd".into(), "--permanent".into(), format!("{flag}={v}")]] };
    let mut out = Vec::new();
    for p in ports.split_whitespace() {
        out.push(Rule { text: format!("port {p}"), add: both("--add-port", p), del: both("--remove-port", p) });
    }
    for s in services.split_whitespace() {
        out.push(Rule { text: format!("service {s}"), add: both("--add-service", s), del: both("--remove-service", s) });
    }
    for r in rich.lines().map(str::trim).filter(|r| !r.is_empty()) {
        out.push(Rule { text: r.to_string(), add: both("--add-rich-rule", r), del: both("--remove-rich-rule", r) });
    }
    out
}

/// A rule written as `tool` writes it, for rules the form can't show (an interface, an app
/// profile, a rich rule with logging or a limit): ufw's words after `ufw` (as `ufw show added`
/// prints them, quotes kept together), or firewalld's `port P/PROTO`, `service NAME` or rich rule
/// (`rule ...`). The tool checks it when it is added: a refusal rolls the change back.
pub fn fw_raw_rule(tool: &str, text: &str) -> Result<Rule, String> {
    let text = text.trim();
    if text.is_empty() || text.len() > 600 || text.chars().any(|c| c.is_control()) {
        return Err("the rule: one line, as the firewall tool writes it".into());
    }
    match tool {
        "ufw" => {
            let words = crate::sys::firewall::shell_words(text);
            let first = words.first().map(String::as_str).unwrap_or("");
            if !matches!(first, "allow" | "deny" | "reject" | "limit" | "route" | "insert" | "prepend") {
                return Err("a ufw rule starts with allow, deny, reject, limit or route (ufw(8)): what follows `ufw`".into());
            }
            if matches!(first, "insert" | "prepend") {
                return Err("write the rule itself; its place in the list stays as it was".into());
            }
            let mut add = vec!["ufw".to_string()];
            add.extend(words);
            Ok(Rule { text: text.to_string(), del: vec![ufw_delete(&add)], add: vec![add] })
        }
        "firewalld" => {
            let both = |flag: &str, v: &str| -> Vec<Vec<String>> { vec![vec!["firewall-cmd".into(), format!("{flag}={v}")], vec!["firewall-cmd".into(), "--permanent".into(), format!("{flag}={v}")]] };
            if let Some(p) = text.strip_prefix("port ") {
                let p = p.trim();
                if !p.split_once('/').is_some_and(|(n, pr)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit() || c == '-') && matches!(pr, "tcp" | "udp" | "sctp" | "dccp")) {
                    return Err("port PORT/PROTOCOL, such as port 8080/tcp or port 6000-6007/udp".into());
                }
                return Ok(Rule { text: format!("port {p}"), add: both("--add-port", p), del: both("--remove-port", p) });
            }
            if let Some(n) = text.strip_prefix("service ") {
                let n = n.trim();
                if n.is_empty() || !n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
                    return Err("service NAME, as firewall-cmd --get-services lists them".into());
                }
                return Ok(Rule { text: format!("service {n}"), add: both("--add-service", n), del: both("--remove-service", n) });
            }
            if text.starts_with("rule ") || text == "rule" {
                return Ok(Rule { text: text.to_string(), add: both("--add-rich-rule", text), del: both("--remove-rich-rule", text) });
            }
            Err("port P/PROTOCOL, service NAME, or a rich rule (rule family=... accept), as firewalld lists them".into())
        }
        t => Err(format!("rules of {t} are edited through the form (ctrlpanel's own rules)")),
    }
}

/// The rules added to the firewall in charge, with the tool's name (see sys::firewall::rules):
/// ufw's or firewalld's, or the ones ctrlpanel added to raw nftables or iptables.
pub fn fw_rules(ctx: &Ctx) -> Result<(String, Vec<Rule>), String> {
    crate::sys::firewall::rules(ctx, &crate::sys::firewall::state(ctx))
}

/// A rule's fields checked and normalized: the action in lower case, the port (a number, a range
/// written low:high, or a service name), the protocol (tcp, udp or any), the source (empty for
/// any; an address or a network), and whether the port is a service name.
pub fn fw_check(action: &str, port: &str, proto: &str, from: &str) -> Result<(String, String, String, String, bool), String> {
    let action = action.trim().to_ascii_lowercase();
    let port = port.trim();
    let proto = match proto.trim().to_ascii_lowercase().as_str() {
        "" | "any" => "any".to_string(),
        p @ ("tcp" | "udp") => p.to_string(),
        p => return Err(format!("protocol is tcp, udp or any, not {p:?}")),
    };
    let from = from.trim();
    let from = if from.is_empty() || from == "any" { String::new() } else { from.to_string() };
    // An address, or an address with a prefix length.
    if !from.is_empty() && from.parse::<std::net::IpAddr>().is_err() && !from.split_once('/').is_some_and(|(a, p)| a.parse::<std::net::IpAddr>().is_ok() && p.parse::<u8>().is_ok_and(|n| n <= 128)) {
        return Err(format!("{from} isn't an address or a network like 192.0.2.0/24"));
    }
    // A port, or a range written low:high (ufw's syntax; firewalld's low-high is made from it).
    let numeric = port.split(':').all(|p| p.parse::<u16>().is_ok_and(|n| n > 0)) && !port.is_empty();
    let service = !numeric && !port.is_empty() && port.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !numeric && !service {
        return Err(format!("{port:?} isn't a port, a range like 6000:6007, or a service name"));
    }
    if port.contains(':') && proto == "any" {
        return Err("a port range needs a protocol (tcp or udp)".into());
    }
    Ok((action, port.to_string(), proto, from, service))
}

/// The rule for `action` (allow, deny, reject, limit) on `port` (a number, a range like
/// 6000:6007, or a service name), `proto` (tcp, udp or any) and `from` (any, an address or a
/// network).
pub fn fw_rule(tool: &str, action: &str, port: &str, proto: &str, from: &str) -> Result<Rule, String> {
    let (action, port, proto, from, service) = fw_check(action, port, proto, from)?;
    let port = port.as_str();
    match tool {
        "ufw" => {
            if !matches!(action.as_str(), "allow" | "deny" | "reject" | "limit") {
                return Err("the action is allow, deny, reject or limit".into());
            }
            let mut words: Vec<String> = vec![action.clone()];
            if from.is_empty() {
                words.push(if proto == "any" { port.to_string() } else { format!("{port}/{proto}") });
            } else {
                // the order `ufw show added` prints, so the rule is recognized as the same one
                words.extend(["from".into(), from.clone(), "to".into(), "any".into(), "port".into(), port.to_string()]);
                if proto != "any" {
                    words.extend(["proto".into(), proto.clone()]);
                }
            }
            let text = words.join(" ");
            Ok(ufw_rules(&format!("ufw {text}")).remove(0))
        }
        "firewalld" => {
            if !matches!(action.as_str(), "allow" | "accept" | "deny" | "drop" | "reject") {
                return Err("the action is allow, deny or reject".into());
            }
            // A plain allow becomes ports or a service in the zone; anything with a source address, or a
            // deny or reject, becomes a rich rule (firewalld.richlanguage(5)).
            if from.is_empty() && matches!(action.as_str(), "allow" | "accept") {
                let protos: Vec<&str> = if proto == "any" { vec!["tcp", "udp"] } else { vec![proto.as_str()] };
                return Ok(if service {
                    firewalld_rules("", port, "").remove(0)
                } else {
                    let ps: Vec<String> = protos.iter().map(|p| format!("{}/{p}", port.replace(':', "-"))).collect();
                    let mut r = firewalld_rules(&ps.join(" "), "", "");
                    let first = r.remove(0);
                    // Protocol "any" is two firewalld ports, tcp and udp, kept together as one rule.
                    r.into_iter().fold(first, |mut acc, x| {
                        acc.text = format!("{}, {}", acc.text, x.text);
                        acc.add.extend(x.add);
                        acc.del.extend(x.del);
                        acc
                    })
                });
            }
            let verdict = match action.as_str() {
                "allow" | "accept" => "accept",
                "deny" | "drop" => "drop",
                _ => "reject",
            };
            // firewalld.richlanguage(5): with no family a rule covers IPv4 and IPv6; a source
            // address needs one
            let head = if from.is_empty() { "rule".to_string() } else { format!("rule family=\"{}\" source address=\"{from}\"", if from.contains(':') { "ipv6" } else { "ipv4" }) };
            // a port element needs a protocol: any is a tcp rule and a udp rule, kept together
            let whats: Vec<String> = if service {
                vec![format!("service name=\"{port}\"")]
            } else {
                (if proto == "any" { vec!["tcp", "udp"] } else { vec![proto.as_str()] }).iter().map(|p| format!("port port=\"{}\" protocol=\"{p}\"", port.replace(':', "-"))).collect()
            };
            let rich: Vec<String> = whats.iter().map(|w| format!("{head} {w} {verdict}")).collect();
            let mut r = firewalld_rules("", "", &rich.join("\n"));
            let first = r.remove(0);
            Ok(r.into_iter().fold(first, |mut acc, x| {
                acc.text = format!("{}, {}", acc.text, x.text);
                acc.add.extend(x.add);
                acc.del.extend(x.del);
                acc
            }))
        }
        t => Err(format!("{t}: rules are managed with ufw or firewalld")),
    }
}

/// A rule's form fields (action, port, protocol, from), read back from how the tool shows it:
/// ufw's `ACTION PORT[/PROTO]` and `ACTION from ADDR to any port PORT [proto P]`, firewalld's
/// `port P/PROTO`, `service S` and the rich rules [`fw_rule`] writes. None for anything else
/// (ufw app profiles, interface rules, other rich rules): those are edited in the tool.
pub fn fw_fields(text: &str) -> Option<(String, String, String, String)> {
    let w: Vec<&str> = text.split_whitespace().collect();
    let attr = |name: &str| text.split(&format!("{name}=\"")).nth(1).and_then(|r| r.split('"').next()).map(str::to_string);
    match w.as_slice() {
        // firewalld zone ports and services: allows
        ["port", pp] => {
            let (port, proto) = pp.split_once('/')?;
            Some(("allow".into(), port.replace('-', ":"), proto.into(), "any".into()))
        }
        ["service", name] => Some(("allow".into(), name.to_string(), "any".into(), "any".into())),
        // firewalld rich rules
        ["rule", ..] => {
            let action = match *w.last()? {
                "accept" => "allow",
                "drop" => "deny",
                "reject" => "reject",
                _ => return None,
            };
            let from = attr("source address").unwrap_or_else(|| "any".into());
            if let Some(svc) = attr("service name") {
                return Some((action.into(), svc, "any".into(), from));
            }
            // a tcp rule and a udp rule kept together (fw_rule's protocol any)
            let proto = if text.contains("protocol=\"tcp\"") && text.contains("protocol=\"udp\"") { "any".into() } else { attr("protocol").unwrap_or_else(|| "tcp".into()) };
            Some((action.into(), attr("port port")?.replace('-', ":"), proto, from))
        }
        // ufw; "in on IF" first scopes it to an interface (fw_iface reads that)
        [action, rest @ ..] if matches!(*action, "allow" | "deny" | "reject" | "limit") => match rest.strip_prefix(&["in", "on"]).and_then(|r| r.get(1..)).unwrap_or(rest) {
            [pp] if pp.chars().next().is_some_and(|c| c.is_ascii_digit()) => {
                let (port, proto) = pp.split_once('/').unwrap_or((pp, "any"));
                Some((action.to_string(), port.into(), proto.into(), "any".into()))
            }
            ["from", from, "to", "any", "port", port] => Some((action.to_string(), port.to_string(), "any".into(), from.to_string())),
            ["to", "any", "port", port] => Some((action.to_string(), port.to_string(), "any".into(), "any".into())),
            ["to", "any", "port", port, "proto", proto] => Some((action.to_string(), port.to_string(), proto.to_string(), "any".into())),
            ["from", from, "to", "any", "port", port, "proto", proto] => Some((action.to_string(), port.to_string(), proto.to_string(), from.to_string())),
            _ => None,
        },
        _ => None,
    }
}

/// The interface a rule's text scopes it to (`allow in on eth0 to any port 22`), if any.
pub fn fw_iface(text: &str) -> Option<String> {
    let w: Vec<&str> = text.split_whitespace().collect();
    (w.get(1..3) == Some(&["in", "on"][..])).then(|| w.get(3).map(|s| s.to_string())).flatten()
}

/// An interface name a rule may name: what the kernel allows (15 characters, no slash or
/// space), with iptables' `+` or nftables' `*` at the end for a prefix.
pub fn fw_iface_check(iface: &str) -> Result<String, String> {
    let i = iface.trim();
    if i.is_empty() || i == "any" {
        return Ok(String::new());
    }
    let base = i.trim_end_matches(['+', '*']);
    if base.is_empty() || i.len() > 15 || i.starts_with('-') || !base.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        return Err(format!("{i:?} isn't an interface name (eth0, wg0, or eth+ for every eth)"));
    }
    Ok(i.to_string())
}

/// The accounts and groups (@group, and Samba's +group and &group) of `names` that don't exist here, as
/// an error.
pub fn known_names(ctx: &Ctx, names: &[&str]) -> Result<(), String> {
    let here = |file: &str, db: &str, n: &str| ctx.file(file).is_some_and(|t| t.lines().any(|l| l.split(':').next() == Some(n))) || ctx.cmd(&["getent", db, n]).ok();
    let (mut users, mut groups) = (Vec::new(), Vec::new());
    // DOMAIN\\user: a Windows domain's, which only winbind knows
    for n in names.iter().filter(|n| !n.contains('\\')) {
        match n.trim_start_matches(['@', '+', '&']) {
            g if g != *n => groups.extend((!here("/etc/group", "group", g)).then_some(g)),
            u => users.extend((!here("/etc/passwd", "passwd", u)).then_some(u)),
        }
    }
    match (users.join(", "), groups.join(", ")) {
        (u, g) if u.is_empty() && g.is_empty() => Ok(()),
        (u, g) if g.is_empty() => Err(format!("no account named {u} here")),
        (u, g) if u.is_empty() => Err(format!("no group named {g} here")),
        (u, g) => Err(format!("no account named {u} here, and no group named {g}")),
    }
}

/// What to know about a rule for an interface that isn't here: it can be one that comes and goes (wg0,
/// ppp0), so it isn't refused, but a misspelt name would never match and nothing would say so.
pub fn iface_note(ctx: &Ctx, iface: &str) -> Option<String> {
    (!iface.is_empty() && !iface.ends_with(['+', '*']) && !ctx.exists(&format!("/sys/class/net/{iface}"))).then(|| format!("there is no interface {iface} here now: this counts for nothing until there is"))
}

/// Account, fstab, package and firewall plans against temporary trees and scripted output.
#[cfg(test)]
mod tests {
    /// Accounts and groups are looked up in the files and through nsswitch.conf (LDAP); one that is in
    /// neither is named.
    #[test]
    fn names_that_are_not_there() {
        let r = tree("names", &[("/etc/passwd", "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"), ("/etc/group", "root:x:0:\nstaff:x:50:alice\n")]);
        let ctx = Ctx::fake(r, Family::Debian, &[("getent passwd ldapuser", 0, "ldapuser:x:9000:9000::/home/ldapuser:/bin/sh\n"), ("getent group ldapgroup", 0, "ldapgroup:x:9000:\n")]);
        assert_eq!(known_names(&ctx, &["alice", "@staff", "ldapuser", "@ldapgroup", "+staff"]), Ok(()));
        // an account of a Windows domain is winbind's to know
        assert_eq!(known_names(&ctx, &["DOM\\bob"]), Ok(()));
        assert_eq!(known_names(&ctx, &["alice", "alcie"]), Err("no account named alcie here".into()));
        assert_eq!(known_names(&ctx, &["alice", "alcie", "bob", "@wheel"]), Err("no account named alcie, bob here, and no group named wheel".into()));
        assert_eq!(known_names(&ctx, &["@wheel"]), Err("no group named wheel here".into()));
    }

    /// A rule for an interface that isn't there says so, one for a pattern or for all doesn't.
    #[test]
    fn a_rule_for_no_interface_says_so() {
        let ctx = Ctx::fake(tree("ifnote", &[("/sys/class/net/eth0/mtu", "1500\n")]), Family::Debian, &[]);
        assert!(iface_note(&ctx, "wg0").unwrap().contains("no interface wg0"));
        for i in ["eth0", "", "*", "eth+", "veth*"] {
            assert_eq!(iface_note(&ctx, i), None, "{i:?}");
        }
        let p = crate::sys::netmon::rule_plan(&ctx, None, Some("down eht0 for 2")).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("no interface eht0")), "{:?}", p.notes);
        assert!(!crate::sys::netmon::rule_plan(&ctx, None, Some("down eth0 for 2")).unwrap().notes.iter().any(|n| n.contains("no interface")));
    }

    /// Removing or holding a package that isn't installed is refused: dnf says "nothing to do" and
    /// succeeds, and the rollback would then have installed it.
    #[test]
    fn a_package_that_is_not_installed() {
        let r = tree("notinst", &[]);
        let deb = Ctx::fake(r.clone(), Family::Debian, &[("apt-get", 0, ""), ("dpkg-query -W -f=${db:Status-Abbrev} -- rc", 0, "rc "), ("dpkg-query -W -f=${db:Status-Abbrev} -- bc", 0, "ii ")]);
        for (ctx, pkg) in [(&deb, "cpnone"), (&deb, "rc"), (&Ctx::fake(r.clone(), Family::Rhel, &[("dnf", 0, "")]), "cpnone"), (&Ctx::fake(r.clone(), Family::Arch, &[("pacman", 0, "")]), "cpnone")] {
            assert_eq!(remove(ctx, pkg).unwrap_err(), format!("{pkg} isn't installed"));
            assert_eq!(not_installed(ctx, pkg).unwrap_err(), format!("{pkg} isn't installed"));
        }
        assert!(remove(&deb, "bc").is_ok() && not_installed(&deb, "bc").is_ok());
    }

    /// Who needs a package: apt-cache rdepends (alternatives and repeats folded) and pacman's
    /// Required By ("None" is nobody).
    #[test]
    fn needed_by_names_dependents() {
        let rdep = "adduser\nReverse Depends:\n  openssh-server\n  apt\n  |cron-daemon-common\n  openssh-server\n";
        let deb = Ctx::fake(tree("need-deb", &[]), Family::Debian, &[("apt-cache rdepends --installed --no-recommends --no-suggests --no-enhances --no-conflicts --no-breaks --no-replaces -- adduser", 0, rdep)]);
        assert_eq!(needed_by(&deb, "adduser"), ["openssh-server", "apt", "cron-daemon-common"]);
        let qi = "Name            : acl\nRequired By     : coreutils  sed  tar\nOptional For    : None\n";
        let arch = Ctx::fake(tree("need-arch", &[]), Family::Arch, &[("pacman -Qi -- acl", 0, qi), ("pacman -Qi -- lonely", 0, "Name            : lonely\nRequired By     : None\n")]);
        assert_eq!(needed_by(&arch, "acl"), ["coreutils", "sed", "tar"]);
        assert!(needed_by(&arch, "lonely").is_empty());
    }

    /// A search that failed (no network, or metadata that took too long) said that nothing was found.
    #[test]
    fn a_failed_search_is_not_an_empty_one() {
        let o = |code: i32, out: &str, err: &str| search_failed(&crate::util::Output { code, out: out.into(), err: err.into() });
        assert!(o(124, "", "timed out after 180 s").unwrap().contains("timed out"));
        assert!(o(1, "", "Failed to download metadata (metalink: \"https://x\")").is_some());
        assert!(o(0, "bc.x86_64 : GNU's bc\n", "").is_none() && o(0, "", "").is_none() && o(1, "", "").is_none() && o(1, "", "No matches found.").is_none());
    }

    /// A failed dry run: pacman's "target not found" on Arch points at the AUR; other families
    /// and other errors are shown as they are.
    #[test]
    fn dry_run_failure_note() {
        let arch = Ctx::fake(tree("dry-arch", &[]), Family::Arch, &[]);
        let deb = Ctx::fake(tree("dry-deb", &[]), Family::Debian, &[]);
        assert!(dry_run_failed(&arch, "error: target not found: autofs").ends_with("which pacman doesn't install from)"));
        assert_eq!(dry_run_failed(&arch, "error: failed to synchronize"), "the package manager's dry run fails, so this will too: error: failed to synchronize");
        assert!(!dry_run_failed(&deb, "E: Unable to locate package target not found").contains("AUR"));
    }

    /// Remount in place with fstab's options; a network share is sent to Shares; read-only
    /// against fstab's wish points at the kernel log and fsck first.
    #[test]
    fn remount_in_place() {
        let fstab = vec![Entry { target: "/srv/data".into(), options: "defaults,noatime".into(), fstype: "ext4".into(), ..Default::default() }];
        let p = remount_plan("/srv/data", "ext4", "rw,noatime", &fstab).unwrap();
        assert_eq!(p.steps, vec![Step::run(&["mount", "-o", "remount", "/srv/data"]), Step::check(&["findmnt", "-n", "--mountpoint", "/srv/data"])]);
        assert!(p.notes[0].contains("defaults,noatime"));
        let ro = remount_plan("/srv/data", "ext4", "ro,noatime", &fstab).unwrap();
        assert!(ro.notes.iter().any(|n| n.contains("read-only now") && n.contains("fsck")));
        assert!(remount_plan("/mnt/x", "xfs", "rw", &fstab).unwrap().notes[0].contains("not in /etc/fstab"));
        assert!(remount_plan("/mnt/nas", "nfs4", "rw", &fstab).unwrap_err().contains("Shares"));
    }

    use super::*;
    use crate::fsys::Root;

    /// `apt-get -s install lab-pkg` where lab-pkg 2.0 Breaks lab-old (recorded on Ubuntu 26.04,
    /// apt 3.2.1): what comes with it, and what goes to make room.
    #[test]
    fn install_dry_run_names_removals() {
        let out = "The following packages will be REMOVED:\n  lab-old\nThe following NEW packages will be installed:\n  lab-new\n\
                   The following packages will be upgraded:\n  lab-pkg\n1 upgraded, 1 newly installed, 1 to remove and 0 not upgraded.\n\
                   Remv lab-old [1.0]\nInst lab-new (1.0 localhost [all])\nInst lab-pkg [1.0] (2.0 localhost [all])\n\
                   Conf lab-new (1.0 localhost [all])\nConf lab-pkg (2.0 localhost [all])\n";
        assert_eq!(sim_lists("apt-get", out, true), (vec!["lab-new".to_string(), "lab-pkg".into()], vec!["lab-old".to_string()]));
        // a removal's dry run: the Remv lines, nothing "removed to make room"
        assert_eq!(sim_lists("apt-get", out, false), (vec!["lab-old".to_string()], vec![]));
        let mut p = Plan::new("Install lab-pkg", "packages");
        removes_note(&mut p, &["lab-old".into()]);
        assert!(p.notes[0].starts_with("REMOVES 1 package(s) to make room") && p.notes[0].contains("lab-old"));
        let mut q = Plan::new("Install x", "packages");
        removes_note(&mut q, &[]);
        assert!(q.notes.is_empty());
    }

    /// ufw show added with a comment: the comment one argument, so delete gets it right.
    #[test]
    fn ufw_comment_rules() {
        let r = ufw_rules("Added user rules (see 'ufw status' for running firewall):\nufw allow 9999/tcp comment 'web test'\nufw allow 22/tcp\n");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].del[0], ["ufw", "delete", "allow", "9999/tcp", "comment", "web test"].map(String::from).to_vec());
        assert_eq!(r[1].add[0], ["ufw", "allow", "22/tcp"].map(String::from).to_vec());
    }

    /// Rules edited as the tool writes them: ufw's words (a quoted comment kept as one), firewalld's
    /// port, service and rich-rule forms; what isn't one is refused.
    #[test]
    fn raw_rules() {
        let r = fw_raw_rule("ufw", "allow in on eth0 to any port 8082 proto tcp comment 'web test'").unwrap();
        assert_eq!(r.add, [["ufw", "allow", "in", "on", "eth0", "to", "any", "port", "8082", "proto", "tcp", "comment", "web test"].map(String::from).to_vec()]);
        assert_eq!(r.del[0][..3], ["ufw".to_string(), "delete".into(), "allow".into()]);
        assert!(fw_raw_rule("ufw", "insert 1 allow 22").is_err() && fw_raw_rule("ufw", "status").is_err() && fw_raw_rule("ufw", "allow 22\nreset").is_err());
        let r = fw_raw_rule("firewalld", "rule family=\"ipv4\" source address=\"192.0.2.0/24\" port port=\"8443\" protocol=\"tcp\" log prefix=\"web \" level=\"info\" accept").unwrap();
        assert_eq!(r.add[1], ["firewall-cmd".to_string(), "--permanent".into(), format!("--add-rich-rule={}", r.text)]);
        assert_eq!(r.del[0], ["firewall-cmd".to_string(), format!("--remove-rich-rule={}", r.text)]);
        assert_eq!(fw_raw_rule("firewalld", "port 6000-6007/udp").unwrap().add[0], ["firewall-cmd".to_string(), "--add-port=6000-6007/udp".into()]);
        assert_eq!(fw_raw_rule("firewalld", "service https").unwrap().text, "service https");
        assert!(fw_raw_rule("firewalld", "port 80").is_err() && fw_raw_rule("firewalld", "service a;b").is_err() && fw_raw_rule("firewalld", "masquerade").is_err());
        assert!(fw_raw_rule("nftables", "allow 22").is_err());
    }

    /// dnf 4's and dnf5's search output (captured on AlmaLinux 9 and Fedora 41): names without
    /// the arch, dots in names kept, headers and continuation lines skipped; dnf without `--`.
    #[test]
    fn dnf_search_and_commands() {
        let dnf4 = "========================= Name & Summary Matched: tree =========================\ntree.x86_64 : File system tree viewer\npython3.11.x86_64 : Version 3.11 of the Python interpreter\n            : that goes on\n";
        let c4 = Ctx::fake(tree("dnf4", &[]), crate::distro::Family::Rhel, &[("dnf -q search tree", 0, dnf4)]);
        assert_eq!(search(&c4, "tree").unwrap(), [("tree".to_string(), "File system tree viewer".to_string()), ("python3.11".into(), "Version 3.11 of the Python interpreter".into())]);
        let dnf5 = "Matched fields: name (exact), summary\n tree.x86_64\tFile system tree viewer\nMatched fields: name, summary\n NearTree-devel.x86_64\tDevelopment tools for compiling programs using NearTree\n";
        let c5 = Ctx::fake(tree("dnf5", &[]), crate::distro::Family::Rhel, &[("dnf -q search tree", 0, dnf5)]);
        assert_eq!(search(&c5, "tree").unwrap(), [("tree".to_string(), "File system tree viewer".to_string()), ("NearTree-devel".into(), "Development tools for compiling programs using NearTree".into())]);
        let p = pm(&c5).unwrap();
        assert!(!p.install.contains(&"--") && !p.sim_install.contains(&"--"), "dnf5 refuses -- after install");
    }

    /// A temporary root holding these files, unique to this call.
    fn tree(tag: &str, files: &[(&str, &str)]) -> Root {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("ctrlpanel-manage-{tag}-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    /// Two regular users, root and a system account.
    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n";
    /// alice is in sudo and adm, bob in adm; team has no members.
    const GROUP: &str = "root:x:0:\nsudo:x:27:alice\nadm:x:4:alice,bob\nalice:x:1000:\nbob:x:1001:\nteam:x:1500:\n";

    /// A Debian context with the account files above.
    fn users() -> Ctx {
        let root = tree("users", &[("/etc/passwd", PASSWD), ("/etc/group", GROUP), ("/etc/shadow", "root:*:1::::::\n"), ("/etc/shells", "/bin/sh\n/bin/bash\n/usr/bin/fish\n"), ("/etc/login.defs", "UID_MIN 1000\n")]);
        Ctx::fake(root, Family::Debian, &[])
    }

    /// The admin note follows sudoers: granted on Debian, not on Arch's default sudoers (its
    /// %wheel line commented out), granted again once a sudoers.d drop-in names the group.
    #[test]
    fn admin_follows_sudoers() {
        let deb = tree("sudoers-deb", &[("/etc/passwd", PASSWD), ("/etc/group", GROUP), ("/etc/shells", "/bin/bash\n"), ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")]);
        let p = add_user(&Ctx::fake(deb.clone(), Family::Debian, &[]), "carol", "", "", "", true).unwrap();
        assert!(p.notes.iter().any(|n| n == "carol can run commands as root with sudo (group sudo)"), "{:?}", p.notes);
        let arch_group = "root:x:0:\nwheel:x:998:\nalice:x:1000:\nbob:x:1001:\n";
        let arch = tree("sudoers-arch", &[("/etc/passwd", PASSWD), ("/etc/group", arch_group), ("/etc/shells", "/bin/bash\n"), ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n# %wheel ALL=(ALL:ALL) ALL\n")]);
        let ctx = Ctx::fake(arch.clone(), Family::Arch, &[]);
        let p = add_user(&ctx, "carol", "", "", "", true).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("doesn't grant group wheel") && n.contains("commented out") && n.contains("visudo")), "{:?}", p.notes);
        let p = set_groups(&ctx, "bob", "wheel").unwrap();
        assert!(p.notes.iter().any(|n| n.contains("doesn't grant group wheel")), "{:?}", p.notes);
        arch.write_atomic("/etc/sudoers.d/wheel", b"%wheel ALL=(ALL:ALL) ALL\n", 0o440, None).unwrap();
        let p = add_user(&Ctx::fake(arch.clone(), Family::Arch, &[]), "carol", "", "", "", true).unwrap();
        assert!(p.notes.iter().any(|n| n == "carol can run commands as root with sudo (group wheel)"), "{:?}", p.notes);
        for r in [deb, arch] {
            let _ = std::fs::remove_dir_all(&r.0);
        }
    }

    /// A temporary root for the guard of the last administrator, `more` over the usual files, and the SSH
    /// server's settings there.
    fn admins(more: &[(&str, &str)]) -> Root {
        let mut files = vec![("/etc/passwd", PASSWD), ("/etc/group", GROUP), ("/etc/shells", "/bin/sh\n/bin/bash\n/usr/sbin/nologin\n"), ("/etc/login.defs", "UID_MIN 1000\n"), ("/etc/ssh/sshd_config", "UsePAM yes\n"), ("/usr/bin/sudo", ""), ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n%admins ALL=(ALL) ALL\n"), ("/bin/bash", ""), ("/bin/sh", "")];
        files.extend_from_slice(more);
        let root = tree("admins", &files);
        for sh in ["/bin/bash", "/bin/sh"] {
            std::fs::set_permissions(root.p(sh), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        root
    }
    const ADMINS_SSHD: &str = "port 22\npermitrootlogin prohibit-password\npubkeyauthentication yes\npasswordauthentication no\nusepam yes\nstrictmodes no\nauthorizedkeysfile .ssh/authorized_keys\n";
    /// Root's and bob's passwords, alice's: root's is locked.
    const LOCKED: &str = "root:*:20000::::::\nalice:$6$a$b:20000::::::\nbob:$6$c$d:20000::::::\n";

    /// A key as authorized_keys has it.
    fn a_key() -> String {
        format!("ssh-ed25519 {} root@admin\n", crate::sys::sshkeys::b64_encode(&[&[0, 0, 0, 11], &b"ssh-ed25519"[..], &[0, 0, 0, 32], &[7; 32]].concat()))
    }

    /// The last account that can become root isn't deleted, locked, given a shell that lets nobody in,
    /// expired or taken out of its group, and the refusal says why nobody else can. The guide promised
    /// this, and nothing looked.
    #[test]
    fn somebody_can_always_become_root() {
        use crate::sys::aging::{self, Aging};
        let key = a_key();
        // each change with its plan or refusal, and the plan of an expiry in the future
        type Tried = (Vec<(&'static str, Result<Plan, String>)>, Plan);
        // (files on top of the usual ones, an account file's text changed)
        let tried = |shadow: &str, group: &str, more: &[(&str, &str)]| -> Tried {
            let root = admins(&[&[("/etc/group", group), ("/etc/shadow", shadow)], more].concat());
            let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, ADMINS_SSHD)]);
            let age = Aging { last: Some(20_000), max: Some(99_999), ..Default::default() };
            let left = groups_of(&ctx, "alice").into_iter().filter(|g| g == "adm").collect::<Vec<_>>().join(",");
            let plans = vec![
                ("delete", delete_user(&ctx, "alice")),
                ("lock", lock_plan(&ctx, "alice", true)),
                ("groups", set_groups(&ctx, "alice", &left)),
                ("shell", set_shell(&ctx, "alice", "/usr/sbin/nologin")),
                ("expire", aging::plan(&ctx, "alice", &age, &Aging { expire: Some(20_100), ..age.clone() }, false, 20_200, "root")),
                ("run out", aging::plan(&ctx, "alice", &age, &Aging { max: Some(90), inactive: Some(5), ..age.clone() }, false, 20_200, "root")),
            ];
            let later = aging::plan(&ctx, "alice", &age, &Aging { expire: Some(20_300), ..age.clone() }, false, 20_200, "root").unwrap();
            let harmless = [set_groups(&ctx, "alice", "sudo,adm,team,admins"), set_shell(&ctx, "alice", "/bin/sh"), delete_user(&ctx, "bob"), lock_plan(&ctx, "bob", true)];
            for p in harmless.into_iter().flatten() {
                assert!(!p.notes.iter().any(|n| n.contains("become root")), "{:?}", p.notes);
            }
            let _ = std::fs::remove_dir_all(&root.0);
            (plans, later)
        };
        let refused = |what: &str, r: &Tried, why: &str| {
            for (how, p) in &r.0 {
                let e = p.as_ref().err().unwrap_or_else(|| panic!("{what}: {how} is offered"));
                assert!(e.contains("nobody could become root here afterwards") && e.contains(why), "{what}, {how}: {e}");
            }
            assert!(r.1.notes[0].contains("nobody else can become root here: from 2025-07-31"), "{what}: {:?}", r.1.notes);
        };
        let offered = |what: &str, r: &Tried| {
            for (how, p) in &r.0 {
                let p = p.as_ref().unwrap_or_else(|e| panic!("{what}, {how}: {e}"));
                assert!(!p.notes.iter().any(|n| n.contains("become root")), "{what}, {how}: {:?}", p.notes);
            }
        };
        let (locked, open) = (LOCKED, "root:$6$r$s:20000::::::\nalice:$6$a$b:20000::::::\nbob:$6$c$d:20000::::::\n");
        refused("alice alone", &tried(locked, GROUP, &[]), "root: it has no password that works");
        offered("root has a password", &tried(open, GROUP, &[]));
        offered("root has a key", &tried(locked, GROUP, &[("/root/.ssh/authorized_keys", key.as_str())]));
        let two = GROUP.replace("sudo:x:27:alice", "sudo:x:27:alice,bob");
        offered("bob is one as well", &tried(locked, &two, &[]));
        refused("bob has no password", &tried("root:*:20000::::::\nalice:$6$a$b:20000::::::\nbob:!:20000::::::\n", &two, &[]), "bob: sudo asks for a password, and it has none that works");
        // no sudo here: nobody loses anything
        let r = tried(locked, GROUP, &[("/etc/sudoers", "# nothing\n")]);
        offered("sudo gives nobody anything", &r);
        // accounts from a directory may: said, not refused. EL 8 and 9 name sss with no SSSD there, and one
        // whose only domain is this machine's own files knows nobody else
        let sss = ("/etc/nsswitch.conf", "passwd:     sss files systemd\n");
        let sssd = |domain: &str| format!("[sssd]\ndomains = corp\n[domain/corp]\nid_provider = {domain}\n");
        refused("no SSSD behind sss", &tried(locked, GROUP, &[sss]), "root: it has no password");
        refused("SSSD without a domain", &tried(locked, GROUP, &[sss, ("/etc/sssd/sssd.conf", "[sssd]\nservices = nss\n")]), "root: it has no password");
        refused("SSSD over the local files", &tried(locked, GROUP, &[sss, ("/etc/sssd/sssd.conf", &sssd("files"))]), "root: it has no password");
        for more in [("/etc/sssd/sssd.conf", sssd("ldap")), ("/etc/sssd/conf.d/corp.conf", sssd("ipa"))] {
            for (how, p) in &tried(locked, GROUP, &[sss, (more.0, &more.1)]).0 {
                assert!(p.as_ref().unwrap().notes.iter().any(|n| n.starts_with("CHECK FIRST") && n.contains("accounts from sss")), "{how}");
            }
        }
        // a password that expired so long ago that it can't be changed any more, and one that can
        refused("bob's is over", &tried("root:*:20000::::::\nalice:$6$a$b:20000::::::\nbob:$6$c$d:18000:0:90:7:30::\n", &two, &[]), "bob: its password expired, and the days");
        offered("bob's can be changed", &tried("root:*:20000::::::\nalice:$6$a$b:20000::::::\nbob:$6$c$d:18000:0:90:7:::\n", &two, &[]));
        offered("bob has to change it", &tried("root:*:20000::::::\nalice:$6$a$b:20000::::::\nbob:$6$c$d:0:0:90:7:30::\n", &two, &[]));
        // a group of one's own that sudoers names: deleting it takes the same from everybody in it
        let own = GROUP.replace("sudo:x:27:alice", "sudo:x:27:\nadmins:x:1600:alice");
        refused("a group of their own", &tried(locked, &own, &[]), "root: it has no password");
        let root = admins(&[("/etc/group", &own), ("/etc/shadow", locked)]);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        assert!(delete_group(&ctx, "admins").unwrap_err().contains("nobody could become root") && delete_group(&ctx, "team").is_ok());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// The guard of the last administrator: a change, and what it says to it, for each case that somebody
    /// found it wrong in. The account that is touched counts by its right alone, as nothing here shows every
    /// way in; one that is left needs a right and a way in, and what isn't known of either is said.
    #[test]
    fn the_last_administrators_truth_table() {
        enum Says {
            Nothing,
            /// In the preview, in red.
            Warns(&'static str),
            Refuses(&'static str),
        }
        use Says::*;
        type File = (&'static str, String);
        let may = |who: &str, what: &str| format!("Matching Defaults entries for {who} on web01:\n    env_reset, use_pty\n\nUser {who} may run the following commands on web01:\n    {what}\n");
        let not = |who: &str| format!("User {who} is not allowed to run sudo on web01.\n");
        let wrong = std::cell::RefCell::new(Vec::new());
        let root = admins(&[("/etc/shadow", LOCKED)]);
        // a change with these files for the usual ones, sshd's settings before those (None: there is no
        // sshd), and what sudo says of alice and of bob (empty: it doesn't answer)
        let complaints: std::cell::Cell<Option<&str>> = std::cell::Cell::new(None);
        let version = std::cell::Cell::new("Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5\n");
        let row = |what: &str, change: &str, files: &[&File], sshd: Option<&str>, sudo: [&str; 2], says: Says| {
            let usual: Vec<_> = files.iter().map(|(p, t)| {
                let (p, was) = (root.p(p), root.read_string(p));
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, t).unwrap();
                (p, was)
            }).collect();
            let own = ADMINS_SSHD.lines().filter(|l| !sshd.unwrap_or("").lines().any(|x| x.split(' ').next() == l.split(' ').next())).map(|l| format!("{l}\n")).collect::<String>();
            let settings = format!("{}{own}", sshd.unwrap_or(""));
            let mut cmds: Vec<_> = [("sudo -l -U alice", sudo[0]), ("sudo -l -U bob", sudo[1])].map(|(c, says)| (c, i32::from(says.is_empty()), says)).into();
            cmds.extend(sshd.map(|_| ("sshd -T", 0, settings.as_str())));
            cmds.push(("sudo -V", 0, version.get()));
            cmds.extend(complaints.get().map(|c| ("sudo -l -U root", 0, c)));
            let ctx = Ctx::fake(root.clone(), Family::Debian, &cmds);
            let r = match change {
                "delete" => delete_user(&ctx, "alice"),
                "nologin" => set_shell(&ctx, "alice", "/usr/sbin/nologin"),
                "lock" => lock_plan(&ctx, "alice", true),
                "no groups" => set_groups(&ctx, "alice", ""),
                "leave adm" => set_groups(&ctx, "alice", "sudo"),
                _ => set_groups(&ctx, "alice", "team"),
            };
            for (p, was) in usual.into_iter().rev() {
                was.map_or_else(|| std::fs::remove_file(&p), |t| std::fs::write(&p, t)).unwrap();
            }
            let r = r.map(|p| p.notes.into_iter().find(|n| n.contains("become root")));
            match (says, &r) {
                (Nothing, Ok(None)) => {}
                (Warns(w), Ok(Some(n))) if n.starts_with("CHECK FIRST") && n.contains(w) => {}
                (Refuses(w), Err(e)) if e.starts_with("refusing: nobody could become root here afterwards (") && e.contains(w) => {}
                _ => wrong.borrow_mut().push(format!("{what}, {change}: {r:?}")),
            }
        };
        let hashes = |alice: &str, bob: &str| ("/etc/shadow", format!("root:*:20000::::::\nalice:{alice}:20000::::::\nbob:{bob}:20000::::::\n"));
        let sudoers = |rules: &str| ("/etc/sudoers", format!("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n{rules}\n"));
        let conf = |block: &str| ("/etc/ssh/sshd_config", format!("UsePAM yes\n{block}\n"));
        let pam = |stack: &str| ("/etc/pam.d/sshd", format!("{stack}\n"));
        let near = |set: &str| conf(&format!("Match Address 192.0.2.0/24\n  {set}"));
        let hers = |options: &str| ("/home/alice/.ssh/authorized_keys", format!("{options}{}", a_key()));
        let his = |options: &str| ("/home/bob/.ssh/authorized_keys", format!("{options}{}", a_key()));
        const ROOT: &str = "root: it has no password that works, and over SSH it has no key";

        // ----- the account that is touched: alice has no password, and sudo asks her for none
        let (free, keyless) = (sudoers("alice ALL=(ALL) NOPASSWD: ALL"), hashes("!", "$6$c$d"));
        for change in ["delete", "nologin"] {
            let touched = |what: &str, files: &[&File], sshd: Option<&str>, says: Says| row(what, change, &[&[&free, &keyless], files].concat(), sshd, ["", ""], says);
            // how she logs in isn't seen, which proves nothing
            touched("no key", &[], Some(""), Refuses(ROOT));
            touched("no OpenSSH", &[], None, Refuses("root: it has no password that works, and over SSH there is no SSH server"));
            touched("other ways of sshd's", &[], Some("hostbasedauthentication yes\ngssapiauthentication yes\n"), Refuses(ROOT));
            // cloud-init's key for root only says which account to take
            let clouds = ("/root/.ssh/authorized_keys", format!("no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command=\"echo 'Please login as the user \\\"alice\\\" rather than the user \\\"root\\\".';echo;sleep 10;exit 142\" {}", a_key()));
            touched("a cloud's key for root", &[&hers(""), &clouds], Some("permitrootlogin prohibit-password\n"), Refuses("only says which other account to take"));
            // what isn't certain of her own login says nothing of the others
            touched("a limited key", &[&hers("from=\"192.0.2.7\" ")], Some(""), Refuses(ROOT));
            touched("a second factor", &[&hers("")], Some("authenticationmethods publickey,keyboard-interactive\n"), Refuses(ROOT));
            touched("RevokedKeys", &[&hers("")], Some("revokedkeys /etc/ssh/revoked\n"), Refuses(ROOT));
            touched("access.conf", &[&hers(""), &pam("account required pam_access.so"), &("/etc/security/access.conf", "-:bob:ALL\n".into())], Some(""), Refuses(ROOT));
            // shut for certain already: it takes nothing
            touched("her days are over", &[&("/etc/shadow", "root:*:20000::::::\nalice:!:18000:0:90:7:30::\n".into())], Some(""), Nothing);
            touched("no such shell", &[&("/etc/passwd", PASSWD.replace("alice:/bin/bash", "alice:/bin/gone"))], Some(""), Nothing);
            touched("DenyUsers", &[&hers("")], Some("denyusers alice\n"), Nothing);
            touched("DenyUsers, and a password", &[&hashes("$6$a$b", "!")], Some("denyusers alice\n"), Refuses(ROOT));
            touched("DenyUsers, and a token at the console", &[&("/etc/pam.d/login", "auth sufficient pam_u2f.so\nauth required pam_unix.so\n".into())], Some("denyusers alice\n"), Warns("root: it has no password"));
            touched("DenyUsers from one place", &[], Some("denyusers alice@192.0.2.1\n"), Refuses(ROOT));
            // (a list of others says less: a cloud's agent opens its account without sshd)
            touched("AllowUsers for others", &[], Some("allowusers bob\n"), Refuses("root: it has no password that works, and over SSH AllowUsers or AllowGroups doesn't let it in"));
            // no right to it, or one that isn't known
            touched("sudo asks for a password", &[&sudoers(""), &hers("")], Some(""), Nothing);
            touched("a rule for a host", &[&sudoers("alice web01=(ALL) NOPASSWD: ALL")], Some(""), Warns("Whether somebody can now isn't known here: alice: whether the sudo rule at /etc/sudoers:3"));
        }
        // a lock and a group take what they take, and nothing else
        let ssh = Some("");
        let none = ["", ""];
        row("no password to lock", "lock", &[&free, &hashes("*", "$6$c$d")], ssh, none, Nothing);
        row("her password was the way in", "lock", &[&free], ssh, none, Refuses("alice: it has no password that works, and over SSH it has no key"));
        row("a limited key as well", "lock", &[&free, &hers("from=\"192.0.2.7\" ")], ssh, none, Warns("alice: it has no password that works, and over SSH its key in /home/alice/.ssh/authorized_keys is limited (from)"));
        row("the right is her own", "no groups", &[&free, &keyless], ssh, none, Nothing);
        row("the right is a group's", "no groups", &[&sudoers("%sudo ALL=(ALL) NOPASSWD: ALL"), &keyless], ssh, none, Refuses(ROOT));
        // the groups she gets count as well
        row("another group's right", "sudo to team", &[&sudoers("%team ALL=(ALL) ALL")], ssh, none, Nothing);
        row("no right there", "sudo to team", &[], ssh, none, Refuses(ROOT));
        // adm isn't %admin's, and who may log in by a group is read, not guessed
        let alias = sudoers("User_Alias ADMINS = alice\nADMINS ALL=(ALL) NOPASSWD: ALL\n%admin ALL=(ALL) ALL");
        row("%admin", "leave adm", &[&alias], ssh, none, Nothing);
        row("AllowGroups sudo", "leave adm", &[&alias, &keyless, &hers("from=\"192.0.2.7\" ")], Some("allowgroups sudo\n"), none, Nothing);
        row("AllowGroups adm", "leave adm", &[&free, &keyless, &hers("")], Some("allowgroups adm\n"), none, Refuses("alice: it has no password that works, and over SSH AllowUsers or AllowGroups doesn't let it in"));
        let adm = ("/etc/sudoers", "User_Alias ADMINS = %adm, !bob\nADMINS ALL=(ALL) ALL\n".to_string());
        row("a rule about adm", "leave adm", &[&adm], ssh, [&may("alice", "(ALL) ALL"), &not("bob")], Warns("alice: whether the sudo rule at /etc/sudoers:2"));

        // ----- those who are left: bob is one by the files, and has no password
        let (bob, no_password) = (sudoers("bob ALL=(ALL) NOPASSWD: ALL"), hashes("$6$a$b", "!"));
        let left = |what: &str, files: &[&File], sshd: &str, says: Says| row(what, "delete", &[&[&bob, &no_password], files].concat(), Some(sshd), none, says);
        left("his key", &[&his("")], "", Nothing);
        // what may let him in all the same
        left("a place", &[&his("from=\"192.0.2.0/24\" ")], "", Warns("is limited (from)"));
        row("another SSH server", "delete", &[&bob, &no_password, &his("")], None, none, Warns("whether another server takes its key isn't known"));
        row("another SSH server, and no key", "delete", &[&bob, &no_password], None, none, Refuses("there is no SSH server"));
        left("a program with these arguments less", &[&sudoers("bob ALL=(ALL) NOPASSWD: ALL, !/usr/bin/passwd root*, !/usr/bin/su *"), &his("")], "", Nothing);
        left("a command", &[&his("command=\"/bin/x\" ")], "", Warns("is limited (command)"));
        left("an end", &[&his("expiry-time=\"99990101\" ")], "", Warns("is limited (expiry-time)"));
        left("a certificate", &[], "trustedusercakeys /etc/ssh/ca.pub\n", Warns("sshd takes a certificate as well"));
        left("a program that knows keys", &[], "authorizedkeyscommand /usr/bin/x\n", Warns("(authorizedkeyscommand /usr/bin/x)"));
        let userdb = "authorizedkeyscommand /usr/bin/userdbctl ssh-authorized-keys %u\n";
        left("a user record", &[&("/etc/userdb/bob.user", "{}".into())], userdb, Warns("(authorizedkeyscommand /usr/bin/userdbctl"));
        left("RevokedKeys", &[&his("")], "revokedkeys /etc/ssh/revoked\n", Warns("RevokedKeys"));
        left("a code", &[&his(""), &pam("auth required pam_google_authenticator.so")], "authenticationmethods publickey,keyboard-interactive\n", Warns("keyboard-interactive as well"));
        left("AllowUsers from one place", &[&his("")], "allowusers bob@192.0.2.*\n", Warns("from some places only"));
        left("a command for some", &[&his(""), &near("ForceCommand /bin/x")], "", Warns("a Match block sets forcecommand"));
        left("an account rule", &[&his(""), &pam("account required pam_custom.so")], "", Warns("pam_custom.so"));
        left("a module at the console", &[&("/etc/pam.d/login", "auth required pam_custom.so\n".into())], "", Warns("pam_custom.so in /etc/pam.d/login may take something else"));
        left("an empty password", &[&hashes("$6$a$b", "")], "", Warns("it has an empty password"));
        // what keeps him out for certain
        const BOB: &str = "bob: it has no password that works, and over SSH it has no key";
        left("no key", &[], "", Refuses(BOB));
        left("no user record", &[], userdb, Refuses(BOB));
        left("a key that ended", &[&his("expiry-time=\"20200101\" ")], "", Refuses("it ended on 20200101"));
        left("DenyUsers", &[&his("")], "denyusers bob\n", Refuses("DenyUsers or DenyGroups keeps it out"));
        left("AllowUsers", &[&his("")], "allowusers alice\n", Refuses("AllowUsers or AllowGroups doesn't let it in"));
        left("the kind of key", &[&his("")], "pubkeyacceptedalgorithms rsa-sha2-512\n", Refuses("of a kind sshd doesn't take here"));
        left("no such shell", &[&hashes("$6$a$b", "$6$c$d"), &("/etc/passwd", PASSWD.replace("bob:/bin/sh", "bob:/bin/gone"))], "", Refuses("bob: its shell /bin/gone isn't there"));
        left("the usual stacks", &[&("/etc/pam.d/login", "auth required pam_unix.so\nauth required pam_deny.so\n".into()), &("/etc/pam.d/sudo", "auth sufficient pam_sss.so\nauth required pam_unix.so\n".into())], "", Refuses(BOB));
        // a Match block counts where it can give what is missing, and only there
        let elsewhere = near("AuthorizedKeysFile /etc/ssh/keys/%u");
        left("a key elsewhere", &[&elsewhere, &("/etc/ssh/keys/bob", a_key())], "", Warns("it has no key; /etc/ssh/sshd_config:3: a Match block sets authorizedkeysfile"));
        left("no key there either", &[&elsewhere, &("/etc/ssh/keys/carol", a_key())], "", Refuses(BOB));
        left("a certificate there", &[&near("TrustedUserCAKeys /etc/ssh/ca.pub")], "", Warns("a Match block sets trustedusercakeys"));
        left("keys taken there", &[&his(""), &near("PubkeyAuthentication yes")], "pubkeyauthentication no\n", Warns("a Match block sets pubkeyauthentication yes"));
        left("fewer methods there", &[&his(""), &near("AuthenticationMethods publickey")], "authenticationmethods publickey,password\n", Warns("a Match block sets authenticationmethods publickey"));
        left("any method there", &[&his(""), &near("AuthenticationMethods any")], "authenticationmethods publickey,password\n", Warns("a Match block sets authenticationmethods any"));
        left("AllowUsers there", &[&his(""), &near("AllowUsers alice bob")], "allowusers alice\n", Warns("a Match block sets allowusers alice bob"));
        left("another AllowUsers there", &[&his(""), &near("AllowUsers carol")], "allowusers alice\n", Refuses("AllowUsers or AllowGroups doesn't let it in"));
        left("AllowUsers there, and denied", &[&his(""), &near("AllowUsers bob")], "denyusers bob\n", Refuses("DenyUsers or DenyGroups keeps it out"));
        left("methods there", &[&near("AuthenticationMethods publickey")], "", Refuses(BOB));
        left("a terminal there", &[&near("PermitTTY yes")], "", Refuses(BOB));
        left("root from there, with no key", &[&near("PermitRootLogin yes")], "permitrootlogin no\n", Refuses(ROOT));
        // and a module of PAM's where its yes is enough: no second factor, and nothing sshd doesn't ask for
        let (ask, code) = ("kbdinteractiveauthentication yes\n", "auth required pam_google_authenticator.so");
        left("a code besides", &[&pam(&format!("auth required pam_unix.so\n{code}"))], ask, Refuses(BOB));
        left("a code besides, and a key", &[&his(""), &pam(&format!("{code}\nauth required pam_unix.so"))], "authenticationmethods publickey,keyboard-interactive\n", Refuses("(AuthenticationMethods publickey,keyboard-interactive), and it has no password that works"));
        for stack in ["auth sufficient pam_yubico.so\nauth required pam_unix.so", "auth [success=1 default=ignore] pam_yubico.so\nauth requisite pam_unix.so\nauth required pam_permit.so"] {
            left(stack, &[&pam(stack)], ask, Warns("bob: it has no password that works, and over SSH it has no key, but pam_yubico.so in /etc/pam.d/sshd may take something else. Nobody else can (root: "));
            left(stack, &[&pam(stack)], "kbdinteractiveauthentication no\n", Refuses(BOB));
        }
        // sudo asks him for a password that he hasn't got, unless PAM takes something else for it
        let asked = sudoers("bob ALL=(ALL) ALL");
        left("asked for a password", &[&asked, &his("")], "", Refuses("bob: sudo asks for a password, and it has none that works"));
        left("an agent", &[&asked, &his(""), &("/etc/pam.d/sudo", "auth sufficient pam_ssh_agent_auth.so\nauth required pam_unix.so\n".into())], "", Warns("pam_ssh_agent_auth.so in /etc/pam.d/sudo"));
        for (defaults, says) in [
            ("Defaults:bob !authenticate", Nothing),
            ("Defaults:%sudo, bob !authenticate\nDefaults:alice authenticate", Nothing),
            ("Defaults !authenticate\nDefaults:bob authenticate", Refuses("bob: sudo asks for a password, and it has none that works")),
            ("Defaults:bob !authenticate\nDefaults authenticate", Refuses("bob: sudo asks for a password, and it has none that works")),
            ("Defaults:alice !authenticate", Refuses("bob: sudo asks for a password, and it has none that works")),
            ("Defaults@web01 !authenticate", Warns("whether sudo asks it for one")),
            ("User_Alias OPS = bob\nDefaults:OPS !authenticate", Warns("whether sudo asks it for one")),
        ] {
            left(defaults, &[&sudoers(&format!("bob ALL=(ALL) ALL\n{defaults}")), &his("")], "", says);
        }
        let asks = || Refuses("bob: sudo asks for a password, and it has none that works");
        // his rule's own tag decides over Defaults, whoever they are for
        for (rules, says) in [
            ("Defaults:bob !authenticate\nbob ALL=(ALL) PASSWD: ALL", asks()),
            ("Defaults !authenticate\nbob ALL=(ALL) NOPASSWD: /usr/bin/lp, PASSWD: ALL", asks()),
            ("Defaults !authenticate\nbob ALL=(ALL) ALL\nALL ALL=(ALL:ALL) PASSWD: ALL", asks()),
            ("Defaults:bob authenticate\nbob ALL=(ALL) NOPASSWD: ALL", Nothing),
            // but nothing over the group that is never asked, where that is certain
            ("Defaults exempt_group=team\nbob ALL=(ALL) PASSWD: ALL", Nothing),
            ("Defaults exempt_group=\"team\"\nDefaults authenticate\nbob ALL=(ALL) ALL", Nothing),
            ("Defaults exempt_group=team\nDefaults !exempt_group\nbob ALL=(ALL) ALL", Warns("whether sudo asks it for one")),
            ("Defaults:bob exempt_group=team\nbob ALL=(ALL) ALL", Warns("whether sudo asks it for one")),
            ("Defaults exempt_group=TEAM\nbob ALL=(ALL) ALL", Warns("whether sudo asks it for one")),
            ("Defaults exempt_group=adm\nbob ALL=(ALL) ALL", asks()),
            // those for commands come behind the others, wherever they stand; one for a single program is about no other
            ("Defaults!ALL authenticate\nDefaults:bob !authenticate\nbob ALL=(ALL) ALL", Warns("whether sudo asks it for one")),
            ("Defaults !authenticate\nCmnd_Alias PW = /usr/bin/passwd\nDefaults!PW, /usr/bin/id authenticate\nbob ALL=(ALL) ALL", Nothing),
            ("Defaults!/usr/bin/id !authenticate\nbob ALL=(ALL) ALL", asks()),
            ("Defaults !authenticate\nDefaults!/usr/bin/bash authenticate\nbob ALL=(ALL) ALL", Warns("whether sudo asks it for one")),
            // a name sudo doesn't take for an alias
            ("Cmnd_Alias ALL = /usr/bin/lp\nbob ALL=(ALL) NOPASSWD: ALL", Nothing),
            ("bob ALL=(root) NOPASSWD: sha256:0a1b= /usr/bin/bash", Warns("whether the sudo rule at /etc/sudoers:3")),
            ("Cmnd_Alias NOTHING = !ALL\nbob ALL=(ALL) NOPASSWD: !NOTHING", Warns("whether the sudo rule at /etc/sudoers:4")),
            ("Cmnd_Alias SHELLS = /usr/bin/bash\nbob ALL=(ALL) NOPASSWD: ALL, !SHELLS", Warns("whether the sudo rule at /etc/sudoers:4")),
        ] {
            left(rules, &[&sudoers(rules), &his(""), &("/etc/group", "root:x:0:\nsudo:x:27:alice\nadm:x:4:alice\nteam:x:1002:bob\nalice:x:1000:\nbob:x:1001:\n".into())], "", says);
        }
        // what a password is good for, where the rule itself isn't resolved: nothing, or the right to it
        for (tag, says) in [("NOPASSWD: ", Nothing), ("", Warns("CHECK FIRST"))] {
            row(&format!("a shell by an alias, {tag}"), "lock", &[&sudoers(&format!("Cmnd_Alias ADM = /usr/bin/bash\nalice ALL=(root) {tag}ADM")), &("/etc/group", "root:x:0:\nsudo:x:27:\nalice:x:1000:\nbob:x:1001:\n".into()), &hashes("$6$a$b", "!"), &hers("")], Some(""), none, says);
        }
        // Defaults about other hosts, other targets and single programs are about nothing here
        let has = hashes("$6$a$b", "$6$a$b");
        let name = ("/proc/sys/kernel/hostname", "web01\n".to_string());
        for (rules, says) in [
            ("Defaults@db99 rootpw", Nothing),
            ("Defaults>postgres, _x targetpw", Nothing),
            ("Defaults!/usr/bin/id rootpw", Nothing),
            ("Defaults@web01 rootpw", Warns("for its own password or for root's")),
            ("Defaults@WEB01.example rootpw", Warns("for its own password or for root's")),
            ("Defaults@10.0.0.1 rootpw", Warns("for its own password or for root's")),
            ("Host_Alias DB = db99\nDefaults@DB rootpw", Warns("for its own password or for root's")),
            ("Defaults>root rootpw", Warns("for its own password or for root's")),
            ("Defaults>#0 rootpw", Warns("for its own password or for root's")),
            ("Defaults>postgres runas_default=daemon", Nothing),
        ] {
            left(rules, &[&sudoers(&format!("bob ALL=(ALL) ALL\n{rules}")), &has, &name], "", says);
        }
        // whose a command without a (user) is: root's, but where that is set otherwise for some
        left("another target for him", &[&sudoers("bob ALL=NOPASSWD: ALL\nDefaults:bob runas_default=daemon"), &his("")], "", Warns("whether the sudo rule at"));
        let wrong_there = may("bob", "(root) NOPASSWD: ALL");
        row("and what sudo -l says of it", "delete", &[&sudoers("bob ALL=NOPASSWD: ALL\nDefaults:bob runas_default=daemon"), &no_password, &his("")], Some(""), ["", &wrong_there], Warns("whether the sudo rule at"));
        row("another target for others", "delete", &[&sudoers("bob ALL=NOPASSWD: ALL\nDefaults:carol runas_default=daemon"), &no_password, &his("")], Some(""), ["", &wrong_there], Nothing);
        left("another target for all", &[&sudoers("bob ALL=NOPASSWD: ALL\nDefaults runas_default=daemon"), &his("")], "", Refuses(ROOT));
        left("ALL but one by its checksum", &[&sudoers("bob ALL=(ALL) NOPASSWD: ALL, sha256:0a !ALL"), &his("")], "", Warns("whether the sudo rule at"));
        // sudo-rs knows neither setting, and one that doesn't say what it is may be that one
        for v in ["sudo-rs 0.2.13-0ubuntu1.3\n", ""] {
            version.set(v);
            let rs = !v.is_empty();
            for rules in ["Defaults:bob !authenticate", "Defaults !authenticate", "Defaults exempt_group=bob"] {
                left(&format!("{v}{rules}"), &[&sudoers(&format!("bob ALL=(ALL) ALL\n{rules}")), &his("")], "", Warns("whether sudo asks it for one"));
            }
            left(v, &[&sudoers("bob ALL=(ALL) NOPASSWD: ALL"), &his("")], "", if rs { Warns("whether sudo-rs takes the rules") } else { Nothing });
            // it says itself which rules it takes, and it never takes a line with a checksum or a setting it doesn't know
            let bobs = |rules: &str, says: &str, want: Says| row(&format!("{v}{rules}"), "delete", &[&sudoers(rules), &has], Some(""), [&may("alice", "(ALL : ALL) ALL"), says], want);
            let all = may("bob", "(ALL : ALL) ALL");
            bobs("bob ALL=(ALL:ALL) ALL", &all, Nothing);
            bobs("bob ALL=(ALL:ALL) ALL, NOPASSWD: sha256:0a /usr/bin/id", &not("bob"), Refuses(ROOT));
            bobs("bob ALL=(ALL:ALL) ALL\nDefaults:bob logfile=/x, rootpw", &all, Warns("for its own password or for root's"));
            bobs("bob ALL=ALL\nDefaults:bob runas_default=daemon", &may("bob", "(root) ALL"), if rs { Nothing } else { Warns("CHECK FIRST") });
            bobs("bob ALL=(ALL:ALL) ALL\nDefaults:bob runaspw", &all, Warns("for its own password or for root's"));
            bobs("bob ALL=(ALL:ALL) ALL\nDefaults:bob rootpw", &all, Refuses("bob: sudo asks for root's password"));
            // sudo-rs passes over the whole line: her password may be the one it asks for
            for change in ["delete", "lock"] {
                row(&format!("{v}rootpw beside it"), change, &[&sudoers("alice ALL=(ALL) ALL\nDefaults:alice !authenticate, rootpw"), &hashes("$6$a$b", "!")], Some(""), none, Warns("CHECK FIRST"));
            }
        }
        // where it says which lines it passes over, the others are what they are for sudo
        version.set("sudo-rs 0.2.13-0ubuntu1.3\n");
        for (rules, says, want) in [
            ("bob ALL=(ALL) ALL", "User root may run the following commands on web01:\n    (ALL : ALL) ALL\n", Nothing),
            ("bob ALL=(ALL) ALL\nDefaults:bob rootpw", "", Refuses("bob: sudo asks for root's password")),
            ("bob ALL=(ALL) ALL\nDefaults:bob logfile=/x, rootpw", "/etc/sudoers:4:14: unknown setting: 'logfile'\nDefaults:bob logfile=/x, rootpw\n             ^~~~~~~~\n", Nothing),
            ("bob ALL=(ALL) ALL, NOPASSWD: sha256:0a /usr/bin/id", "/etc/sudoers:3:30: digest specifications are not supported\n", Refuses(ROOT)),
            ("Defaults runas_default=daemon\nbob ALL=ALL", "/etc/sudoers:3:10: unknown setting: 'runas_default'\n", Nothing),
            ("bob ALL = \\\n (ALL) ALL, \\\n sha256:0a /usr/bin/id", "/etc/sudoers:5:2: digest specifications are not supported\n", Refuses(ROOT)),
            // anything else it says leaves its rules open
            ("bob ALL=(ALL) LOG_OUTPUT: ALL", "/etc/sudoers:3:15: this tag is ignored by sudo-rs\n", Warns("whether sudo-rs takes the rules")),
        ] {
            complaints.set(Some(says));
            left(rules, &[&sudoers(rules), &has], "", want);
        }
        complaints.set(Some("/etc/sudoers:3:10: unknown setting: 'x'\n"));
        // a file that is included twice, and complained of twice: his rule stays, and sudo-rs does ask him
        complaints.set(Some("/etc/sudoers.d/x:3:15: unknown setting: 'authenticate'\n/etc/sudoers.d/x:3:15: unknown setting: 'authenticate'\n"));
        let twice = ("/etc/sudoers.d/x", "# his\nbob ALL=(ALL) ALL\nDefaults:bob !authenticate\n".to_string());
        left("included twice", &[&sudoers("@includedir /etc/sudoers.d\n#includedir /etc/sudoers.d"), &twice, &his("")], "", Refuses("bob: sudo asks for a password, and it has none that works"));
        complaints.set(Some("/etc/sudoers:3:10: unknown setting: 'x'\n"));
        // a change to groups that sudoers names, with a rule of her own beside
        row("her own rule beside her groups", "no groups", &[&sudoers("alice ALL=(ALL) NOPASSWD: ALL"), &hashes("!", "!"), &hers("")], Some(""), none, Nothing);
        complaints.set(None);
        version.set("Sudo version 1.9.15p5\n");
        // where a file that is included isn't there, this sudo may go on, stop there, or run nothing
        for bobs in ["@include /none\nbob ALL=(ALL) ALL", "bob ALL=(ALL) ALL\n@include /none"] {
            let torn = ("/etc/sudoers", format!("root ALL=ALL\nalice ALL=(ALL) NOPASSWD: ALL\n{bobs}\n"));
            let hers = may("alice", "(ALL) NOPASSWD: ALL");
            row("a missing file, and he may not", "delete", &[&torn, &has], Some(""), [&hers, &not("bob")], Refuses(ROOT));
            row("a missing file, and he may", "delete", &[&torn, &has], Some(""), [&hers, &may("bob", "(ALL) ALL")], Nothing);
            row("a missing file, and no answer", "delete", &[&torn, &has], Some(""), [&hers, ""], Warns("whether the sudo rule at"));
        }
        // his password works, but sudo asks for root's
        left("root's password for him", &[&sudoers("bob ALL=(ALL) ALL\nDefaults:bob rootpw"), &has], "", Refuses("bob: sudo asks for root's password"));
        left("root's password for her", &[&sudoers("bob ALL=(ALL) ALL\nDefaults:alice targetpw"), &has], "", Nothing);
        left("root's password for some", &[&sudoers("bob ALL=(ALL) ALL\nUser_Alias OPS = bob\nDefaults:OPS targetpw"), &has], "", Warns("for its own password or for root's"));
        // single programs by an alias give nobody everything
        let print = "Cmnd_Alias PRINT = /usr/bin/lpadmin, /usr/bin/cancel : NET = /usr/sbin/ip\nALL ALL=(root) NOPASSWD: PRINT, NET";
        left("programs by an alias", &[&sudoers(print), &his("")], "", Refuses(ROOT));
        for more in ["Cmnd_Alias PRINT = /usr/bin/lpadmin, /bin/bash\nbob ALL=(root) NOPASSWD: PRINT", "Cmnd_Alias PRINT = /usr/bin/\nbob ALL=(root) NOPASSWD: PRINT", "Cmnd_Alias PRINT = NET : NET = ALL\nbob ALL=(root) NOPASSWD: PRINT", "Cmnd_Alias PRINT = /usr/bin/lpadmin, !/usr/bin/x\nbob ALL=(root) NOPASSWD: PRINT"] {
            left(more, &[&sudoers(more), &his("")], "", Warns("whether the sudo rule at /etc/sudoers:4 lets it"));
        }
        // sshd lets him not in, but it isn't the only server
        let dropbear = ("/proc/77/comm", "dropbear\n".to_string());
        left("another SSH server beside", &[&his(""), &dropbear], "allowgroups sftponly\n", Warns("another SSH server runs here (dropbear)"));
        left("another one, and no key", &[&dropbear], "allowgroups sftponly\n", Refuses("doesn't let it in"));
        left("another one, and an empty list of keys", &[&dropbear, &("/home/bob/.ssh/authorized_keys", "# none\n".into())], "allowgroups sftponly\n", Refuses("doesn't let it in"));

        // ----- the right to it, where the files leave it open: sudo is asked, and what it doesn't say is said
        for rules in ["User_Alias ADMINS = alice\nADMINS ALL=(ALL:ALL) ALL", "alice web01=(ALL:ALL) ALL", "Host_Alias WEB = web01, web02\nalice WEB=(ALL:ALL) ALL", "Runas_Alias OP = root\nalice ALL=(OP) ALL", "Cmnd_Alias EVERY = ALL\nalice ALL=(ALL) EVERY", "+admins ALL=(ALL) ALL", "%Adm ALL=(ALL) ALL", "Alice ALL=(ALL) ALL"] {
            let f = ("/etc/sudoers", format!("root ALL=(ALL:ALL) ALL\n{rules}\n"));
            let all = may("alice", "(ALL : ALL) ALL");
            row(rules, "delete", &[&f], ssh, [&all, &not("bob")], Refuses(ROOT));
            if !rules.contains("lice ") {
                row(rules, "delete", &[&f], ssh, [&all, &may("bob", "(root) NOPASSWD: ALL")], Nothing);
            }
            row(rules, "delete", &[&f], ssh, [&not("alice"), &not("bob")], Nothing);
            row(rules, "delete", &[&f], ssh, none, Warns("whether the sudo rule at /etc/sudoers:"));
        }
        let host = ("/etc/sudoers", "root ALL=ALL\nCmnd_Alias ADM = /usr/bin/lp -h x\\:631, ALL\nalice ALL=(root) NOPASSWD: ADM\n".to_string());
        for says in ["(root) NOPASSWD: /usr/bin/lp -h x:631, ALL", "(root) NOPASSWD: /usr/bin/lp -h x\\:631, ALL"] {
            row(says, "delete", &[&host], ssh, [&may("alice", says), &not("bob")], Refuses(ROOT));
        }
        row("a directory's rules", "delete", &[&("/etc/nsswitch.conf", "sudoers: files ldap\n".into()), &("/etc/sudoers", "root ALL=ALL\n".into())], ssh, none, Warns("sudo has rules from ldap as well"));
        // one that may be about anybody says nothing of those it isn't about
        let menu = ("/etc/sudoers", "User_Alias ADMINS = alice\nADMINS ALL=(ALL) ALL\n".to_string());
        row("an alias he isn't in", "delete", &[&menu, &no_password], ssh, [&may("alice", "(ALL) ALL"), &not("bob")], Refuses("(root: it has no password that works, and over SSH it has no key). First"));
        // the last rule about him decides, so one by an alias may bring the password back
        const OPEN: &str = "bob: whether the sudo rule at /etc/sudoers:5 lets it isn't known here";
        for (what, first, then, listed, says) in [
            ("a password again", "NOPASSWD: ALL", "ADMINS ALL=(ALL) ALL", "(ALL) NOPASSWD: ALL\n    (ALL) ALL", Refuses("bob: sudo asks for a password, and it has none that works")),
            ("a password again, or not", "NOPASSWD: ALL", "ADMINS ALL=(ALL) ALL", "", Warns(OPEN)),
            ("none any more", "ALL", "ADMINS ALL=(ALL) NOPASSWD: ALL", "(ALL) ALL\n    (ALL) NOPASSWD: ALL", Nothing),
            ("none any more, or not", "ALL", "ADMINS ALL=(ALL) NOPASSWD: ALL", "", Warns(OPEN)),
            ("none in both", "NOPASSWD: ALL", "ADMINS ALL=(ALL) NOPASSWD: ALL", "", Nothing),
            ("some commands, the others stay", "NOPASSWD: ALL", "bob ALL=(root) /usr/local/bin/*, /bin/bash, sudoedit /etc/motd", "", Nothing),
            ("within one rule", "NOPASSWD: ALL, PASSWD: SHELLS", "", "(ALL) NOPASSWD: ALL, PASSWD: /bin/sh, /bin/bash", Nothing),
        ] {
            let rules = sudoers(&format!("bob ALL=(ALL) {first}\nUser_Alias ADMINS = bob, carol\n{then}"));
            let listed = if listed.is_empty() { String::new() } else { may("bob", listed) };
            row(what, "delete", &[&rules, &no_password, &his("")], ssh, ["", &listed], says);
        }
        let _ = std::fs::remove_dir_all(&root.0);
        assert!(wrong.borrow().is_empty(), "{:#?}", wrong.borrow());
    }

    /// Accounts that a rule may be about are all asked about, not the first twenty.
    #[test]
    fn sudo_is_asked_about_each_account() {
        let some = |f: &dyn Fn(usize) -> String| (0..25).map(f).collect::<String>();
        let root = admins(&[
            ("/etc/passwd", &format!("{PASSWD}{}", some(&|i| format!("w{i}:x:{0}:{0}::/home/w{i}:/bin/bash\n", 2000 + i)))),
            ("/etc/shadow", &format!("{LOCKED}{}", some(&|i| format!("w{i}:$6$a$b:20000::::::\n")))),
            ("/etc/sudoers", "Cmnd_Alias MENU = /usr/bin/menu\n%sudo ALL=(ALL) ALL\nALL ALL=(root) NOPASSWD: MENU\n"),
        ]);
        let names: Vec<String> = ["alice", "bob"].map(String::from).into_iter().chain((0..25).map(|i| format!("w{i}"))).collect();
        let says: Vec<(String, String)> = names.iter().map(|n| (format!("sudo -l -U {n}"), format!("User {n} may run the following commands on web01:\n{}    (root) NOPASSWD: /usr/bin/menu\n", if n == "alice" { "    (ALL) ALL\n" } else { "" }))).collect();
        let cmds: Vec<(&str, i32, &str)> = says.iter().map(|(c, o)| (c.as_str(), 0, o.as_str())).chain([("sshd -T", 0, ADMINS_SSHD)]).collect();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &cmds);
        assert!(delete_user(&ctx, "alice").unwrap_err().contains("nobody could become root here afterwards (root: ") && delete_user(&ctx, "w3").is_ok());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// An administrator with a key and no password, as on a cloud image: a password that has to be changed
    /// shuts the account, as nobody can give the old one. For the last one that is refused, or said with
    /// its day; another change of the same account isn't. Taking her out of a group no rule names takes
    /// nothing.
    #[test]
    fn an_admin_with_a_key_only_keeps_getting_in() {
        use crate::sys::aging::{self, Aging};
        let key = a_key();
        let root = admins(&[("/etc/shadow", "root:*:20000::::::\nalice:!:20000:0:99999:7:::\nbob:$6$c$d:20000::::::\n"), ("/etc/sudoers", "root ALL=(ALL:ALL) ALL\nalice ALL=(ALL) NOPASSWD: ALL\n"), ("/home/alice/.ssh/authorized_keys", &key)]);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, ADMINS_SSHD)]);
        let cur = Aging { last: Some(20_000), min: Some(0), max: Some(99_999), warn: Some(7), ..Default::default() };
        let plan = |who: &str, new: &Aging, force: bool| aging::plan(&ctx, who, &cur, new, force, 20_200, "root");
        let says = |p: &Plan, what: &str| p.notes.iter().any(|n| n.contains(what));
        for (new, force) in [(cur.clone(), true), (Aging { max: Some(90), ..cur.clone() }, false), (Aging { max: Some(90), inactive: Some(400), ..cur.clone() }, false)] {
            assert!(plan("alice", &new, force).unwrap_err().contains("nobody could become root here afterwards"), "{new:?} {force}");
        }
        let later = plan("alice", &Aging { max: Some(300), ..cur.clone() }, false).unwrap();
        assert!(says(&later, "from 2025-08-01 on nobody could") && says(&later, "from 2025-08-01 on each login, by SSH key too, asks for the old one"), "{:?}", later.notes);
        assert!(!says(&plan("alice", &Aging { warn: Some(14), ..cur.clone() }, false).unwrap(), "become root"));
        // bob has a password, and can change it
        assert!(!says(&plan("bob", &Aging { max: Some(90), ..cur.clone() }, true).unwrap(), "asks for the old one"));
        assert!(set_groups(&ctx, "alice", "sudo").unwrap().notes.iter().all(|n| !n.contains("become root")));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Thousands of local accounts, as on a mail server: the account files are read once, not once for each.
    #[test]
    fn the_guard_is_quick_with_many_accounts() {
        let some = |f: &dyn Fn(usize) -> String| (0..8000).map(f).collect::<String>();
        let root = admins(&[
            ("/etc/passwd", &format!("{PASSWD}{}", some(&|i| format!("u{i}:x:{0}:{0}::/home/u{i}:/bin/bash\n", 2000 + i)))),
            ("/etc/group", &format!("{GROUP}mail:x:1900:{}\n{}", some(&|i| format!("u{i},")), some(&|i| format!("u{i}:x:{}:\n", 2000 + i)))),
            ("/etc/shadow", &format!("{LOCKED}{}", some(&|i| format!("u{i}:!:20000::::::\n")))),
        ]);
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("sshd -T", 0, ADMINS_SSHD)]);
        // (the processor's time: on a busy machine the clock on the wall says little)
        let from = crate::sys::conns::worked();
        assert!(delete_user(&ctx, "alice").unwrap_err().contains("nobody could become root") && delete_user(&ctx, "u77").is_ok() && delete_group(&ctx, "mail").is_ok());
        let took = crate::sys::conns::worked() - from;
        assert!(took.as_secs() < 5, "{took:?}");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Name rules, the admin group, useradd's exact command and undo, refusals, gpasswd's
    /// differences, shells and groups.
    #[test]
    fn accounts() {
        let ctx = users();
        assert!(valid_name("carol") && valid_name("_svc") && !valid_name("Carol") && !valid_name("1x") && !valid_name("a b") && !valid_name(""));
        assert_eq!(admin_group(&ctx), "sudo");
        assert_eq!(groups_of(&ctx, "alice"), ["sudo", "adm"]);
        let p = add_user(&ctx, "carol", "Carol C", "/usr/bin/fish", "adm", true).unwrap();
        assert!(matches!(&p.steps[0], Step::SnapshotLines { path, name, group: false } if path == "/etc/passwd" && name == "carol"));
        let Some(Step::Run { argv, undo: Some(u) }) = p.steps.last() else { panic!() };
        assert_eq!(argv.join(" "), "useradd --create-home --shell /usr/bin/fish --comment Carol C --groups adm,sudo -- carol");
        assert_eq!(u.join(" "), format!("sh -c {UNDO_USERADD} sh carol"));
        // no sudoers here and no sudo program: the note says so instead of promising sudo
        assert!(p.notes.iter().any(|n| n.contains("sudo isn't installed")), "{:?}", p.notes);
        assert!(add_user(&ctx, "alice", "", "", "", false).is_err() && add_user(&ctx, "dave", "", "/bin/zsh", "", false).is_err() && add_user(&ctx, "dave", "", "", "nope", false).is_err());
        assert!(delete_user(&ctx, "root").is_err() && delete_user(&ctx, "bin").is_err());
        assert!(delete_user(&ctx, "bob").unwrap().steps.iter().any(|s| matches!(s, Step::Run { argv, undo: None } if argv.join(" ") == "userdel -- bob")));
        let g = set_groups(&ctx, "alice", "adm, team").unwrap();
        let cmds: Vec<String> = g.steps.iter().filter_map(|s| if let Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert_eq!(cmds, ["gpasswd --add alice team", "gpasswd --delete alice sudo"]);
        assert!(set_groups(&ctx, "alice", "sudo,adm").is_err(), "nothing changes");
        assert!(set_shell(&ctx, "bob", "/bin/bash").is_ok() && set_shell(&ctx, "bob", "/bin/sh").is_err() && set_shell(&ctx, "bob", "/tmp/x").is_err());
        assert!(add_group(&ctx, "ops").is_ok() && add_group(&ctx, "team").is_err());
        assert!(delete_group(&ctx, "team").is_ok() && delete_group(&ctx, "bob").is_err() && delete_group(&ctx, "adm").is_err());
    }

    /// The account files of [`users`], with a hash for alice and bob.
    fn with_shadow() -> Root {
        let root = users().root;
        for (f, t) in [("/etc/shadow", "root:*:1::::::\nalice:$y$a:20000:0:99999:7:::\nbob:$y$b:20001:0:99999:7:::\n"), ("/etc/gshadow", "root:*::\nsudo:*::alice\nadm:*::alice,bob\nalice:!::\nbob:!::\nteam:!::\n"), ("/etc/subuid", "alice:100000:65536\nbob:165536:65536\n"), ("/etc/subgid", "alice:100000:65536\nbob:165536:65536\n")] {
            root.write_atomic(f, t.as_bytes(), 0o640, None).unwrap();
        }
        root
    }

    /// Every account file's text, in [`ACCOUNT_FILES`]' order.
    fn account_files(root: &Root) -> Vec<String> {
        ACCOUNT_FILES.iter().map(|f| root.read_string(f).unwrap_or_default()).collect()
    }

    /// `text` with `line` at its end.
    fn append(root: &Root, file: &str, line: &str) {
        let t = root.read_string(file).unwrap_or_default();
        root.write_atomic(file, format!("{t}{line}\n").as_bytes(), 0o644, None).unwrap();
    }

    /// `plan` with commands that do to the files under `root` what the real tools do to /etc: userdel
    /// and groupdel take the lines and memberships of `name` away, useradd adds `lines`.
    fn on_tree(plan: &Plan, root: &Root, name: &str, lines: &[(&str, &str)]) -> Plan {
        let r = root.0.display();
        let del = format!("for f in passwd shadow group gshadow subuid subgid; do [ -e {r}/etc/$f ] || continue; sed -i -E -e '/^{name}:/d' -e 's/([:,]){name}(,|$)/\\1\\2/; s/,,/,/; s/:,/:/; s/,$//' {r}/etc/$f; done");
        let add = lines.iter().map(|(f, l)| format!("echo '{l}' >> {r}{f}")).collect::<Vec<_>>().join("; ");
        let mut p = plan.clone();
        for s in &mut p.steps {
            if let Step::Run { argv, undo } = s {
                *argv = owned(&["sh", "-c", if argv[0] == "useradd" { &add } else { &del }]);
                if let Some(u) = undo {
                    *u = owned(&["sh", "-c", &del]);
                }
            }
        }
        p
    }

    /// An account change rolled back with nothing else changed since: every file as it was, to the byte.
    /// With another account added, another password set or another group joined since, those stay, and the
    /// change's own account is put back as it was. (All of /etc/passwd and /etc/shadow was put back
    /// before: rolling back `user add alice` deleted bob, added after her.)
    #[test]
    fn rolling_back_one_account_leaves_the_others() {
        let carol = [("/etc/passwd", "carol:x:1002:1002::/home/carol:/bin/bash"), ("/etc/shadow", "carol:!:20900:0:99999:7:::"), ("/etc/group", "carol:x:1002:"), ("/etc/gshadow", "carol:!::"), ("/etc/subuid", "carol:231072:65536"), ("/etc/subgid", "carol:231072:65536")];
        let dave = [("/etc/passwd", "dave:x:1003:1003::/home/dave:/bin/bash"), ("/etc/shadow", "dave:$y$d:20900:0:99999:7:::"), ("/etc/group", "dave:x:1003:"), ("/etc/gshadow", "dave:!::"), ("/etc/subuid", "dave:296608:65536"), ("/etc/subgid", "dave:296608:65536")];
        let add_dave = |root: &Root| dave.iter().for_each(|(f, l)| append(root, f, l));
        // (the plan, whose account it is, what the files hold once dave came since and it is rolled back)
        for (what, name) in [("add", "carol"), ("delete", "bob"), ("password", "bob"), ("group", "team")] {
            for later in [false, true] {
                let root = with_shadow();
                let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
                let before = account_files(&root);
                let e = crate::engine::Engine::new(root.clone(), false);
                let plan = match what {
                    "add" => add_user(&ctx, name, "", "", "", false).unwrap(),
                    "delete" => delete_user(&ctx, name).unwrap(),
                    "group" => delete_group(&ctx, name).unwrap(),
                    _ => crate::sys::aging::password_plan(name),
                };
                let rec = e.apply(&on_tree(&plan, &root, name, &carol)).unwrap();
                if what == "password" {
                    // passwd runs once the change is recorded (Plan::then_run)
                    let t = root.read_string("/etc/shadow").unwrap().replace("bob:$y$b:20001:", "bob:$y$new:20900:");
                    root.write_atomic("/etc/shadow", t.as_bytes(), 0o640, None).unwrap();
                    e.terminal_done(&rec.id);
                }
                assert_ne!(account_files(&root), before, "{what}: the stand-in changes something");
                if later {
                    add_dave(&root);
                    let t = root.read_string("/etc/shadow").unwrap().replace("alice:$y$a:20000:", "alice:$y$a2:20901:");
                    root.write_atomic("/etc/shadow", t.as_bytes(), 0o640, None).unwrap();
                }
                e.rollback(&rec.id).unwrap_or_else(|x| panic!("{what}: {x}"));
                let sorted = |v: &[String]| v.iter().map(|t| { let mut l: Vec<String> = t.lines().map(str::to_string).collect(); l.sort(); l }).collect::<Vec<_>>();
                if later {
                    let want: Vec<String> = before.iter().zip(ACCOUNT_FILES).map(|(t, f)| format!("{}{}\n", t.replace("alice:$y$a:20000:", "alice:$y$a2:20901:"), dave.iter().find(|(d, _)| *d == f).unwrap().1)).collect();
                    assert_eq!(sorted(&account_files(&root)), sorted(&want), "{what}: dave and alice's new password stay");
                } else {
                    assert_eq!(account_files(&root), before, "{what}: nothing else changed, so exactly as before");
                }
                let _ = std::fs::remove_dir_all(&root.0);
            }
        }
    }

    /// What can't be put back is refused before anything is touched, saying why: the name taken again,
    /// the user ID or the subordinate IDs given to somebody else, the account deleted since.
    #[test]
    fn an_account_that_no_longer_fits_is_refused() {
        for (what, since, says) in [
            ("delete", vec![("/etc/passwd", "bob:x:1005:1005::/home/bob:/bin/bash")], "bob exists again"),
            ("delete", vec![("/etc/passwd", "dave:x:1001:1001::/home/dave:/bin/bash")], "the user ID 1001 belongs to dave now"),
            ("delete", vec![("/etc/group", "ops:x:1001:")], "the group ID 1001 belongs to ops now"),
            ("password", vec![], "bob is gone"),
        ] {
            let root = with_shadow();
            let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
            let e = crate::engine::Engine::new(root.clone(), false);
            let plan = if what == "delete" { delete_user(&ctx, "bob").unwrap() } else { crate::sys::aging::password_plan("bob") };
            let rec = e.apply(&on_tree(&plan, &root, "bob", &[])).unwrap();
            for (f, l) in &since {
                append(&root, f, l);
            }
            if what == "password" {
                root.write_atomic("/etc/shadow", b"root:*:1::::::\nalice:$y$a:20000:0:99999:7:::\n", 0o640, None).unwrap();
            }
            let now = account_files(&root);
            let err = e.rollback(&rec.id).unwrap_err();
            assert!(err.contains(says) && err.contains("nothing was changed"), "{what}: {err}");
            assert_eq!(account_files(&root), now, "{what}: untouched");
            assert!(e.history()[0].undoable(), "{what}: it can be tried again");
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }

    /// useradd gives the next account the first free range of subordinate IDs, the one a deleted account
    /// had: the account comes back without it, and the rollback says so.
    #[test]
    fn a_subordinate_range_given_away_is_left_out() {
        let root = with_shadow();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let e = crate::engine::Engine::new(root.clone(), false);
        let before = account_files(&root);
        let rec = e.apply(&on_tree(&delete_user(&ctx, "bob").unwrap(), &root, "bob", &[])).unwrap();
        append(&root, "/etc/subuid", "dave:165536:65536");
        let err = e.rollback(&rec.id).unwrap_err();
        assert!(err.contains("/etc/subuid") && err.contains("165536:65536 belongs to dave now") && !err.contains("/etc/subgid"), "{err}");
        let mut want = before;
        want[4] = "alice:100000:65536\ndave:165536:65536\n".into();
        assert_eq!(account_files(&root), want);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A change recorded by 0.6.1 or older saved the account files whole: rolled back, they are as they were
    /// then, and who was added since stays.
    #[test]
    fn an_older_versions_account_change_deletes_nobody() {
        for later in [false, true] {
            let root = with_shadow();
            let before = account_files(&root);
            let e = crate::engine::Engine::new(root.clone(), false);
            // `user add carol` as 0.6.1 planned it
            let mut old = Plan::new("Add the user carol", "users");
            old.steps.extend(ACCOUNT_FILES.iter().map(|f| Step::Snapshot { path: f.to_string() }));
            old.steps.push(Step::run_undo(&["useradd", "--", "carol"], &["userdel", "--remove", "--", "carol"]));
            let mut old = on_tree(&old, &root, "carol", &[("/etc/passwd", "carol:x:1002:1002::/home/carol:/bin/bash")]);
            if let Some(Step::Run { undo: Some(u), .. }) = old.steps.last_mut() {
                u.extend(owned(&["sh", "carol"]));
            }
            let rec = e.apply(&old).unwrap();
            if later {
                append(&root, "/etc/passwd", "dave:x:1003:1003::/home/dave:/bin/bash");
                let mut want = before;
                want[0].push_str("dave:x:1003:1003::/home/dave:/bin/bash\n");
                e.rollback(&rec.id).unwrap();
                assert_eq!(account_files(&root), want);
            } else {
                e.rollback(&rec.id).unwrap();
                assert_eq!(account_files(&root), before);
            }
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }

    /// One line of an account file.
    fn line_of(root: &Root, file: &str, name: &str) -> String {
        root.read_string(file).unwrap().lines().find(|l| l.split(':').next() == Some(name)).unwrap_or("").to_string()
    }

    /// `rec`'s manifest as `f` makes it: one of an older version, or of a change that was cut off.
    fn rewrite(root: &Root, rec: &crate::engine::Record, f: impl Fn(&mut serde_json::Value)) {
        let file = format!("/var/lib/ctrlpanel/changes/{}/manifest.json", rec.id);
        let mut v = serde_json::from_str(&root.read_string(&file).unwrap()).unwrap();
        f(&mut v);
        root.write_atomic(&file, v.to_string().as_bytes(), 0o600, None).unwrap();
    }

    /// The panel died while the change's command ran: what it left isn't recorded, nor the command's undo.
    fn cut_off(v: &mut serde_json::Value, during: &str) {
        v["interrupted"] = during.into();
        let undo = v["undo"].as_array_mut().unwrap();
        undo.retain(|u| u.get("Run").is_none() && u.get("Irreversible").is_none());
        for u in undo.iter_mut().filter_map(|u| u.as_object_mut()?.values_mut().next()?.as_object_mut()) {
            u.insert("sha256_after".into(), "".into());
            u.remove("after");
            u.remove("there");
        }
    }

    /// Somebody else changes an account while passwd waits for the new password: that is no part of this
    /// change, and stays. (All of /etc/shadow was taken for what the change left, and put back: an account
    /// made meanwhile lost its password, and another got its old one again.)
    #[test]
    fn what_others_change_while_a_password_is_typed_stays() {
        let root = with_shadow();
        let e = crate::engine::Engine::new(root.clone(), false);
        let rec = e.apply(&crate::sys::aging::password_plan("bob")).unwrap();
        let now = "root:*:1::::::\nalice:$y$a2:20900:0:99999:7:::\nbob:$y$new:20900:0:99999:7:::\ndave:$y$d:20900:0:99999:7:::\n";
        root.write_atomic("/etc/shadow", now.as_bytes(), 0o640, None).unwrap();
        e.terminal_done(&rec.id);
        e.rollback(&rec.id).unwrap();
        assert_eq!(root.read_string("/etc/shadow").unwrap(), now.replace("bob:$y$new:20900:", "bob:$y$b:20001:"));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// What somebody changed in the account since stays, and the rollback says so: a lock and an expiry when
    /// an older password goes back, a nologin shell when an older shell change does, an expiry when an
    /// older aging change does. Each let the account in again.
    #[test]
    fn what_was_changed_in_the_account_since_stays() {
        let aging = |root: &Root| {
            let cur = crate::sys::aging::parse(&root.read_string("/etc/shadow").unwrap(), "bob").unwrap();
            crate::sys::aging::plan(&Ctx::fake(root.clone(), Family::Debian, &[]), "bob", &cur, &crate::sys::aging::Aging { max: Some(30), ..cur.clone() }, false, 20900, "root").unwrap()
        };
        let sh = |r: &Root| Ctx::fake(r.clone(), Family::Debian, &[]);
        type Case<'a> = (&'a str, &'a dyn Fn(&Root) -> Plan, &'a str, [&'a str; 3], &'a [&'a str]);
        let cases: [Case; 3] = [
            ("password", &|_| crate::sys::aging::password_plan("bob"), "/etc/shadow", ["bob:$y$new:20900:0:99999:7:::", "bob:!$y$new:20900:0:99999:7::1:", "bob:!$y$b:20001:0:99999:7::1:"], &["the lock", "the expiry"]),
            ("shell", &|r| set_shell(&sh(r), "bob", "/usr/bin/fish").unwrap(), "/etc/passwd", ["bob:x:1001:1001::/home/bob:/usr/bin/fish", "bob:x:1001:1001::/home/bob:/usr/sbin/nologin", "bob:x:1001:1001::/home/bob:/usr/sbin/nologin"], &["the shell"]),
            ("aging", &aging, "/etc/shadow", ["bob:$y$b:20001:0:30:7:::", "bob:$y$b:20001:0:30:7::1:", "bob:$y$b:20001:0:99999:7::1:"], &["the expiry"]),
        ];
        for (what, plan, file, [made, since, want], says) in cases {
            let root = with_shadow();
            let e = crate::engine::Engine::new(root.clone(), false);
            let was = line_of(&root, file, "bob");
            let mut plan = plan(&root);
            let put = |line: &str| format!("sed -i 's|^bob:.*|{line}|' {}", root.p(file).display());
            for s in &mut plan.steps {
                if let Step::Run { argv, undo } = s {
                    *argv = owned(&["sh", "-c", &put(made)]);
                    if undo.is_some() {
                        *undo = Some(owned(&["sh", "-c", &put(&was)]));
                    }
                }
            }
            let rec = e.apply(&plan).unwrap();
            assert!(crate::util::run_owned(&owned(&["sh", "-c", &put(made)])).ok());
            e.terminal_done(&rec.id);
            assert_eq!(line_of(&root, file, "bob"), made);
            assert!(crate::util::run_owned(&owned(&["sh", "-c", &put(since)])).ok());
            let r = e.rollback(&rec.id);
            assert_eq!(line_of(&root, file, "bob"), want, "{what}: {r:?}");
            let err = r.unwrap_err();
            assert!(says.iter().all(|s| err.contains(s)) && err.contains("stay"), "{what}: {err}");
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }

    /// A deleted group comes back alone. The user of its name, whose own group it was once, has another
    /// password and shell since, or is gone: neither is this change's.
    #[test]
    fn a_deleted_group_comes_back_without_the_user_of_its_name() {
        for gone in [false, true] {
            let root = with_shadow();
            append(&root, "/etc/passwd", "team:x:1500:100::/home/team:/bin/bash");
            append(&root, "/etc/shadow", "team:$y$old:20000:0:99999:7:::");
            let e = crate::engine::Engine::new(root.clone(), false);
            let plan = Plan { steps: delete_group(&Ctx::fake(root.clone(), Family::Debian, &[]), "team").unwrap().steps, ..Plan::new("Delete the group team", "users") };
            let groupdel = format!("sed -i '/^team:/d' {0}/etc/group {0}/etc/gshadow", root.0.display());
            let mut plan = plan;
            for s in &mut plan.steps {
                if let Step::Run { argv, .. } = s {
                    *argv = owned(&["sh", "-c", &groupdel]);
                }
            }
            let rec = e.apply(&plan).unwrap();
            let edit = |f: &str, to: &str| { let t = root.read_string(f).unwrap().replace(&line_of(&root, f, "team"), to).replace("\n\n", "\n"); root.write_atomic(f, t.as_bytes(), 0o640, None).unwrap() };
            let (user, hash) = if gone { ("", "") } else { ("team:x:1500:100::/home/team:/usr/sbin/nologin", "team:!$y$new:20900:0:99999:7:::") };
            edit("/etc/passwd", user);
            edit("/etc/shadow", hash);
            e.rollback(&rec.id).unwrap();
            assert_eq!([line_of(&root, "/etc/passwd", "team"), line_of(&root, "/etc/shadow", "team"), line_of(&root, "/etc/group", "team"), line_of(&root, "/etc/gshadow", "team")], [user, hash, "team:x:1500:", "team:!::"]);
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }

    /// The panel was killed while the tool ran. Rolled back later, only that one account goes or comes
    /// back: the files were put back whole, and dave, added meanwhile, was gone. The copies it had
    /// itself used aren't pointed to as if somebody had to put them back by hand.
    #[test]
    fn a_change_that_was_cut_off_touches_no_other_account() {
        for (what, name) in [("add", "carol"), ("delete", "bob")] {
            let root = with_shadow();
            let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
            let e = crate::engine::Engine::new(root.clone(), false);
            let before = account_files(&root);
            let plan = if what == "add" { add_user(&ctx, name, "", "", "", false).unwrap() } else { delete_user(&ctx, name).unwrap() };
            let rec = e.apply(&on_tree(&plan, &root, name, &[("/etc/passwd", "carol:x:1002:1002::/home/carol:/bin/bash"), ("/etc/shadow", "carol:!:20900:0:99999:7:::"), ("/etc/group", "carol:x:1002:")])).unwrap();
            rewrite(&root, &rec, |v| cut_off(v, "the tool"));
            append(&root, "/etc/passwd", "dave:x:1003:1003::/home/dave:/bin/bash");
            append(&root, "/etc/shadow", "dave:$y$d:20900:0:99999:7:::");
            let err = e.rollback(&rec.id).unwrap_err();
            assert!(err.contains("cut off during") && !err.contains("is saved as"), "{what}: {err}");
            let want = [format!("{}dave:x:1003:1003::/home/dave:/bin/bash\n", before[0]), format!("{}dave:$y$d:20900:0:99999:7:::\n", before[1])];
            assert_eq!(account_files(&root)[..2], want, "{what}");
            assert_eq!(account_files(&root)[2..], before[2..], "{what}");
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }

    /// The records of 0.6.1 and older, which saved the files whole: rolled back, the one account the change
    /// was about is as it was before, and nobody else is touched. Bob, deleted since, had come back with
    /// his password, and alice, locked since, had been let in again with her old one.
    #[test]
    fn an_older_versions_change_is_rolled_back_alone() {
        let saved = |title: &str, files: &[&str], run: Step| Plan { steps: files.iter().map(|f| Step::Snapshot { path: f.to_string() }).chain([run]).collect(), ..Plan::new(title, "users") };
        let all = &ACCOUNT_FILES[..];
        let cases = [
            (saved("Delete the group team", all, Step::run(&["groupdel", "--", "team"])), "team", true),
            (saved("Add the user carol", all, Step::run_undo(&["useradd", "--", "carol"], &["userdel", "--remove", "--", "carol"])), "carol", true),
            (saved("Delete the user eve", all, Step::run(&["userdel", "--", "eve"])), "eve", true),
            // the check for su: its group is named by the command that takes it away
            (saved("su only for a group", &["/etc/group"], Step::run_undo(&["groupadd", "sugroup"], &["groupdel", "sugroup"])), "sugroup", true),
            (saved("Set the password of eve", &["/etc/shadow"], Step::run(&["true"])), "eve", true),
            // nobody can tell what this one did: refused, naming the copy
            (saved("Something else", &["/etc/passwd"], Step::run(&["userdel", "--", "eve"])), "eve", false),
        ];
        for (plan, name, known) in cases {
            let root = with_shadow();
            append(&root, "/etc/passwd", "eve:x:1004:1004::/home/eve:/bin/bash");
            append(&root, "/etc/shadow", "eve:$y$e:20001:0:99999:7:::");
            append(&root, "/etc/group", "eve:x:1004:");
            let e = crate::engine::Engine::new(root.clone(), false);
            let before = account_files(&root);
            let password = plan.title.starts_with("Set the password");
            let mut p = on_tree(&plan, &root, name, &[("/etc/passwd", "carol:x:1002:1002::/home/carol:/bin/bash"), ("/etc/group", "carol:x:1002:")]);
            if password {
                let today = crate::util::now_epoch() / 86400;
                p.steps.pop();
                p.steps.push(Step::run(&["sed", "-i", &format!("s/^eve:.y.e:20001:/eve:$y$new:{today}:/"), &root.p("/etc/shadow").to_string_lossy()]));
            }
            // the undo as those versions recorded it, for its name; the tool itself is a stand-in in the tree
            if let (Some(Step::Run { undo: Some(u), .. }), Some(Step::Run { undo: Some(old), .. })) = (p.steps.last_mut(), plan.steps.last()) {
                let tool = format!("/bin/{}", old[0]);
                root.write_atomic(&tool, format!("#!/bin/sh\n{}\n", u[2]).as_bytes(), 0o755, None).unwrap();
                *u = [&[root.p(&tool).to_string_lossy().into_owned()], &old[1..]].concat();
            }
            let rec = e.apply(&p).unwrap();
            // since: bob deleted, alice locked with a new password, dave added
            for f in ACCOUNT_FILES {
                let t: String = root.read_string(f).unwrap().lines().filter(|l| !l.starts_with("bob:")).map(|l| format!("{}\n", l.replace("alice,bob", "alice").replace("alice:$y$a:20000:", "alice:!$y$a2:20900:"))).collect();
                root.write_atomic(f, t.as_bytes(), 0o640, None).unwrap();
            }
            append(&root, "/etc/passwd", "dave:x:1003:1003::/home/dave:/bin/bash");
            let since = account_files(&root);
            let r = e.rollback(&rec.id);
            let now = account_files(&root);
            if !known {
                let err = r.unwrap_err();
                assert!(err.contains("0.orig") && err.contains("nothing was changed"), "{err}");
                assert_eq!(now, since);
                continue;
            }
            for (i, f) in ACCOUNT_FILES.iter().enumerate() {
                let split = |t: &str| -> (Vec<String>, Vec<String>) { t.lines().map(str::to_string).partition(|l| l.starts_with(&format!("{name}:"))) };
                assert_eq!(split(&now[i]).1, split(&since[i]).1, "{}: {f}: nobody else's lines change", plan.title);
                assert_eq!(split(&now[i]).0, split(&before[i]).0, "{}: {f}: its own are back ({r:?})", plan.title);
            }
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }

    /// Rolling back `user add` deletes the home directory only while it is as useradd made it (what
    /// /etc/skel holds); with anything in it since it stays, and the rollback says so. The preview says it
    /// beforehand.
    #[test]
    fn rolling_back_an_added_user_keeps_files_made_since() {
        let ctx = users();
        let p = add_user(&ctx, "carol", "", "", "", false).unwrap();
        assert!(p.notes.iter().any(|n| n.contains("home directory") && n.contains("rollback") && n.contains("stays")), "{:?}", p.notes);
        let Some(Step::Run { undo: Some(undo), .. }) = p.steps.last() else { panic!() };
        // a userdel that says how it was run, and a getent that knows carol's home
        let root = tree("undo-home", &[]);
        let (bin, home) = (root.p("/bin"), root.p("/home/carol"));
        std::fs::create_dir_all(&bin).unwrap();
        for (n, t) in [("userdel", format!("#!/bin/sh\necho \"$*\" > {}\n", root.p("/ran").display())), ("getent", format!("#!/bin/sh\necho \"carol:x:1002:1002::{}:/bin/bash\"\n", home.display()))] {
            std::fs::write(bin.join(n), t).unwrap();
            std::fs::set_permissions(bin.join(n), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        }
        let undo_it = || {
            let mut argv = vec!["env".to_string(), format!("PATH={}:/usr/sbin:/usr/bin:/sbin:/bin", bin.display())];
            argv.extend(undo.iter().cloned());
            let o = crate::util::run_owned(&argv);
            (std::fs::read_to_string(root.p("/ran")).unwrap(), o)
        };
        // as useradd makes it: a copy of /etc/skel, empty where there is none
        std::fs::create_dir_all(&home).unwrap();
        let _ = std::process::Command::new("cp").arg("-aT").arg("/etc/skel").arg(&home).status();
        let (ran, o) = undo_it();
        assert!(ran == "--remove -- carol\n" && o.ok(), "as made: {ran} {o:?}");
        std::fs::write(home.join("thesis.txt"), "years of work").unwrap();
        let (ran, o) = undo_it();
        assert_eq!(ran, "-- carol\n", "the account goes, its files don't");
        assert!(!o.ok() && o.reason().contains("stays"), "and it is said: {o:?}");
        for r in [&ctx.root, &root] {
            let _ = std::fs::remove_dir_all(&r.0);
        }
    }

    /// Installing what is installed already: refused where there is nothing newer, an upgrade that a
    /// rollback doesn't touch where there is. (The undo removed the package: installing openssh-server to
    /// get its update, then rolling that back, left no SSH server.)
    #[test]
    fn installing_what_is_installed_never_removes_it() {
        let q = "dpkg-query -W -f=${db:Status-Abbrev} -- sshd";
        let cmds = |status: &'static str, dry: &'static str| Ctx::fake(tree("inst", &[("/root/sshd.deb", "x")]), Family::Debian, &[("apt-get", 0, ""), (q, 0, status), ("apt-get -s install -- sshd", 0, dry), ("apt-get -s install -- /root/sshd.deb", 0, dry), ("dpkg-deb -f /root/sshd.deb Package Version", 0, "Package: sshd\nVersion: 2.0\n")]);
        let run = |p: &Plan| if let Step::Run { undo, .. } = &p.steps[0] { undo.clone() } else { panic!("{:?}", p.steps) };
        let none = cmds("ii ", "0 upgraded, 0 newly installed\n");
        assert!(install(&none, "sshd").unwrap_err().contains("installed already"));
        // a name another package answers to (dnf's vim is vim-enhanced): `dnf remove vim` would take that
        assert!(install(&cmds("", "0 upgraded, 0 newly installed\n"), "sshd").unwrap_err().contains("installed already"));
        let newer = cmds("ii ", "Inst sshd [1.0] (2.0 debian [amd64])\n");
        let p = install(&newer, "sshd").unwrap();
        assert!(run(&p).is_none() && p.title.starts_with("Upgrade") && p.notes.iter().any(|n| n.contains("can't")), "{p:?}");
        let f = install_file(&newer, "/root/sshd.deb").unwrap();
        assert!(run(&f).is_none() && !f.notes.iter().any(|n| n.contains("a rollback removes it")), "{f:?}");
        // not installed (never, or removed with its configuration left): the rollback removes it
        for s in ["", "rc "] {
            let new = cmds(s, "Inst sshd (2.0 debian [amd64])\n");
            assert_eq!(run(&install(&new, "sshd").unwrap()).unwrap().join(" "), "apt-get remove -y -- sshd");
            assert_eq!(run(&install_file(&new, "/root/sshd.deb").unwrap()).unwrap().join(" "), "apt-get remove -y -- sshd");
        }
        let rpm = Ctx::fake(tree("inst-rpm", &[]), Family::Rhel, &[("dnf install --assumeno sshd", 1, "Installing:\n sshd x86_64 2.0 r 1 M\nTransaction Summary\n"), ("rpm -q --whatprovides -- sshd", 0, "sshd-1.0\n")]);
        assert!(run(&install(&rpm, "sshd").unwrap()).is_none());
        let arch = Ctx::fake(tree("inst-arch", &[]), Family::Arch, &[("pacman -S --print --needed --print-format %n %v -- sshd", 0, "sshd 2.0\n"), ("pacman -Q -- sshd", 0, "sshd 1.0\n")]);
        assert!(run(&install(&arch, "sshd").unwrap()).is_none());
    }

    /// Locking a locked account, or unlocking one that isn't locked, is refused: neither changes anything,
    /// and rolling it back would unlock a locked account, or lock an open one.
    #[test]
    fn a_lock_that_changes_nothing_is_refused() {
        let root = users().root;
        root.write_atomic("/etc/shadow", b"alice:!$y$a:20000::::::\nbob:$y$b:20000::::::\nbin:!!:20000::::::\n", 0o640, None).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Rhel, &[]);
        assert!(lock_plan(&ctx, "alice", true).unwrap_err().contains("locked already"));
        assert!(lock_plan(&ctx, "bob", false).unwrap_err().contains("isn't locked"));
        assert!(lock_plan(&ctx, "bin", true).unwrap_err().contains("locked already"), "no password was ever set: nothing to put a ! in front of");
        assert!(lock_plan(&ctx, "bin", false).unwrap_err().contains("no password"));
        assert!(lock_plan(&ctx, "alice", false).is_ok() && lock_plan(&ctx, "bob", true).is_ok());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// fstab parsing (\040, swap counted as mounted), an add with mkdir, check, reload and mount,
    /// refusals, a removal that turns swap off, and findmnt's error counts.
    #[test]
    fn fstab_entries_and_plans() {
        let text = "# /etc/fstab\nUUID=abc / ext4 errors=remount-ro 0 1\n/swap.img none swap sw 0 0\n//nas/share /mnt/my\\040share cifs credentials=/root/c,nofail 0 0\n";
        let root = tree("fstab", &[("/etc/fstab", text)]);
        let ctx = Ctx::fake(root, Family::Debian, &[("findmnt --verify", 0, "\n0 parse errors, 0 errors, 1 warning\n"), ("systemctl", 0, "")]);
        let mounted: BTreeSet<String> = ["/".to_string(), "/swap.img".to_string()].into();
        let e = fstab(text, &mounted);
        assert_eq!(e.len(), 3);
        assert_eq!((e[2].target.as_str(), e[2].fstype.as_str(), e[2].mounted), ("/mnt/my share", "cifs", false));
        assert!(e[1].mounted, "active swap counts as mounted");
        let p = fstab_add(&ctx, "tmpfs", "/mnt/scratch", "tmpfs", "size=64m,nofail", true).unwrap();
        assert!(matches!(&p.steps[0], Step::Mkdir { path, .. } if path == "/mnt/scratch"));
        assert!(matches!(&p.steps[1], Step::Write { content, .. } if content.ends_with("tmpfs /mnt/scratch tmpfs size=64m,nofail 0 0\n")));
        assert!(matches!(&p.steps[2], Step::Check { argv } if argv[2].contains("-le 0")));
        // an entry already broken (Amazon Linux's LABEL=/ in a container) sets the bar: the change
        // may not add errors, but isn't blocked by that one
        let broken = Ctx::fake(tree("fstab-broken", &[("/etc/fstab", text)]), Family::Rhel, &[("findmnt --verify", 1, "/\n   [E] unreachable on boot required source: LABEL=/\n\n0 parse errors, 1 error, 0 warnings\n"), ("systemctl", 0, "")]);
        let p2 = fstab_add(&broken, "tmpfs", "/mnt/scratch", "tmpfs", "size=64m,nofail", false).unwrap();
        assert!(p2.steps.iter().any(|s| matches!(s, Step::Check { argv } if argv[2].contains("-le 1"))), "{:?}", p2.steps);
        assert!(matches!(p.steps.last(), Some(Step::Run { argv, .. }) if argv.join(" ") == "mount --target /mnt/scratch"));
        assert_eq!(p.after, [owned(&["systemctl", "daemon-reload"])]);
        assert!(fstab_add(&ctx, "UUID=x", "/", "ext4", "", false).is_err() && fstab_add(&ctx, "UUID=x", "rel", "ext4", "", false).is_err());
        assert!(fstab_remove(&ctx, &e[0]).is_err(), "the root file system stays");
        let r = fstab_remove(&ctx, &e[1]).unwrap();
        assert!(matches!(&r.steps[0], Step::Run { argv, .. } if argv.join(" ") == "swapoff /swap.img"));
        assert!(matches!(&r.steps[1], Step::Write { content, .. } if !content.contains("swap.img") && content.contains("my\\040share")));
        assert_eq!(fstab_errors("findmnt: x\n\n1 parse error, 3 errors, 3 warnings\n"), Some(4));
        assert_eq!(fstab_errors("\n0 parse errors, 0 errors, 0 warnings\n"), Some(0));
        assert!(mount_toggle(&e[1]).unwrap().title.starts_with("Turn off swap"));
    }

    /// Swap that is on counts as on however fstab names it: by UUID or label, as every installer writes it, or
    /// by a volume's name, where /proc/swaps has the kernel's /dev/dm-1.
    #[test]
    fn swap_is_known_by_every_name() {
        let root = tree("swap", &[
            ("/etc/fstab", "UUID=1-2 none swap sw 0 0\nLABEL=sw none swap sw 0 0\n/dev/mapper/vg-swap none swap sw 0 0\n/swap.img none swap sw 0 0\nUUID=9-9 none swap sw 0 0\nPARTUUID=\"p-1\" none swap sw 0 0\n"),
            ("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/dm-1 partition 1 0 -2\n/swap.img file 1 0 -3\n"),
            ("/proc/self/mounts", ""), ("/dev/dm-1", ""), ("/dev/sdb1", ""), ("/swap.img", ""),
        ]);
        for (l, t) in [("/dev/disk/by-uuid/1-2", "../../dm-1"), ("/dev/disk/by-label/sw", "../../dm-1"), ("/dev/mapper/vg-swap", "../dm-1"), ("/dev/disk/by-uuid/9-9", "../../sdb1"), ("/dev/disk/by-partuuid/p-1", "../../dm-1")] {
            root.symlink(l, t).unwrap();
        }
        let on: Vec<(String, bool)> = fstab_of(&root).into_iter().map(|e| (e.spec, e.mounted)).collect();
        assert_eq!(on, [("UUID=1-2".to_string(), true), ("LABEL=sw".into(), true), ("/dev/mapper/vg-swap".into(), true), ("/swap.img".into(), true), ("UUID=9-9".into(), false), ("PARTUUID=\"p-1\"".into(), true)]);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Search, install with what comes with it, removal with what depends on it, and package name
    /// rules.
    #[test]
    fn packages() {
        let ctx = Ctx::fake(Root::default(), Family::Debian, &[("apt-get", 0, ""), ("apt-cache search --names-only sl", 0, "sl - Correct you if you type `sl' by mistake\nslop - select\n"), ("apt-get -s install -- sl", 0, "Inst libgpm2 (1.20)\nInst sl (5.02)\nConf sl (5.02)\n"), ("apt-get -s remove -- cron", 0, "Remv ubuntu-server [1]\nRemv cron [3.0]\n"), ("dpkg-query -W -f=${db:Status-Abbrev} -- cron", 0, "ii ")]);
        assert_eq!(search(&ctx, "sl").unwrap()[0], ("sl".to_string(), "Correct you if you type `sl' by mistake".to_string()));
        let p = install(&ctx, "sl").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "apt-get install -y -- sl" && u.join(" ") == "apt-get remove -y -- sl"));
        assert!(p.notes[0].contains("libgpm2 sl"));
        assert!(remove(&ctx, "cron").unwrap().notes[0].contains("ubuntu-server"));
        assert!(install(&ctx, "-rf").is_err() && install(&ctx, "a b").is_err() && valid_package("libstdc++6") && valid_package("python3.12"));
    }

    /// ufw rules round-trip through `ufw show added`; firewalld ports, protocol any, and rich rules;
    /// a delete plan carries the keep timer.
    #[test]
    fn firewall_rules() {
        let r = ufw_rules("Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\nufw allow from 10.0.0.0/8 to any port 9100 proto tcp\n");
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].del[0].join(" "), "ufw delete allow from 10.0.0.0/8 to any port 9100 proto tcp");
        assert_eq!(fw_rule("ufw", "allow", "8080", "tcp", "").unwrap().add[0].join(" "), "ufw allow 8080/tcp");
        assert_eq!(fw_rule("ufw", "deny", "22", "tcp", "192.0.2.0/24").unwrap().add[0].join(" "), "ufw deny from 192.0.2.0/24 to any port 22 proto tcp");
        assert!(fw_rule("ufw", "allow", "6000:6007", "any", "").is_err() && fw_rule("ufw", "allow", "22;rm", "tcp", "").is_err() && fw_rule("ufw", "nuke", "22", "", "").is_err() && fw_rule("ufw", "allow", "22", "tcp", "nothost").is_err());
        let f = fw_rule("firewalld", "allow", "8080", "any", "").unwrap();
        assert_eq!(f.add.iter().map(|a| a.join(" ")).collect::<Vec<_>>(), ["firewall-cmd --add-port=8080/tcp", "firewall-cmd --permanent --add-port=8080/tcp", "firewall-cmd --add-port=8080/udp", "firewall-cmd --permanent --add-port=8080/udp"]);
        let rich = fw_rule("firewalld", "allow", "22", "tcp", "192.0.2.7").unwrap();
        assert_eq!(rich.add[1].join(" "), r#"firewall-cmd --permanent --add-rich-rule=rule family="ipv4" source address="192.0.2.7" port port="22" protocol="tcp" accept"#);
        // no source: no family, so IPv6 is covered too (firewalld.richlanguage(5)); protocol any:
        // a tcp rule and a udp rule, kept together, read back as any
        let deny = fw_rule("firewalld", "deny", "7070", "any", "").unwrap();
        assert_eq!(deny.add.iter().map(|a| a.join(" ")).collect::<Vec<_>>(), [r#"firewall-cmd --add-rich-rule=rule port port="7070" protocol="tcp" drop"#, r#"firewall-cmd --permanent --add-rich-rule=rule port port="7070" protocol="tcp" drop"#, r#"firewall-cmd --add-rich-rule=rule port port="7070" protocol="udp" drop"#, r#"firewall-cmd --permanent --add-rich-rule=rule port port="7070" protocol="udp" drop"#]);
        assert_eq!(fw_fields(&deny.text), Some(("deny".into(), "7070".into(), "any".into(), "any".into())));
        assert_eq!(fw_fields(r#"rule port port="53" protocol="udp" reject"#), Some(("reject".into(), "53".into(), "udp".into(), "any".into())));
        // a route rule's delete goes after `route`: ufw refuses `ufw delete route ...`
        let route = ufw_rules("ufw route allow in on eth0 to 10.0.0.5 port 80 proto tcp\n").remove(0);
        assert_eq!(route.del[0].join(" "), "ufw route delete allow in on eth0 to 10.0.0.5 port 80 proto tcp");
    }

    /// Rules read back into form fields, in each tool's own shape.
    #[test]
    fn firewall_rules_back_into_fields() {
        let f = |t: &str| fw_fields(t).map(|(a, p, pr, fr)| format!("{a} {p} {pr} {fr}"));
        assert_eq!(f("allow 22/tcp").as_deref(), Some("allow 22 tcp any"));
        assert_eq!(f("limit 22").as_deref(), Some("limit 22 any any"));
        assert_eq!(f("deny from 192.0.2.0/24 to any port 3306 proto tcp").as_deref(), Some("deny 3306 tcp 192.0.2.0/24"));
        assert_eq!(f("port 6000-6007/udp").as_deref(), Some("allow 6000:6007 udp any"));
        assert_eq!(f("service https").as_deref(), Some("allow https any any"));
        assert_eq!(f("rule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"22\" protocol=\"tcp\" drop").as_deref(), Some("deny 22 tcp 10.0.0.0/8"));
        assert_eq!(f("allow OpenSSH"), None, "an app profile");
        // an interface rule: the fields, and the interface from fw_iface (the form has a field for it)
        assert_eq!(f("allow in on eth0 to any port 80").as_deref(), Some("allow 80 any any"));
        assert_eq!(fw_iface("allow in on eth0 to any port 80").as_deref(), Some("eth0"));
        // each rule fw_rule writes reads back to the same fields
        for tool in ["ufw", "firewalld"] {
            let r = fw_rule(tool, "deny", "8080", "tcp", "198.51.100.7").unwrap();
            assert_eq!(f(&r.text).as_deref(), Some("deny 8080 tcp 198.51.100.7"), "{tool}: {}", r.text);
        }
    }

    /// dnf's dry run, as dnf 4 (AlmaLinux 9.9) and dnf5 (Fedora 41) print it: the packages in
    /// the transaction table, not dnf 4's indented column header.
    #[test]
    fn dnf_dry_runs() {
        let dnf4 = "Last metadata expiration check: 2:17:39 ago on Wed Dec  9 13:43:34 2026.\nDependencies resolved.\n================================================================================\n Package             Arch       Version                     Repository     Size\n================================================================================\nInstalling:\n git-core            x86_64     2.52.1-1.el9_9              appstream     5.0 M\nInstalling dependencies:\n libcbor             x86_64     0.7.0-5.el9                 baseos         56 k\n openssh             x86_64     9.9p1-17.el9_9.alma.1       baseos        423 k\n\nTransaction Summary\n================================================================================\nInstall  3 Packages\n\nTotal download size: 6.4 M\nOperation aborted.\n";
        assert_eq!(dnf_transaction(dnf4), ["git-core", "libcbor", "openssh"]);
        let dnf4_header_named = "================================================================================\n Package      Architecture     Version                   Repository        Size\n================================================================================\nInstalling:\n bc           x86_64           1.07.1-14.el9             baseos           118 k\n\nTransaction Summary\n";
        assert_eq!(dnf_transaction(dnf4_header_named), ["bc"]);
        let dnf5 = "Updating and loading repositories:\nRepositories loaded.\nPackage Arch   Version        Repository      Size\nInstalling:\n bc     x86_64 1.07.1-22.fc41 fedora     229.6 KiB\n\nTransaction Summary:\n Installing:         1 package\n";
        assert_eq!(dnf_transaction(dnf5), ["bc"]);
        let removal = " Package                 Arch        Version              Repository       Size\n================================================================================\nRemoving:\n python3-pip             noarch      21.3.1-2.el9_8       @appstream      8.8 M\nRemoving unused dependencies:\n python3-setuptools      noarch      53.0.0-15.el9        @baseos         4.1 M\n\nTransaction Summary\n";
        assert_eq!(dnf_transaction(removal), ["python3-pip", "python3-setuptools"]);
    }

}
