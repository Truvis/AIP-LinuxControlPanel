// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Checks that professional hardening guides (CIS Benchmarks, DISA STIGs, ANSSI-BP-028) ask for
//! beyond the first catalog: account lockout and password quality in PAM, file integrity with
//! AIDE, auditd's disk-full behaviour, mount options on /var/tmp, /var, /var/log and /home,
//! cron and at access lists, the SSH access list and banner, sudo authentication and timeout,
//! su limited to a group, and USB device allow-listing with USBGuard.
//!
//! The control numbers each check follows are in its catalog entry (catalog.rs). Each fix keeps
//! the same shape as the rest: a plan of reversible steps, previewed before it runs.

use super::checks::{mount_opts, sudo_defaults, sudo_fix};
use super::sudoers::{self, exempts, Sudoers};
use super::{group_name, is_enabled, unit_states, Check, Ctx, Finding, Status};
use crate::distro::Family;
use crate::engine::{owned, Plan, Step};
use crate::sys::packages;

// ------------------------------------------------------------------------------- helpers

/// One setting of such a file: `key = value`, `key value` or a bare flag, a comment after it left
/// out. pam_faillock and libpwquality read their files so (faillock_config.c, settings.c in
/// <https://github.com/libpwquality/libpwquality>): the first space or = ends the key.
fn conf_line(l: &str) -> Option<(&str, &str)> {
    let l = l.split('#').next().unwrap_or("").trim();
    let (k, v) = l.split_once(|c: char| c.is_whitespace() || c == '=').unwrap_or((l, ""));
    let v = v.trim_start();
    // the = of "key = value" is still in front, that of "key=value" isn't
    let v = if l[k.len()..].starts_with('=') { v } else { v.strip_prefix('=').unwrap_or(v) };
    (!k.is_empty()).then_some((k, v.trim()))
}

/// `key = value` settings of a file in the style of faillock.conf, pwquality.conf and
/// auditd.conf: comments (#) and blank lines skipped, keys lowercased. A line with only a key is a
/// flag (`enforce_for_root`) and gets an empty value. Later lines win.
pub fn conf_values(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in text.lines().filter_map(conf_line) {
        let k = k.to_ascii_lowercase();
        out.retain(|(ek, _)| *ek != k);
        out.push((k, v.to_string()));
    }
    out
}

/// The value of `key` in conf_values output.
fn get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// `text` with each of `sets` in place: an uncommented line for the key is replaced, otherwise
/// the setting is appended. An empty value writes the key alone (a flag). `sep` is what goes
/// between key and value (" = " for most of these files).
pub fn set_conf_keys(text: &str, sets: &[(&str, &str)], sep: &str) -> String {
    let line = |k: &str, v: &str| if v.is_empty() { k.to_string() } else { format!("{k}{sep}{v}") };
    let mut done = vec![false; sets.len()];
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let Some((key, _)) = conf_line(l) else { return Some(l.to_string()) };
            match sets.iter().position(|(k, _)| k.eq_ignore_ascii_case(key)) {
                Some(i) if !done[i] => {
                    done[i] = true;
                    Some(line(sets[i].0, sets[i].1))
                }
                // a second line for the same key would override ours: drop it
                Some(_) => None,
                None => Some(l.to_string()),
            }
        })
        .collect();
    let missing: Vec<String> = sets.iter().zip(&done).filter(|(_, d)| !**d).map(|((k, v), _)| line(k, v)).collect();
    if !missing.is_empty() {
        out.push("# Set by ctrlpanel (hardening fixes).".into());
        out.extend(missing);
    }
    out.join("\n") + "\n"
}

/// One line of a PAM stack: type, control, module and arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct PamLine {
    /// auth, account, password or session (a leading `-` is dropped).
    pub typ: String,
    /// required, requisite, sufficient, optional, include, or a [value=action ...] block.
    pub control: String,
    /// The module's file name (pam_unix.so), or the file an include names.
    pub module: String,
    /// The module's arguments.
    pub args: Vec<String>,
}

/// The lines of a PAM configuration file (pam.conf(5)): comments skipped, continued lines
/// joined, `[...]` controls kept whole even when they hold spaces; types and controls in lower
/// case, as libpam compares them ignoring case.
pub fn pam_lines(text: &str) -> Vec<PamLine> {
    let mut out = Vec::new();
    for l in super::persist::pam_text(text) {
        let mut words: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut depth = 0;
        for c in l.chars() {
            match c {
                '[' => {
                    depth += 1;
                    cur.push(c);
                }
                ']' => {
                    depth -= 1;
                    cur.push(c);
                }
                c if c.is_whitespace() && depth == 0 => {
                    if !cur.is_empty() {
                        words.push(std::mem::take(&mut cur));
                    }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() {
            words.push(cur);
        }
        if words.len() < 3 {
            continue;
        }
        out.push(PamLine {
            typ: words[0].trim_start_matches('-').to_ascii_lowercase(),
            control: words[1].to_ascii_lowercase(),
            module: words[2].rsplit('/').next().unwrap_or("").to_string(),
            args: words[3..].to_vec(),
        });
    }
    out
}

/// The value of `name=value` among a PAM line's arguments, or Some("") for a bare flag.
fn pam_arg<'a>(l: &'a PamLine, name: &str) -> Option<&'a str> {
    l.args.iter().find_map(|a| if a == name { Some("") } else { a.strip_prefix(name)?.strip_prefix('=') })
}

/// The PAM files that hold the shared auth and password stacks on this family: common-auth and
/// common-password on Debian, system-auth and password-auth on the RHEL family and Arch.
fn pam_stack_files(ctx: &Ctx, typ: &str) -> Vec<String> {
    let debian = if typ == "auth" { "/etc/pam.d/common-auth" } else { "/etc/pam.d/common-password" };
    let candidates: Vec<&str> = match ctx.family {
        Family::Debian => vec![debian],
        Family::Rhel => vec!["/etc/pam.d/system-auth", "/etc/pam.d/password-auth"],
        Family::Arch => vec!["/etc/pam.d/system-auth"],
        _ => vec![debian, "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"],
    };
    candidates.into_iter().filter(|p| ctx.exists(p)).map(str::to_string).collect()
}

/// The lines of type `typ` in the family's shared stacks, each with its file.
fn stack(ctx: &Ctx, typ: &str) -> Vec<(String, PamLine)> {
    pam_stack_files(ctx, typ).into_iter().flat_map(|f| pam_lines(&ctx.file(&f).unwrap_or_default()).into_iter().filter(|l| l.typ == typ).map(move |l| (f.clone(), l))).collect()
}

/// Whether the shared stack of `typ` uses `module`.
pub fn in_stack(ctx: &Ctx, typ: &str, module: &str) -> bool {
    stack(ctx, typ).iter().any(|(_, l)| l.module == module)
}

/// The first line of `module` in the shared stack of `typ` that has the option `name`, as (value, FILE:LINE).
/// Such an option wins over the module's settings file, on every line that has it.
pub fn on_line(ctx: &Ctx, typ: &str, module: &str, name: &str) -> Option<(String, String)> {
    let (file, line) = stack(ctx, typ).into_iter().find(|(_, l)| l.module == module && pam_arg(l, name).is_some())?;
    let has = |l: &str| !l.trim_start().starts_with('#') && l.contains(module) && l.split_whitespace().any(|w| w.split('=').next() == Some(name));
    let no = ctx.file(&file).unwrap_or_default().lines().position(has).map(|n| format!(":{}", n + 1)).unwrap_or_default();
    Some((pam_arg(&line, name).unwrap_or("").to_string(), format!("{file}{no}")))
}

/// What pwquality uses for `key` where something sets it, and which file (or PAM line) does.
pub fn pwquality_set(ctx: &Ctx, key: &str) -> Option<(String, String)> {
    if let Some(l) = on_line(ctx, "password", "pam_pwquality.so", key) {
        return Some(l);
    }
    let v = get(&pwquality_values(ctx, None), key)?.to_string();
    let own = get(&conf_values(&ctx.file(PWQUALITY_CONF).unwrap_or_default()), key).is_some();
    Some((v, if own { PWQUALITY_CONF.into() } else { "/etc/security/pwquality.conf.d".into() }))
}

/// The panel's own file for shells, where /etc/profile sets a umask of its own.
pub const UMASK_SHELLS: &str = "/etc/profile.d/60-ctrlpanel-umask.sh";
/// The panel's own profile for pam-auth-update, where no session has pam_umask (Debian 11 and 12).
const UMASK_PROFILE: &str = "/usr/share/pam-configs/ctrlpanel-umask";

/// The umask people get, and where it comes from.
#[derive(Default)]
pub struct Umask {
    /// In octal digits: `002 or 022` where /etc/profile gives accounts different ones, or may do so.
    pub value: String,
    /// The file that sets it, empty for the kernel's own 022.
    pub from: String,
    /// Why that isn't what /etc/login.defs says, or needn't be.
    pub note: String,
    /// It stands where nothing the panel writes wins over it: on a PAM module's line, or in a start-up file of
    /// the shells that comes after the panel's.
    pub fixed: bool,
}

/// The files of the family's session stack, of which one applies UMASK: Debian's common-session, postlogin
/// on the RHEL family, system-login on Arch.
const SESSION_STACKS: [&str; 5] = ["/etc/pam.d/common-session", "/etc/pam.d/postlogin", "/etc/pam.d/system-login", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"];

/// The first file of the session stack, where none of them has pam_umask.
fn no_pam_umask(ctx: &Ctx) -> Option<&'static str> {
    let here: Vec<&str> = SESSION_STACKS.into_iter().filter(|f| ctx.exists(f)).collect();
    let has = |f: &&str| pam_lines(&ctx.file(f).unwrap_or_default()).iter().any(|l| l.typ == "session" && l.module == "pam_umask.so");
    if here.iter().any(has) { None } else { here.first().copied() }
}

/// A umask in one of the shells' start-up files.
struct Shell {
    file: String,
    set: super::script::Umask,
    /// It is read after [`UMASK_SHELLS`].
    late: bool,
}

/// The umasks that the shells' start-up files set after pam_umask (RHEL 8: `umask 002`), the panel's own file
/// among them, in the order they are read.
fn shell_umasks(ctx: &Ctx) -> Vec<Shell> {
    const DIR: &str = "/etc/profile.d";
    // the line of a file that reads the directory; without one, nothing in there counts
    let reads = |f: &str| ctx.file(f).unwrap_or_default().lines().enumerate().filter(|(_, l)| l.contains(DIR) && !l.trim_start().starts_with('#')).last().map(|(n, _)| n);
    let mut found = Vec::new();
    let mut look = |file: String, lines: std::ops::Range<usize>, late: bool| {
        let text = ctx.file(&file).filter(|t| t.contains("umask")).unwrap_or_default();
        // RHEL 9's `[ `umask` -eq 0 ] && umask 022` is for where there is none
        let none_yet: std::collections::HashSet<usize> = text.lines().enumerate().filter(|(_, l)| l.contains(" -eq 0 ") && l.matches("umask").count() > 1).map(|(n, _)| n).collect();
        found.extend(super::script::umasks(&text).into_iter().filter(|u| lines.contains(&(u.line - 1)) && !none_yet.contains(&(u.line - 1))).map(|set| Shell { file: file.clone(), set, late }));
    };
    // /etc/bashrc is for the shells that aren't a login's, and ~/.bashrc reads it after /etc/profile: what counts
    // there for both is what comes last in it
    let (in_profile, in_bashrc) = (reads("/etc/profile"), reads("/etc/bashrc"));
    look("/etc/bashrc".into(), 0..in_bashrc.unwrap_or(0), false);
    look("/etc/profile".into(), 0..in_profile.unwrap_or(0), false);
    if in_profile.is_some() {
        for f in ctx.list(DIR).into_iter().filter(|n| n.ends_with(".sh") && !n.starts_with('.')).map(|n| format!("{DIR}/{n}")) {
            let late = f.as_str() > UMASK_SHELLS;
            look(f, 0..usize::MAX, late);
        }
        if ctx.file("/etc/profile").is_some_and(|t| t.contains("sh.local")) {
            look(format!("{DIR}/sh.local"), 0..usize::MAX, true);
        }
    }
    look("/etc/profile".into(), in_profile.unwrap_or(0)..usize::MAX, true);
    look("/etc/bashrc".into(), in_bashrc.unwrap_or(0)..usize::MAX, true);
    found
}

/// What pam_umask makes of `value` for an account with a group of its own, where that is something else: the
/// group gets the owner's rights, so 027 becomes 007. An option on its line says so. Without one that depends on
/// how the module was built, which no file here tells: Ubuntu's goes by USERGROUPS_ENAB, Debian 13's does it
/// in any case, Debian 12's and everybody else's don't.
fn own_groups(ctx: &Ctx, value: &str) -> Option<String> {
    let digits: Vec<char> = value.chars().collect();
    let [.., owner, group, _] = digits.as_slice() else { return None };
    if owner == group || !digits.iter().all(|c| c.is_digit(8)) {
        return None;
    }
    let theirs: String = digits.iter().enumerate().map(|(n, c)| if n + 2 == digits.len() { owner } else { c }).collect();
    let line = |option: &str| on_session_line(ctx, option).is_some();
    if line("usergroups") {
        return Some(format!("an account with a group of its own gets {theirs}: usergroups on pam_umask's line gives the group the owner's rights"));
    }
    let off = line("nousergroups") && super::login_defs_value(ctx, "USERGROUPS_ENAB").as_deref() == Some("no");
    (ctx.family == Family::Debian && !off).then(|| format!("an account with a group of its own, as useradd makes them, may get {theirs}: pam_umask gives the group the owner's rights on Ubuntu, unless USERGROUPS_ENAB in /etc/login.defs is no, and on Debian from 13 on, unless its line has nousergroups"))
}

/// An option on pam_umask's line in the session stack, and the file that line is in.
fn on_session_line(ctx: &Ctx, option: &str) -> Option<(String, &'static str)> {
    let line = |f: &str| pam_lines(&ctx.file(f).unwrap_or_default()).into_iter().find(|l| l.typ == "session" && l.module == "pam_umask.so");
    SESSION_STACKS.into_iter().filter(|f| ctx.exists(f)).find_map(|f| Some((pam_arg(&line(f)?, option)?.to_string(), f)))
}

/// The umask a session gets before a shell starts in it: from pam_umask's own line, or from UMASK in
/// /etc/login.defs (`set`) where a session applies that at all.
fn session_umask(ctx: &Ctx, set: String) -> Umask {
    if let Some((v, f)) = on_session_line(ctx, "umask") {
        return Umask { value: v, from: f.into(), note: format!("set on pam_umask's line in {f}, which wins over /etc/login.defs: change it there"), fixed: true };
    }
    if let Some(f) = no_pam_umask(ctx) {
        return Umask { value: "022".into(), from: String::new(), note: format!("no session applies UMASK of /etc/login.defs ({set}) here, only useradd reads it: pam_umask isn't in {f}"), fixed: false };
    }
    let from = if super::login_defs_value(ctx, "UMASK").is_some() { "/etc/login.defs" } else { "" };
    Umask { note: own_groups(ctx, &set).unwrap_or_default(), value: set, from: from.into(), fixed: false }
}

/// Those of the shells' umasks that somebody may have in the end: from the last one on that everybody gets, and
/// whether there is one. Else the session's own may stay as well.
fn in_the_end(shells: &[Shell]) -> (&[Shell], bool) {
    let last = shells.iter().rposition(|s| s.set.all);
    (&shells[last.unwrap_or(0)..], last.is_some())
}

/// What is said of a umask that only some get, or nobody, and that the panel can't write past.
fn it_depends(s: &Shell) -> String {
    format!("it depends: {}:{} sets {} in an if, a function or the like, after any file the panel could write", s.file, s.set.line, s.set.value)
}

/// The umask a login gets: its session's, and what the shells' start-up files make of that. Where one of them sets
/// another in an if, a function or the like, no file tells who gets it: then it is every value somebody may get.
pub fn umask(ctx: &Ctx) -> Umask {
    let set = super::login_defs_value(ctx, "UMASK").unwrap_or_else(|| "022".into());
    let (session, shells) = (session_umask(ctx, set.clone()), shell_umasks(ctx));
    let (got, all) = in_the_end(&shells);
    let Some(end) = got.last() else { return session };
    let bits = |v: &str| u32::from_str_radix(v, 8).ok();
    let mut values: Vec<&str> = got.iter().map(|s| s.set.value.as_str()).chain((!all).then_some(session.value.as_str())).collect();
    values.sort_by_key(|v| bits(v));
    values.dedup_by_key(|v| bits(v));
    let (value, after) = (values.join(" or "), format!("after /etc/login.defs (UMASK {set})"));
    let at = |s: &Shell| format!("{}:{}", s.file, s.set.line);
    let from = if end.late { at(end) } else { end.file.clone() };
    if all && got[0].late {
        let note = format!("{} sets a umask of its own at every login, {after} and after any file the panel could write: change it there", at(&got[0]));
        return Umask { value, from, note, fixed: true };
    }
    // what a value that is set here does about them: the panel's own file is read after the early ones
    let own = all && got[0].file == UMASK_SHELLS;
    let (early, mut notes) = (got.iter().rev().find(|s| !s.late && !own), Vec::new());
    if let Some(s) = got.iter().rev().find(|s| s.late) {
        notes.push(it_depends(s) + ": change it there");
    }
    match early {
        Some(_) if all => notes.push(format!("{} sets a umask of its own at every login, {after}: a value set here goes into {UMASK_SHELLS} as well, which is read later", got[0].file)),
        Some(s) => notes.push(format!("it depends: {} sets a umask of its own in an if, a function or the like, {after}: a value set here goes into {UMASK_SHELLS} as well, which is read later", s.file)),
        None if own && bits(&got[0].set.value) != bits(&set) => notes.push(format!("the panel's own file sets it, {after}: a value set here goes into both")),
        None if !own && !session.note.is_empty() => notes.push(session.note),
        None => {}
    }
    Umask { value, from, note: notes.join("; "), fixed: !all && early.is_none() && session.fixed }
}

/// What a new UMASK in /etc/login.defs needs besides, so that sessions get it: pam_umask in the session stack,
/// and a file for the shells whose start-up files set another one after it.
pub fn umask_steps(ctx: &Ctx, value: &str, plan: &mut Plan) -> Result<(), String> {
    // (one that is as strict stands in nobody's way)
    let strict = |v: &str| u32::from_str_radix(value, 8).is_ok_and(|m| super::Want::UmaskAtLeast(m).ok(v));
    let now = umask(ctx);
    if now.fixed && !strict(&now.value) {
        return Err(now.note);
    }
    let shells = shell_umasks(ctx);
    let got = in_the_end(&shells).0;
    let late = got.iter().rev().find(|s| s.late && !strict(&s.set.value));
    // everybody else has it already: what is written here changes nothing any more
    let same = |v: &str| u32::from_str_radix(v, 8) == u32::from_str_radix(value, 8);
    let done = super::login_defs_value(ctx, "UMASK").is_some_and(|v| same(&v)) && no_pam_umask(ctx).is_none() && got.iter().all(|s| s.late || same(&s.set.value));
    if let Some(s) = late.filter(|_| done) {
        return Err(it_depends(s) + ": change it there");
    }
    if let Some(f) = no_pam_umask(ctx) {
        if ctx.family != Family::Debian || !ctx.have("pam-auth-update") {
            return Err(format!("no session applies UMASK of /etc/login.defs here, as pam_umask isn't in {f}: add the line `session optional pam_umask.so` to it first"));
        }
        let name = UMASK_PROFILE.rsplit('/').next().unwrap_or("");
        plan.steps.push(Step::Write { path: UMASK_PROFILE.into(), content: "Name: Set the umask from /etc/login.defs\nDefault: yes\nPriority: 0\nSession-Type: Additional\nSession:\n\toptional\tpam_umask.so\n".into(), mode: 0o644 });
        let _ = crate::sys::directory::pam_on(plan, name);
        // it leaves a file alone that somebody edited by hand
        plan.steps.push(Step::check(&["grep", "-q", "pam_umask.so", f]));
        plan.notes.push(format!("no session applies UMASK here yet, only useradd reads it: this adds pam_umask to {f}, with pam-auth-update"));
    }
    // once it is there it goes with the setting, also where nothing needs it any more: it would set the old one
    if ctx.exists(UMASK_SHELLS) || shells.iter().any(|s| !s.late) {
        let content = format!("# Managed by ctrlpanel: UMASK of /etc/login.defs once more, for the start-up files of the shells\n# that set a umask of their own. This one is read after them.\numask {value}\n");
        plan.steps.push(Step::Write { path: UMASK_SHELLS.into(), content, mode: 0o644 });
    } else {
        plan.notes.extend(own_groups(ctx, value));
    }
    plan.notes.extend(late.map(|s| it_depends(s) + ", and whoever gets that keeps it"));
    plan.notes.push("applies to the next login; files that are there keep their rights".into());
    Ok(())
}

/// A number, for the settings below.
fn num(v: Option<&str>) -> Option<i64> {
    v.and_then(|s| s.trim().parse().ok())
}

/// The finding for a list of problems: pass with `ok`, or fail (warn when every problem is
/// only a warning, marked by a leading "(warn) ").
fn verdict(problems: Vec<String>, ok: &str, failed: &str) -> Finding {
    if problems.is_empty() {
        return Finding::pass(ok);
    }
    let status = if problems.iter().all(|p| p.starts_with("(warn) ")) { Status::Warn } else { Status::Fail };
    let items: Vec<String> = problems.iter().map(|p| p.trim_start_matches("(warn) ").to_string()).collect();
    let detail = if items.len() == 1 { items[0].clone() } else { format!("{} {failed}", items.len()) };
    Finding::new(status, detail).items(items)
}

// ------------------------------------------------------------------------------- faillock

/// faillock.conf(5).
const FAILLOCK_CONF: &str = "/etc/security/faillock.conf";

/// pam_faillock must be in the auth stack, with `deny` 1 to 5 and `unlock_time` 0 (an admin
/// unlocks) or at least 900 seconds; options on the module line override faillock.conf. The
/// module's own defaults are deny=3 and unlock_time=600 (faillock.conf(5)).
pub fn faillock_detect(ctx: &Ctx, _: &Check) -> Finding {
    let auth = stack(ctx, "auth");
    if auth.is_empty() {
        return Finding::na("no shared PAM auth stack found (common-auth or system-auth)");
    }
    let lines: Vec<&PamLine> = auth.iter().map(|(_, l)| l).filter(|l| l.module == "pam_faillock.so").collect();
    if lines.is_empty() {
        return Finding::fail("pam_faillock is not in the PAM auth stack: password guessing is never locked out").items(vec![format!("stack: {}", pam_stack_files(ctx, "auth").join(", "))]);
    }
    let conf = conf_values(&ctx.file(FAILLOCK_CONF).unwrap_or_default());
    // the module line's own options win over the file
    let opt = |name: &str| lines.iter().find_map(|l| pam_arg(l, name).map(str::to_string)).or_else(|| get(&conf, name).map(str::to_string));
    let deny = num(opt("deny").as_deref()).unwrap_or(3);
    let unlock = opt("unlock_time").map(|v| if v == "never" { 0 } else { v.parse().unwrap_or(600) }).unwrap_or(600);
    let mut problems = Vec::new();
    if !(1..=5).contains(&deny) {
        problems.push(format!("deny = {deny}: want 1 to 5 failed attempts before the lock"));
    }
    if (1..900).contains(&unlock) {
        problems.push(format!("unlock_time = {unlock}: want 0 (an admin unlocks) or at least 900 seconds"));
    }
    if opt("even_deny_root").is_none() {
        problems.push("(warn) even_deny_root is not set: root is never locked (CIS level 2 asks for it)".into());
    }
    verdict(problems, &format!("pam_faillock locks after {deny} failures for {}", if unlock == 0 { "until an admin unlocks".to_string() } else { format!("{unlock} s") }), "faillock settings to fix")
}

/// The pam-auth-update profiles CIS Ubuntu 24.04 (5.3.2.2) has an admin create when the
/// distribution ships none: authfail after pam_unix, preauth before it.
const FAILLOCK_PROFILES: [(&str, &str); 2] = [
    (
        "/usr/share/pam-configs/faillock",
        "Name: Enable pam_faillock to deny access\nDefault: yes\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n",
    ),
    (
        "/usr/share/pam-configs/faillock_notify",
        "Name: Notify of failed login attempts and reset count upon success\nDefault: yes\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\nAccount-Type: Primary\nAccount:\n\trequired\tpam_faillock.so\n",
    ),
];

/// Settings first (deny 1 to 5, unlock_time 900), then the module: pam-auth-update profiles on
/// Debian, authselect's with-faillock feature on the RHEL family. A system whose PAM files are
/// edited by hand is left to the person.
pub fn faillock_fix(ctx: &Ctx, c: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let text = ctx.file(FAILLOCK_CONF).unwrap_or_default();
    let conf = conf_values(&text);
    let mut sets: Vec<(&str, &str)> = Vec::new();
    if !num(get(&conf, "deny")).is_some_and(|d| (1..=5).contains(&d)) {
        sets.push(("deny", "3"));
    }
    if num(get(&conf, "unlock_time")).is_none_or(|u| (1..900).contains(&u)) {
        sets.push(("unlock_time", "900"));
    }
    if !sets.is_empty() {
        plan.steps.push(Step::Write { path: FAILLOCK_CONF.into(), content: set_conf_keys(&text, &sets, " = "), mode: 0o644 });
    }
    let in_stack = stack(ctx, "auth").iter().any(|(_, l)| l.module == "pam_faillock.so");
    if !in_stack {
        match ctx.family {
            Family::Debian if ctx.have("pam-auth-update") => {
                for (path, content) in FAILLOCK_PROFILES.into_iter().filter(|(p, _)| !ctx.exists(p)) {
                    plan.steps.push(Step::Write { path: path.into(), content: content.into(), mode: 0o644 });
                }
                for (path, _) in FAILLOCK_PROFILES {
                    let _ = crate::sys::directory::pam_on(&mut plan, path.rsplit('/').next().unwrap_or(""));
                }
                // pam-auth-update leaves a hand-edited common-auth alone (and says so): then
                // nothing changed, and the plan is rolled back
                plan.steps.push(Step::check(&["grep", "-q", "pam_faillock.so", "/etc/pam.d/common-auth"]));
            }
            Family::Rhel if ctx.cmd(&["authselect", "current"]).ok() => {
                plan.steps.push(Step::run_undo(&["authselect", "enable-feature", "with-faillock"], &["authselect", "disable-feature", "with-faillock"]));
                plan.steps.push(Step::check(&["grep", "-q", "pam_faillock.so", "/etc/pam.d/system-auth"]));
            }
            _ => return Err("PAM here isn't managed by pam-auth-update or authselect: add pam_faillock.so (preauth before pam_unix, authfail after it) by hand".into()),
        }
    }
    if plan.steps.is_empty() {
        return Err(format!("nothing to change for {}", c.id));
    }
    plan.notes.push("a locked account is unlocked with `faillock --user NAME --reset`; keep a root shell open while testing a login".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- password quality

/// pwquality.conf(5): the main file, read after the drop-ins in pwquality.conf.d.
const PWQUALITY_CONF: &str = "/etc/security/pwquality.conf";

/// The effective pwquality settings, later ones winning: the drop-ins in name order (one in /etc
/// hides the vendor's of the same name), pwquality.conf after them (pwquality.conf(5): the
/// library "first reads all *.conf files" of the directory), then the module line's own arguments.
fn pwquality_values(ctx: &Ctx, line: Option<&PamLine>) -> Vec<(String, String)> {
    let mut drop = std::collections::BTreeMap::new();
    for d in ["/usr/lib/security/pwquality.conf.d", "/etc/security/pwquality.conf.d"] {
        drop.extend(ctx.list(d).into_iter().filter(|n| n.ends_with(".conf")).map(|n| (n.clone(), format!("{d}/{n}"))));
    }
    let mut text = String::new();
    for f in drop.values().map(String::as_str).chain([PWQUALITY_CONF]) {
        text.push_str(&ctx.file(f).unwrap_or_default());
        text.push('\n');
    }
    if let Some(l) = line {
        for a in &l.args {
            text.push('\n');
            text.push_str(a);
        }
    }
    conf_values(&text)
}

/// The quality rules CIS Ubuntu 24.04 5.3.3.2.x asks for: what each setting must be and the
/// value the fix writes. pwquality's own defaults (pwquality.conf(5)) apply when unset.
const PWQ_RULES: [(&str, i64, &str); 3] = [("minlen", 9, "14"), ("difok", 1, "2"), ("dictcheck", 1, "1")];

/// pam_pwquality in the password stack with minlen >= 14, difok >= 2, maxrepeat 1 to 3,
/// dictcheck on and enforce_for_root; pam_pwhistory remembering 24 passwords; and no `nullok`
/// on any pam_unix line (it lets accounts with an empty password log in).
pub fn pwquality_detect(ctx: &Ctx, _: &Check) -> Finding {
    let pw = stack(ctx, "password");
    if pw.is_empty() {
        return Finding::na("no shared PAM password stack found (common-password or system-auth)");
    }
    let mut problems = Vec::new();
    let q = pw.iter().map(|(_, l)| l).find(|l| l.module == "pam_pwquality.so");
    if q.is_none() {
        problems.push("pam_pwquality is not in the password stack: any password is accepted".to_string());
    } else {
        let v = pwquality_values(ctx, q);
        for (k, default, _) in PWQ_RULES {
            let have = num(get(&v, k)).unwrap_or(default);
            let need = match k {
                "minlen" => 14,
                "difok" => 2,
                _ => 1,
            };
            if have < need {
                problems.push(format!("{k} = {have}: want at least {need}"));
            }
        }
        let rep = num(get(&v, "maxrepeat")).unwrap_or(0);
        if !(1..=3).contains(&rep) {
            problems.push(format!("maxrepeat = {rep}: want 1 to 3 (0 allows any run of one character)"));
        }
        if get(&v, "enforce_for_root").is_none() {
            problems.push("enforce_for_root is not set: root can set a weak password".into());
        }
    }
    match pw.iter().map(|(_, l)| l).find(|l| l.module == "pam_pwhistory.so") {
        None => problems.push("(warn) pam_pwhistory is not in the password stack: old passwords can be reused".into()),
        Some(l) => {
            let conf = conf_values(&ctx.file("/etc/security/pwhistory.conf").unwrap_or_default());
            let r = num(pam_arg(l, "remember")).or(num(get(&conf, "remember"))).unwrap_or(10);
            if r < 24 {
                problems.push(format!("(warn) pam_pwhistory remembers {r} passwords: CIS asks for 24"));
            }
        }
    }
    // nullok anywhere in /etc/pam.d: on a pam_unix line it lets empty passwords in
    for f in ctx.list("/etc/pam.d") {
        let path = format!("/etc/pam.d/{f}");
        for l in pam_lines(&ctx.file(&path).unwrap_or_default()) {
            if l.module == "pam_unix.so" && pam_arg(&l, "nullok").is_some() {
                problems.push(format!("{path}: pam_unix {} nullok allows empty passwords", l.typ));
            }
        }
    }
    verdict(problems, "passwords need 14 characters, 2 changed, no long repeats, not in the dictionary, also for root", "password rules to fix")
}

/// Write the quality settings into pwquality.conf (read by every libpwquality version, unlike
/// the .d directory, and after it, so they win), and install the module on Debian, where it is a separate package.
pub fn pwquality_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let in_stack = stack(ctx, "password").iter().any(|(_, l)| l.module == "pam_pwquality.so");
    if !in_stack {
        match ctx.family {
            // libpam-pwquality's pam-auth-update profile is on by default once installed
            Family::Debian => {
                let inst = packages::install_argv(ctx.family, &["libpam-pwquality"]).ok_or("no supported package manager")?;
                let rm = packages::remove_argv(ctx.family, &["libpam-pwquality"]).ok_or("no supported package manager")?;
                plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
            }
            _ => return Err("pam_pwquality isn't in the password stack: on the RHEL family `authselect select` a stock profile (they all include it), elsewhere add it by hand".into()),
        }
    }
    let text = ctx.file(PWQUALITY_CONF).unwrap_or_default();
    let sets = [("minlen", "14"), ("difok", "2"), ("maxrepeat", "3"), ("dictcheck", "1"), ("enforce_for_root", "")];
    plan.steps.push(Step::Write { path: PWQUALITY_CONF.into(), content: set_conf_keys(&text, &sets, " = "), mode: 0o644 });
    plan.notes.push("remembering 24 passwords (pam_pwhistory) and removing nullok are left to you: they edit the distribution's generated PAM files".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- AIDE

/// Where the AIDE database is kept on the families ctrlpanel knows.
const AIDE_DBS: [&str; 3] = ["/var/lib/aide/aide.db", "/var/lib/aide/aide.db.gz", "/var/lib/aide/aide.db.new.gz"];
/// ctrlpanel's own daily check, on families whose package doesn't schedule one.
const AIDE_UNIT: &str = "/etc/systemd/system/ctrlpanel-aidecheck.service";
/// Its timer.
const AIDE_TIMER: &str = "/etc/systemd/system/ctrlpanel-aidecheck.timer";

/// The timers distributions ship for AIDE: Debian's dailyaidecheck (aide-common), the RHEL
/// family's aide-check (shipped disabled on AlmaLinux 9), and a common aidecheck.
const AIDE_SHIPPED_TIMERS: [&str; 3] = ["dailyaidecheck.timer", "aide-check.timer", "aidecheck.timer"];

/// Whether something runs `aide --check` regularly: a timer (a shipped one or ctrlpanel's), or
/// a cron entry naming aide.
pub(crate) fn aide_scheduled(ctx: &Ctx) -> Option<String> {
    for u in unit_states(ctx, &[AIDE_SHIPPED_TIMERS[0], AIDE_SHIPPED_TIMERS[1], AIDE_SHIPPED_TIMERS[2], "ctrlpanel-aidecheck.timer"]) {
        if is_enabled(&u.enabled) {
            return Some(u.name);
        }
    }
    let mut files = vec!["/etc/crontab".to_string()];
    for d in ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly"] {
        files.extend(ctx.list(d).into_iter().map(|n| format!("{d}/{n}")));
    }
    files.into_iter().find(|f| ctx.file(f).is_some_and(|t| t.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("aide"))))
}

/// AIDE installed, its database initialised, and a regular check scheduled.
pub fn aide_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("file integrity of a container is checked from its image, not inside it");
    }
    if !ctx.installed().contains("aide") && !ctx.have("aide") {
        return Finding::fail("AIDE is not installed: changed system files and planted binaries go unnoticed");
    }
    let mut problems = Vec::new();
    if !AIDE_DBS.iter().take(2).any(|p| ctx.exists(p)) {
        problems.push("no database in /var/lib/aide: AIDE was never initialised (aideinit or aide --init)".to_string());
    }
    if aide_scheduled(ctx).is_none() {
        problems.push("nothing runs `aide --check` regularly (no timer or cron entry)".into());
    }
    match (problems.is_empty(), aide_scheduled(ctx)) {
        (true, Some(s)) => Finding::pass(format!("AIDE has a database and runs from {s}")),
        _ => verdict(problems, "", "parts of file integrity checking missing"),
    }
}

/// Install AIDE, build its first database (minutes on a large system), and schedule a daily
/// check: Debian's package schedules its own, elsewhere ctrlpanel adds a timer.
pub fn aide_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    if !ctx.installed().contains("aide") && !ctx.have("aide") {
        if ctx.family == Family::Arch {
            return Err("AIDE is only in the AUR on Arch, which pacman doesn't use: build it from there, then run this again".into());
        }
        let inst = packages::install_argv(ctx.family, &["aide"]).ok_or("no supported package manager")?;
        let rm = packages::remove_argv(ctx.family, &["aide"]).ok_or("no supported package manager")?;
        plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
    }
    if !AIDE_DBS.iter().take(2).any(|p| ctx.exists(p)) {
        let init: Vec<String> = match ctx.family {
            // aideinit builds the database and moves it into place; -y -f answer its questions
            Family::Debian => owned(&["aideinit", "-y", "-f"]),
            _ => owned(&["sh", "-c", "aide --init && mv -f /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz"]),
        };
        plan.steps.push(Step::Run { argv: init, undo: None });
    }
    // a timer the package ships but leaves off is turned on rather than doubled with the panel's
    let shipped = unit_states(ctx, &AIDE_SHIPPED_TIMERS).into_iter().find(|u| u.enabled != "masked");
    if aide_scheduled(ctx).is_none()
        && let Some(u) = &shipped
    {
        plan.steps.push(crate::sys::systemd::start_step(&u.name, crate::sys::systemd::now(ctx, &u.name)));
    } else if aide_scheduled(ctx).is_none() && ctx.family != Family::Debian {
        let svc = "# Managed by ctrlpanel: daily AIDE file integrity check (results in the journal).\n[Unit]\nDescription=AIDE file integrity check\n\n[Service]\nType=oneshot\nExecStart=/usr/sbin/aide --check\nNice=19\nIOSchedulingClass=idle\n";
        let timer = "# Managed by ctrlpanel.\n[Unit]\nDescription=Daily AIDE file integrity check\n\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";
        plan.steps.push(Step::Write { path: AIDE_UNIT.into(), content: svc.into(), mode: 0o644 });
        plan.steps.push(Step::Write { path: AIDE_TIMER.into(), content: timer.into(), mode: 0o644 });
        plan.steps.push(Step::run(&["systemctl", "daemon-reload"]));
        plan.steps.push(crate::sys::systemd::start_step("ctrlpanel-aidecheck.timer", crate::sys::systemd::now(ctx, "ctrlpanel-aidecheck.timer")));
    }
    if plan.steps.is_empty() {
        return Err("nothing to change".into());
    }
    plan.notes.push("after planned changes (package updates) refresh the database with `aide --update`, or the next check reports them".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- auditd.conf

/// auditd.conf(5).
const AUDITD_CONF: &str = "/etc/audit/auditd.conf";

/// auditd keeps its logs and reacts when the disk fills (CIS 6.2.2.x, STIG RHEL-09-653xxx), and
/// the kernel audits from boot with a backlog big enough not to lose events.
pub fn auditd_conf_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel audit system belongs to the container host");
    }
    let Some(text) = ctx.file(AUDITD_CONF) else {
        return if ctx.blocked([AUDITD_CONF]).is_empty() { Finding::na("auditd is not installed (see log-auditd)") } else { Finding::error("can't read auditd.conf (needs root)") };
    };
    let v = conf_values(&text);
    let val = |k: &str| get(&v, k).unwrap_or("").to_ascii_lowercase();
    let mut problems = Vec::new();
    let action = val("max_log_file_action");
    let logs = num(get(&v, "num_logs")).unwrap_or(0);
    if !(action == "keep_logs" || (action == "rotate" && logs >= 5)) {
        problems.push(format!("max_log_file_action = {action}{}: want keep_logs, or rotate with num_logs of 5 or more", if action == "rotate" { format!(" with num_logs {logs}") } else { String::new() }));
    }
    let sl = val("space_left_action");
    if !matches!(sl.as_str(), "email" | "exec" | "single" | "halt") {
        problems.push(format!("{}space_left_action = {sl}: want email, exec, single or halt", if sl == "syslog" { "(warn) " } else { "" }));
    }
    let asl = val("admin_space_left_action");
    if !matches!(asl.as_str(), "single" | "halt") {
        problems.push(format!("admin_space_left_action = {asl}: want single or halt"));
    }
    for k in ["disk_full_action", "disk_error_action"] {
        let a = val(k);
        match a.as_str() {
            "single" | "halt" => {}
            "syslog" => problems.push(format!("(warn) {k} = syslog: the STIGs accept it, CIS asks for single or halt")),
            _ => problems.push(format!("{k} = {a}: want single, halt or syslog")),
        }
    }
    let cmdline = ctx.file("/proc/cmdline").unwrap_or_default();
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    if !words.contains(&"audit=1") {
        problems.push("audit=1 is not on the kernel command line: processes started before auditd aren't audited".into());
    }
    let backlog = words.iter().find_map(|w| w.strip_prefix("audit_backlog_limit=")).and_then(|n| n.parse::<i64>().ok()).unwrap_or(0);
    if backlog < 8192 {
        problems.push(format!("audit_backlog_limit is {backlog} on the kernel command line: want 8192 or more so boot events aren't dropped"));
    }
    verdict(problems, "auditd keeps its logs, acts on a full disk, and auditing starts at boot", "auditd settings to fix")
}

/// Set the auditd.conf keys and tell auditd to reread them (SIGHUP, auditd(8)): RHEL's unit
/// refuses a manual restart. The boot parameters are listed for Startup > Boot.
pub fn auditd_conf_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let text = ctx.file(AUDITD_CONF).ok_or("install and start auditd first (check log-auditd)")?;
    // email only means something with a mail transfer agent to send it
    let mail = ctx.exists("/usr/sbin/sendmail") || ctx.exists("/usr/lib/sendmail");
    let sets = [
        ("max_log_file_action", "keep_logs"),
        ("space_left_action", if mail { "email" } else { "syslog" }),
        ("admin_space_left_action", "single"),
        ("disk_full_action", "single"),
        ("disk_error_action", "syslog"),
    ];
    let mut plan = Plan::default().step(Step::Write { path: AUDITD_CONF.into(), content: set_conf_keys(&text, &sets, " = "), mode: 0o640 });
    plan.after.push(owned(&["pkill", "-HUP", "-x", "auditd"]));
    if !mail {
        plan.notes.push("no mail transfer agent, so space_left_action is syslog (a warning) instead of email".into());
    }
    plan.notes.push("add audit=1 audit_backlog_limit=8192 to the kernel command line in Startup > Boot; they take effect at the next boot".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- mounts

/// What a mount point must carry, by path (CIS 1.1.2.x).
pub const MOUNT_RULES: [(&str, &[&str]); 5] = [
    ("/var/tmp", &["nodev", "nosuid", "noexec"]),
    ("/home", &["nodev", "nosuid"]),
    ("/var", &["nodev", "nosuid"]),
    ("/var/log", &["nodev", "nosuid", "noexec"]),
    ("/var/log/audit", &["nodev", "nosuid", "noexec"]),
];

/// The options a path's check wants.
fn mount_wants(target: &str) -> &'static [&'static str] {
    MOUNT_RULES.iter().find(|(t, _)| *t == target).map_or(&[], |(_, o)| o)
}

/// Options for one or more mount points: each that is its own file system must carry its
/// options; one that is part of its parent is a warning (a separate partition is CIS level 2 and
/// is decided at install time).
pub fn mounts_detect_for(ctx: &Ctx, targets: &[&str]) -> Finding {
    let mut problems = Vec::new();
    let mut seen = 0;
    for t in targets {
        if !ctx.exists(t) {
            continue;
        }
        seen += 1;
        let want = mount_wants(t);
        match mount_opts(ctx, t) {
            None => problems.push(format!("(warn) {t} is not a separate file system, so these options can't be set on it ({})", want.join(","))),
            Some((fs, opts)) => {
                let missing: Vec<&str> = want.iter().copied().filter(|o| !opts.iter().any(|x| x == o)).collect();
                if !missing.is_empty() {
                    problems.push(format!("{t} ({fs}) lacks {}", missing.join(",")));
                }
            }
        }
    }
    if seen == 0 {
        return Finding::na("not present on this system");
    }
    verdict(problems, &format!("{} mounted with {}", targets.join(" and "), mount_wants(targets[0]).join(",")), "mount problems")
}

/// /var/tmp.
pub fn var_tmp_detect(ctx: &Ctx, _: &Check) -> Finding {
    mounts_detect_for(ctx, &["/var/tmp"])
}

/// /home.
pub fn home_detect(ctx: &Ctx, _: &Check) -> Finding {
    mounts_detect_for(ctx, &["/home"])
}

/// /var, /var/log and /var/log/audit.
pub fn var_log_detect(ctx: &Ctx, _: &Check) -> Finding {
    mounts_detect_for(ctx, &["/var", "/var/log", "/var/log/audit"])
}

/// `fstab` with `add` merged into the options of the line for `target`; None when no line
/// mounts it.
pub fn fstab_with_options(fstab: &str, target: &str, add: &[&str]) -> Option<String> {
    let mut found = false;
    let out: Vec<String> = fstab
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if l.trim_start().starts_with('#') || f.len() < 4 || f[1].trim_end_matches('/') != target {
                return l.to_string();
            }
            found = true;
            // "defaults" only stands for options that are on anyway; the added ones replace it
            let mut opts: Vec<&str> = f[3].split(',').filter(|o| *o != "defaults" || add.is_empty()).collect();
            for a in add {
                if !opts.contains(a) {
                    opts.push(a);
                }
            }
            if opts.is_empty() {
                opts.push("defaults");
            }
            let mut nf: Vec<String> = f.iter().map(|s| s.to_string()).collect();
            nf[3] = opts.join(",");
            nf.join("\t")
        })
        .collect();
    found.then(|| out.join("\n") + "\n")
}

/// Remount each separate mount with its missing options now, and put them in its /etc/fstab line
/// for the next boot. A mount that /etc/fstab doesn't describe (a systemd mount unit) is refused.
pub fn mounts_fix_for(ctx: &Ctx, targets: &[&str]) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let mut fstab = ctx.file("/etc/fstab").unwrap_or_default();
    let mut changed = false;
    for t in targets {
        let Some((_, opts)) = mount_opts(ctx, t) else { continue };
        let missing: Vec<&str> = mount_wants(t).iter().copied().filter(|o| !opts.iter().any(|x| x == o)).collect();
        if missing.is_empty() {
            continue;
        }
        fstab = fstab_with_options(&fstab, t, &missing).ok_or_else(|| format!("{t} isn't mounted from /etc/fstab (a systemd mount unit?): add {} there", missing.join(",")))?;
        changed = true;
        let inverse: Vec<&str> = missing.iter().map(|o| o.trim_start_matches("no")).collect();
        plan.steps.push(Step::Run {
            argv: owned(&["mount", "-o", &format!("remount,{}", missing.join(",")), t]),
            undo: Some(owned(&["mount", "-o", &format!("remount,{}", inverse.join(",")), t])),
        });
    }
    if !changed {
        return Err("nothing to change: the paths that aren't separate file systems need repartitioning".into());
    }
    plan.steps.insert(0, Step::Write { path: "/etc/fstab".into(), content: fstab, mode: 0o644 });
    if ctx.have("findmnt") && ctx.cmd(&["findmnt", "--verify"]).ok() {
        plan.steps.push(Step::check(&["findmnt", "--verify"]));
    }
    Ok(plan)
}

/// /var/tmp.
pub fn var_tmp_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    mounts_fix_for(ctx, &["/var/tmp"])
}

/// /home.
pub fn home_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    mounts_fix_for(ctx, &["/home"])
}

/// /var, /var/log and /var/log/audit.
pub fn var_log_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    mounts_fix_for(ctx, &["/var", "/var/log", "/var/log/audit"])
}

// ------------------------------------------------------------------------------- cron and at

/// An allow file: exists, owned by root, its group one of `groups`, no mode bits beyond 0640, and
/// readable by the group `reader` its program runs with.
fn allow_file_problems(ctx: &Ctx, path: &str, groups: &[&str], reader: (&str, u32)) -> Vec<String> {
    let Some(m) = ctx.root.stat(path) else { return vec![format!("{path} doesn't exist, so every user not in the deny file may use it")] };
    let mut p = Vec::new();
    if m.uid != 0 {
        p.push(format!("{path} is not owned by root"));
    }
    let g = group_name(ctx, m.gid);
    if !groups.contains(&g.as_str()) {
        p.push(format!("{path} has group {g} (want {})", groups.join(" or ")));
    }
    if m.mode & !0o640 != 0 {
        p.push(format!("{path} has mode {:04o} (want 0640 or tighter)", m.mode));
    }
    let (group, gid) = reader;
    if gid != 0 && m.mode & 0o004 == 0 && (m.gid != gid || m.mode & 0o040 == 0) {
        p.push(format!("{path} isn't readable by the group {group}, so it doesn't do its work: the people it lists are refused too, or, where there is a deny file, nobody is"));
    }
    p
}

/// Whether the at daemon's tools are here.
fn at_present(ctx: &Ctx) -> bool {
    ctx.have("at") || ctx.exists("/usr/bin/at")
}

/// The cron spool: the users who own a crontab now (Debian's crontabs directory, or the RHEL and
/// Arch spool).
fn crontab_owners(ctx: &Ctx) -> Vec<String> {
    let mut v: Vec<String> = ["/var/spool/cron/crontabs", "/var/spool/cron"].iter().flat_map(|d| ctx.list(d)).filter(|n| n != "crontabs" && n != "root" && !n.starts_with('.')).collect();
    v.sort();
    v.dedup();
    v
}

/// cron.allow (and at.allow when at is installed) exist, root-owned, 0640 or tighter
/// (CIS 2.4.1.8, 2.4.2.1). With an allow file present the deny file is ignored (crontab(1)).
pub fn cron_allow_detect(ctx: &Ctx, _: &Check) -> Finding {
    let cron = ctx.have("crontab") || ctx.exists("/usr/bin/crontab");
    if !cron && !at_present(ctx) {
        return Finding::na("neither cron nor at is installed");
    }
    let mut problems = Vec::new();
    if cron {
        problems.extend(allow_file_problems(ctx, "/etc/cron.allow", &["root", "crontab"], ("crontab", allow_gid(ctx, "/etc/cron.allow"))));
    }
    if at_present(ctx) {
        problems.extend(allow_file_problems(ctx, "/etc/at.allow", &["root", "daemon"], ("daemon", allow_gid(ctx, "/etc/at.allow"))));
    }
    verdict(problems, "cron and at are limited to the users in their allow files", "access-list problems")
}

/// The group that must read an allow file, 0 for root's. Debian's crontab runs with the group
/// crontab (dpkg-statoverride in its cron.postinst), and refuses everyone when it can't read
/// cron.allow (allowed() in <https://sources.debian.org/src/cron/latest/misc.c/>). Its at runs as
/// daemon, and when it can't read at.allow goes by at.deny, which its package brings: then
/// everybody may use it (perm.c in <https://sources.debian.org/src/at/latest/>). CIS Ubuntu
/// 24.04 2.4.1.8 and 2.4.2.1 ask for these groups. Elsewhere both are set-user-ID root.
fn allow_gid(ctx: &Ctx, path: &str) -> u32 {
    let (program, group) = if path == "/etc/cron.allow" { ("/usr/bin/crontab", "crontab") } else { ("/usr/bin/at", "daemon") };
    let setgid = ctx.root.stat(program).is_some_and(|m| m.mode & 0o2000 != 0);
    if setgid { crate::fsys::lookup_id(&ctx.root, "/etc/group", group).unwrap_or(0) } else { 0 }
}

/// Create the missing allow files with root plus everyone who owns a crontab now (so no job
/// stops), and correct owner and mode on existing ones.
pub fn cron_allow_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let mut files: Vec<(&str, Vec<String>)> = Vec::new();
    if ctx.have("crontab") || ctx.exists("/usr/bin/crontab") {
        files.push(("/etc/cron.allow", std::iter::once("root".to_string()).chain(crontab_owners(ctx)).collect()));
    }
    if at_present(ctx) {
        files.push(("/etc/at.allow", vec!["root".into()]));
    }
    for (path, users) in files {
        let gid = allow_gid(ctx, path);
        let Some(m) = ctx.root.stat(path) else {
            plan.steps.push(Step::Write { path: path.into(), content: format!("{}\n", users.join("\n")), mode: 0o640 });
            if gid != 0 {
                plan.steps.push(Step::Chown { path: path.into(), uid: 0, gid });
            }
            continue;
        };
        let mode = m.mode & 0o640 | if gid != 0 { 0o040 } else { 0 };
        if m.mode != mode {
            plan.steps.push(Step::Chmod { path: path.into(), mode });
        }
        // whatever mode it had: at 0640 only its group reads it
        if m.uid != 0 || !["root", "crontab", "daemon"].contains(&group_name(ctx, m.gid).as_str()) || (gid != 0 && m.gid != gid) {
            plan.steps.push(Step::Chown { path: path.into(), uid: 0, gid });
        }
    }
    if plan.steps.is_empty() {
        return Err("nothing to change".into());
    }
    Ok(plan)
}

// ------------------------------------------------------------------------------- ssh

/// The effective sshd values, or the finding to return.
fn sshd_values(ctx: &Ctx) -> Result<&std::collections::HashMap<String, String>, Finding> {
    match ctx.sshd() {
        Ok(s) => Ok(&s.values),
        Err(e) if e == "not installed" => Err(Finding::na("the OpenSSH server is not installed")),
        Err(e) => Err(Finding::error(e.clone())),
    }
}

/// At least one of AllowUsers, AllowGroups, DenyUsers, DenyGroups limits who may log in.
pub fn ssh_access_detect(ctx: &Ctx, _: &Check) -> Finding {
    let v = match sshd_values(ctx) {
        Ok(v) => v,
        Err(f) => return f,
    };
    let set: Vec<String> = ["allowusers", "allowgroups", "denyusers", "denygroups"].iter().filter_map(|k| v.get(*k).filter(|x| !x.is_empty()).map(|x| format!("{k} {x}"))).collect();
    if set.is_empty() {
        Finding::fail("no AllowUsers/AllowGroups: every account with a password or key can log in over SSH").items(vec![
            "Add `AllowGroups sshusers` (or the admin group) to a file in /etc/ssh/sshd_config.d/, put the people who use SSH in that group, test a login from a second session, then reload sshd.".into(),
        ])
    } else {
        Finding::pass(set.join("; "))
    }
}

/// Banner is a file (the legal notice shown before login), not none.
pub fn ssh_banner_detect(ctx: &Ctx, _: &Check) -> Finding {
    let v = match sshd_values(ctx) {
        Ok(v) => v,
        Err(f) => return f,
    };
    match v.get("banner").map(String::as_str) {
        None | Some("none") | Some("") => Finding::fail("no SSH banner: users aren't warned that access is monitored before they log in"),
        Some(f) => Finding::pass(format!("banner {f}")),
    }
}

/// The notice written when /etc/issue.net has none, in the generic form CIS and the STIGs
/// describe (no operating system or version details).
const BANNER_TEXT: &str = "Authorized users only. All activity may be monitored and reported.\n";

/// Point Banner at /etc/issue.net, writing a plain notice there if it is missing or empty.
pub fn ssh_banner_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    if ctx.file("/etc/issue.net").is_none_or(|t| t.trim().is_empty()) {
        plan.steps.push(Step::Write { path: "/etc/issue.net".into(), content: BANNER_TEXT.into(), mode: 0o644 });
    }
    let p = super::fix_sshd(ctx, &[("Banner", "/etc/issue.net".to_string())])?;
    plan.steps.extend(p.steps);
    plan.after.extend(p.after);
    plan.notes.extend(p.notes);
    plan.notes.push("edit the notice in /etc/issue.net; keep operating system and version details out of it".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- sudo and su

/// No rule lets a user run sudo without a password: no NOPASSWD tag, no !authenticate, no group
/// exempted (exempt_group), in any file sudo or sudo-rs reads. Report only: automation accounts
/// depend on these, so the person decides.
pub fn sudo_auth_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !sudoers::installed(ctx) {
        return Finding::na("sudo is not installed");
    }
    let Some(s) = Sudoers::of_both(ctx) else { return Finding::error("can't read the sudoers file (needs root)") };
    let mut hits = Vec::new();
    for l in &s.lines {
        let skips = match l.defaults() {
            Some((_, o)) => o.iter().any(|o| o == "!authenticate" || exempts(o).is_some()),
            None => l.tag("NOPASSWD"),
        };
        if skips {
            hits.push(format!("{}: {}", l.place(), l.text));
        }
    }
    if hits.is_empty() && !s.unread.is_empty() {
        Finding::error(format!("sudoers includes {}, which can't be read: what it grants isn't known", s.unread.join(", ")))
    } else if hits.is_empty() {
        Finding::pass("every sudo rule asks for a password")
    } else {
        Finding::fail(format!("{} sudo rule{} run without a password: whoever gets that account's session is root", hits.len(), if hits.len() == 1 { "" } else { "s" })).items(hits)
    }
}

/// The Defaults lines that give some users, hosts, commands or targets a timestamp_timeout over
/// 15 minutes, or one that never ends, as FILE:LINE: TEXT.
fn long_timeouts_for_some(ctx: &Ctx) -> Vec<String> {
    let long = |o: &String| o.strip_prefix("timestamp_timeout=").and_then(|v| v.trim_matches('"').parse::<f64>().ok()).is_some_and(|n| !(0.0..=15.0).contains(&n));
    let lines = Sudoers::of(ctx).unwrap_or_default().lines;
    lines.iter().filter(|l| l.defaults().is_some_and(|(global, o)| !global && o.iter().any(long))).map(|l| format!("{}: {}", l.place(), l.text)).collect()
}

/// timestamp_timeout at most 15 minutes and not negative (a negative value never expires), for
/// everyone and for each user or command it is set for. sudo defaults to 15 (sudoers(5)).
pub fn sudo_timeout_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !sudoers::installed(ctx) {
        return Finding::na("sudo is not installed");
    }
    let Some(d) = sudo_defaults(ctx) else { return Finding::error("can't read the sudoers file (needs root)") };
    let some = long_timeouts_for_some(ctx);
    if !some.is_empty() {
        return Finding::fail("some users' or commands' sudo timestamp lasts longer than 15 minutes, or never ends").items(some);
    }
    match d.iter().rev().find_map(|o| o.strip_prefix("timestamp_timeout=")) {
        None => Finding::pass("timestamp_timeout is not set: sudo's default of 15 minutes applies"),
        Some(v) => match v.trim_matches('"').parse::<f64>() {
            Ok(n) if (0.0..=15.0).contains(&n) => Finding::pass(format!("sudo asks again after {n} minutes")),
            Ok(n) if n < 0.0 => Finding::fail("timestamp_timeout is negative: a sudo session never expires"),
            Ok(n) => Finding::fail(format!("timestamp_timeout = {n}: want 15 minutes or less")),
            Err(_) => Finding::error(format!("can't read timestamp_timeout = {v}")),
        },
    }
}

/// Defaults timestamp_timeout=15. It is for everyone: a longer one of someone's own still wins, so
/// that has to be changed where it is.
pub fn sudo_timeout_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    if let Some(l) = long_timeouts_for_some(ctx).first() {
        return Err(format!("{l}: change it there (visudo)"));
    }
    sudo_fix(ctx, "Defaults timestamp_timeout=15")
}

/// The su PAM file.
const PAM_SU: &str = "/etc/pam.d/su";
/// The empty group the fix makes su require.
const SU_GROUP: &str = "sugroup";

/// The members of a group in /etc/group: None when the group doesn't exist.
fn group_members(ctx: &Ctx, name: &str) -> Option<Vec<String>> {
    ctx.file("/etc/group")?.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 4 && f[0] == name).then(|| f[3].split(',').filter(|m| !m.is_empty()).map(str::to_string).collect())
    })
}

/// su requires membership of a group (pam_wheel use_uid group=X), and that group is empty, so
/// only root can su; admins use sudo, which is logged (CIS 5.2.7).
pub fn su_detect(ctx: &Ctx, _: &Check) -> Finding {
    let Some(text) = ctx.file(PAM_SU) else { return Finding::na("su has no PAM file here") };
    let wheel = pam_lines(&text).into_iter().find(|l| l.typ == "auth" && l.module == "pam_wheel.so" && matches!(l.control.as_str(), "required" | "requisite"));
    let Some(w) = wheel else { return Finding::fail("any user who knows another account's password can su to it (pam_wheel is not required)") };
    if pam_arg(&w, "use_uid").is_none() {
        return Finding::fail("pam_wheel is on but without use_uid, so it checks the wrong user");
    }
    let group = pam_arg(&w, "group").filter(|g| !g.is_empty()).unwrap_or("wheel").to_string();
    match group_members(ctx, &group) {
        None => Finding::fail(format!("su requires group {group}, which doesn't exist")),
        Some(m) if m.is_empty() => Finding::pass(format!("su requires the empty group {group}: only root can use it")),
        Some(m) => Finding::warn(format!("su is limited to group {group}: {}", m.join(", "))).items(vec!["CIS asks for an empty group, so that people use sudo instead".into()]),
    }
}

/// Create an empty group and require it in /etc/pam.d/su, right after pam_rootok (so root can
/// still su).
pub fn su_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let text = ctx.file(PAM_SU).ok_or("su has no PAM file here")?;
    let mut plan = Plan::default();
    if group_members(ctx, SU_GROUP).is_none() {
        for f in ["/etc/group", "/etc/gshadow"].into_iter().filter(|f| ctx.exists(f)) {
            plan.steps.push(Step::SnapshotLines { path: f.into(), name: SU_GROUP.into(), group: true });
        }
        plan.steps.push(Step::run(&["groupadd", SU_GROUP]));
    }
    let rule = format!("auth       required   pam_wheel.so use_uid group={SU_GROUP}");
    let mut out: Vec<String> = Vec::new();
    let mut placed = false;
    for l in text.lines() {
        // an existing pam_wheel line is replaced by ours
        if pam_lines(l).first().is_some_and(|p| p.typ == "auth" && p.module == "pam_wheel.so") {
            if !placed {
                out.push(rule.clone());
                placed = true;
            }
            continue;
        }
        out.push(l.to_string());
        if !placed && pam_lines(l).first().is_some_and(|p| p.module == "pam_rootok.so") {
            out.push(rule.clone());
            placed = true;
        }
    }
    if !placed {
        // no pam_rootok: before the first auth line
        let at = out.iter().position(|l| pam_lines(l).first().is_some_and(|p| p.typ == "auth")).unwrap_or(out.len());
        out.insert(at, rule);
    }
    plan.steps.push(Step::Write { path: PAM_SU.into(), content: out.join("\n") + "\n", mode: 0o644 });
    Ok(plan)
}

// ------------------------------------------------------------------------------- USBGuard

/// USBGuard's rules.
const USBG_RULES: &str = "/etc/usbguard/rules.conf";
/// USBGuard's daemon settings.
const USBG_CONF: &str = "/etc/usbguard/usbguard-daemon.conf";

/// USBGuard installed and running, with a policy, auditing to the Linux audit log (STIG
/// RHEL-09-291015..291030). N/A with no USB bus (most VMs and containers).
pub fn usbguard_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("devices belong to the container host");
    }
    if ctx.list("/sys/bus/usb/devices").is_empty() {
        return Finding::na("no USB bus on this machine");
    }
    if !ctx.installed().contains("usbguard") && !ctx.have("usbguard") {
        return Finding::fail("USBGuard is not installed: any USB device (a keyboard emulator, a network adapter) is accepted when plugged in");
    }
    let mut problems = Vec::new();
    match unit_states(ctx, &["usbguard.service"]).first() {
        Some(u) if u.active == "active" && is_enabled(&u.enabled) => {}
        Some(u) => problems.push(format!("usbguard.service is {} and {}", u.enabled, u.active)),
        None => problems.push("usbguard.service is missing".into()),
    }
    if ctx.root.stat(USBG_RULES).is_none_or(|m| m.len == 0) {
        problems.push(format!("{USBG_RULES} is empty: no policy, so the daemon's default decides").to_string());
    }
    let conf = conf_values(&ctx.file(USBG_CONF).unwrap_or_default());
    if !get(&conf, "auditbackend").is_some_and(|v| v.eq_ignore_ascii_case("LinuxAudit")) {
        problems.push(format!("(warn) {USBG_CONF}: AuditBackend is not LinuxAudit, so decisions aren't in the audit log"));
    }
    verdict(problems, "USBGuard enforces a device policy", "USBGuard problems")
}

/// Install USBGuard, write a policy that allows the devices attached now, and start it.
pub fn usbguard_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let installed = ctx.installed().contains("usbguard") || ctx.have("usbguard");
    if !installed {
        // A package that starts its daemon on install with an empty policy can block the keyboard
        // in use before the policy below exists: the unit stays masked until then.
        plan.steps.push(Step::run_undo(&["systemctl", "mask", "usbguard.service"], &["systemctl", "unmask", "usbguard.service"]));
        let inst = packages::install_argv(ctx.family, &["usbguard"]).ok_or("no supported package manager")?;
        let rm = packages::remove_argv(ctx.family, &["usbguard"]).ok_or("no supported package manager")?;
        plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
    }
    if !installed || ctx.root.stat(USBG_RULES).is_none_or(|m| m.len == 0) {
        plan.steps.push(Step::Snapshot { path: USBG_RULES.into() });
        plan.steps.push(Step::run(&["sh", "-c", "umask 077; usbguard generate-policy > /etc/usbguard/rules.conf"]));
        // an empty policy would block everything plugged in now
        plan.steps.push(Step::check(&["test", "-s", USBG_RULES]));
    }
    if let Some(t) = ctx.file(USBG_CONF)
        && !get(&conf_values(&t), "auditbackend").is_some_and(|v| v.eq_ignore_ascii_case("LinuxAudit"))
    {
        plan.steps.push(Step::Write { path: USBG_CONF.into(), content: set_conf_keys(&t, &[("AuditBackend", "LinuxAudit")], "="), mode: 0o600 });
    }
    if !installed {
        plan.steps.push(Step::run(&["systemctl", "unmask", "usbguard.service"]));
    }
    plan.steps.push(crate::sys::systemd::start_step("usbguard.service", crate::sys::systemd::now(ctx, "usbguard.service")));
    plan.steps.push(Step::run(&["systemctl", "try-restart", "usbguard.service"]));
    plan.notes.push("the policy allows the devices plugged in now; list others with `usbguard list-devices` and allow one with `usbguard allow-device ID`".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- Bluetooth

/// Whether this machine boots to a desktop or runs on battery (a laptop): then Bluetooth may be
/// wanted for a headset or a keyboard, and its absence today is weaker evidence.
fn has_desktop_or_battery(ctx: &Ctx) -> bool {
    let battery = ctx.list("/sys/class/power_supply").iter().any(|b| ctx.file(&format!("/sys/class/power_supply/{b}/type")).is_some_and(|t| t.trim() == "Battery"));
    battery || ctx.cmd(&["systemctl", "get-default"]).out.trim() == "graphical.target"
}

/// Bluetooth off where nothing can use it (CIS 3.1.3, DISA STIG RHEL-09-291035): with no
/// controller (no hci device in /sys/class/bluetooth) the stack only adds attack surface. A
/// machine with a controller is N/A; a desktop or laptop without one only warns, since an
/// adapter may be plugged in later.
pub fn bluetooth_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("devices belong to the container host");
    }
    let hci: Vec<String> = ctx.list("/sys/class/bluetooth").into_iter().filter(|n| n.starts_with("hci")).collect();
    if !hci.is_empty() {
        return Finding::na(format!("a Bluetooth controller is present ({}): whether it is wanted is the owner's call", hci.join(", ")));
    }
    let mut problems = Vec::new();
    let (st, msg) = super::module_state(ctx, "bluetooth");
    if matches!(st, Status::Fail | Status::Warn) && !msg.contains("built into") {
        problems.push(format!("the bluetooth module can load: {msg}"));
    }
    if let Some(u) = unit_states(ctx, &["bluetooth.service"]).first()
        && (u.active == "active" || is_enabled(&u.enabled))
    {
        problems.push(format!("bluetooth.service is {} and {}", u.enabled, u.active));
    }
    if problems.is_empty() {
        return Finding::pass("no Bluetooth controller, and the stack can't start");
    }
    let f = verdict(problems, "", "parts of the Bluetooth stack can still start");
    if has_desktop_or_battery(ctx) {
        // a desktop or laptop: no adapter now, but one may be plugged in
        let mut f = f;
        f.status = Status::Warn;
        f.detail = format!("no Bluetooth controller found, but this is a desktop or laptop: {}", f.detail);
        return f;
    }
    f
}

/// Block the bluetooth module (ctrlpanel's modprobe.d file) and stop and mask bluetooth.service.
pub fn bluetooth_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let mut plan = super::block_modules_plan(ctx, &["bluetooth"]).unwrap_or_default();
    if let Some(u) = unit_states(ctx, &["bluetooth.service"]).first()
        && u.enabled != "masked"
    {
        plan.steps.push(crate::sys::systemd::stop_step("bluetooth.service", crate::sys::systemd::now(ctx, "bluetooth.service")));
        plan.steps.push(Step::run_undo(&["systemctl", "mask", "bluetooth.service"], &["systemctl", "unmask", "bluetooth.service"]));
    }
    if plan.steps.is_empty() {
        return Err("nothing to change".into());
    }
    plan.notes.push("a module already loaded stays until the next boot or `modprobe -r btusb bluetooth`".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- kernel command line

/// The Kernel Self Protection Project's command-line options that cost little at run time
/// (kspp.github.io/Recommended_Settings): the parameter, the value it wants (empty for a flag),
/// the kernel config line that makes it the default without the parameter, a /sys file that
/// shows it, whether it exists only on x86-64, and what it does. Left out on purpose: nosmt and
/// slub_debug (slow), init_on_free (costly on allocation-heavy loads) and options too new for
/// most kernels.
pub const KSPP_PARAMS: [(&str, &str, &str, &str, bool, &str); 6] = [
    ("init_on_alloc", "1", "CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y", "", false, "zeroes memory when it is handed out, so old data can't leak through it"),
    ("slab_nomerge", "", "# CONFIG_SLAB_MERGE_DEFAULT is not set", "", false, "keeps slab caches apart, so a heap overflow can't reach objects of other types"),
    ("page_alloc.shuffle", "1", "", "/sys/module/page_alloc/parameters/shuffle", false, "randomizes the page allocator's free lists"),
    ("randomize_kstack_offset", "on", "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y", "", false, "moves the kernel stack by a random offset on every system call"),
    ("iommu.strict", "1", "CONFIG_IOMMU_DEFAULT_DMA_STRICT=y", "", false, "takes memory away from devices as soon as it is unmapped"),
    ("vsyscall", "none", "CONFIG_LEGACY_VSYSCALL_NONE=y", "", true, "removes the fixed-address vsyscall page, a classic exploit gadget"),
];

/// Each KSPP option that is off: (the parameter to add, why). On when the running kernel got the
/// parameter, when its /sys file says so, or when the kernel's build makes it the default
/// (/boot/config-RELEASE). With no build config to read, an option without the parameter counts
/// as off.
pub fn kspp_missing(ctx: &Ctx) -> Vec<(String, String)> {
    let cmdline = ctx.file("/proc/cmdline").unwrap_or_default();
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let release = ctx.file("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let config = ctx.file(&format!("/boot/config-{release}")).unwrap_or_default();
    let x86 = ctx.is_fake() || std::env::consts::ARCH == "x86_64";
    let mut out = Vec::new();
    for (key, want, cfg, sys, x86_only, what) in KSPP_PARAMS {
        if x86_only && !x86 {
            continue;
        }
        let param = if want.is_empty() { key.to_string() } else { format!("{key}={want}") };
        let given = words.iter().find(|w| w.split('=').next() == Some(key));
        let on = match given {
            Some(w) => want.is_empty() || w.split_once('=').is_some_and(|(_, v)| v == want),
            None => (!sys.is_empty() && ctx.file(sys).is_some_and(|v| matches!(v.trim(), "Y" | "1"))) || (!cfg.is_empty() && config.lines().any(|l| l.trim() == cfg)),
        };
        if !on {
            let now = given.map(|w| format!(" (the kernel got {w})")).unwrap_or_default();
            out.push((param, format!("{what}{now}")));
        }
    }
    out
}

/// KSPP's low-cost boot options. A warning, not a failure: these are a hardening project's
/// recommendations, not a benchmark's requirements.
pub fn kspp_cmdline_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the kernel and its command line belong to the container host");
    }
    let missing = kspp_missing(ctx);
    if missing.is_empty() {
        return Finding::pass("the kernel runs with KSPP's low-cost hardening options");
    }
    Finding::warn(format!("{} of KSPP's low-cost boot options are off", missing.len())).items(missing.into_iter().map(|(p, w)| format!("{p}: {w}")).collect())
}

/// Add the missing options to the kernel command line with the boot loader's own tool, as
/// Startup > Boot does. They take effect at the next boot.
pub fn kspp_cmdline_fix(ctx: &Ctx, _: &Check, _: &Finding) -> Result<Plan, String> {
    let b = crate::sys::startup::boot_info(&ctx.root, ctx.family);
    let configured = b.cmdline.clone().unwrap_or_default();
    let params: Vec<String> = kspp_missing(ctx).into_iter().map(|(p, _)| p).filter(|p| !configured.split_whitespace().any(|w| w == p)).collect();
    if params.is_empty() {
        return Err("the boot loader already has them: they take effect at the next boot".into());
    }
    let refs: Vec<&str> = params.iter().map(String::as_str).collect();
    let mut plan = crate::sys::startup::params_plan(&ctx.root, ctx.family, &b, &refs, true)?;
    plan.notes.push("vsyscall=none stops very old programs (static binaries from before glibc 2.14) that call the vsyscall page".into());
    Ok(plan)
}

// ------------------------------------------------------------------------------- logs off the host

/// Services that ship logs off the host: the journal's own uploader and common agents.
pub const LOG_SHIPPERS: [&str; 18] = [
    "systemd-journal-upload.service",
    "vector.service",
    "fluent-bit.service",
    "td-agent-bit.service",
    "fluentd.service",
    "td-agent.service",
    "filebeat.service",
    "elastic-agent.service",
    "SplunkForwarder.service",
    "otelcol.service",
    "otelcol-contrib.service",
    "wazuh-agent.service",
    "nxlog.service",
    "google-cloud-ops-agent.service",
    "amazon-cloudwatch-agent.service",
    "datadog-agent.service",
    "promtail.service",
    "alloy.service",
];

/// Logs leave the host: an rsyslog or syslog-ng rule with a network destination, auditd's
/// remote plugin, or a running log shipper. Logs kept only on the machine are the first thing an
/// intruder with root clears (ATT&CK T1070.002).
pub fn log_remote_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("a container's output is collected by its runtime on the host");
    }
    use crate::sys::logging::{self, Kind};
    let mut found: Vec<String> = Vec::new();
    found.extend(logging::rsyslog(ctx).rules.iter().filter(|r| r.dest.kind == Kind::Remote).map(|r| format!("rsyslog: {} ({})", r.dest.label(), r.place)));
    found.extend(logging::syslog_ng(ctx).0.iter().filter(|r| r.dest.kind == Kind::Remote).map(|r| format!("syslog-ng: {} ({})", r.dest.label(), r.place)));
    let au = conf_values(&ctx.file("/etc/audit/plugins.d/au-remote.conf").or_else(|| ctx.file("/etc/audisp/plugins.d/au-remote.conf")).unwrap_or_default());
    if get(&au, "active").is_some_and(|v| v == "yes") {
        found.push("auditd: the au-remote plugin is active".into());
    }
    for u in unit_states(ctx, &LOG_SHIPPERS) {
        if u.active == "active" {
            found.push(format!("{} is running", u.name));
        }
    }
    if found.is_empty() {
        Finding::fail("logs stay on this machine: whoever gets root here can erase the evidence").items(vec![
            "rsyslog: add `*.* @@LOGHOST:514` (TCP) to a file in /etc/rsyslog.d/ and restart rsyslog; Logs > Overview (s) edits the configuration.".into(),
            "journald: install systemd-journal-remote on a collector and systemd-journal-upload here (URL= in /etc/systemd/journal-upload.conf).".into(),
            "Or run your SIEM's agent (Elastic Agent, Splunk Universal Forwarder, Wazuh, Fluent Bit, Vector, OpenTelemetry Collector).".into(),
        ])
    } else {
        Finding::pass(found[0].clone()).items(found)
    }
}

// ------------------------------------------------------------------------------- NTS

/// The files chrony reads sources from: its main file and the conf.d and sources.d directories
/// the distributions use.
fn chrony_source_files(ctx: &Ctx) -> Vec<String> {
    let mut v: Vec<String> = ["/etc/chrony.conf", "/etc/chrony/chrony.conf"].iter().filter(|p| ctx.exists(p)).map(|p| p.to_string()).collect();
    for d in ["/etc/chrony/conf.d", "/etc/chrony/sources.d", "/etc/chrony.d", "/run/chrony-dhcp"] {
        v.extend(ctx.list(d).into_iter().filter(|n| n.ends_with(".conf") || n.ends_with(".sources")).map(|n| format!("{d}/{n}")));
    }
    v
}

/// chrony's time sources are authenticated with NTS (RFC 8915; chrony.conf(5), the nts option).
/// Without it, anyone on the path can shift the clock, which breaks certificate and Kerberos
/// checks and muddles log timelines. A warning: NTS needs servers that offer it.
pub fn nts_detect(ctx: &Ctx, _: &Check) -> Finding {
    if ctx.in_container {
        return Finding::na("the clock belongs to the container host");
    }
    let chrony = unit_states(ctx, &["chronyd.service", "chrony.service"]).iter().any(|u| u.active == "active");
    if !chrony {
        return Finding::na("chrony isn't the running time service; this check reads chrony's sources");
    }
    let mut all = Vec::new();
    for f in chrony_source_files(ctx) {
        for l in ctx.file(&f).unwrap_or_default().lines() {
            let w: Vec<&str> = l.split_whitespace().collect();
            if matches!(w.first(), Some(&("server" | "pool" | "peer"))) {
                all.push((w.contains(&"nts"), format!("{} {} ({f})", w[0], w.get(1).unwrap_or(&"?"))));
            }
        }
    }
    if all.is_empty() {
        return Finding::warn("chrony runs but no server or pool lines were found (it may get them from DHCP)");
    }
    let nts = all.iter().filter(|(n, _)| *n).count();
    if nts > 0 {
        return Finding::pass(format!("{nts} of {} time sources use NTS", all.len()));
    }
    let mut items: Vec<String> = all.into_iter().map(|(_, s)| s).collect();
    items.push("Add `server time.cloudflare.com iburst nts` (or another NTS server) to a file in /etc/chrony/sources.d/, then `chronyc reload sources`.".into());
    Finding::warn("no time source uses NTS: the clock can be shifted by anyone on the network path").items(items)
}

// ------------------------------------------------------------------------------- guards

/// route_localnet is how kube-proxy reaches NodePorts on 127.0.0.1: N/A on Kubernetes nodes.
pub fn guard_kube(ctx: &Ctx) -> Option<String> {
    ["/var/lib/kubelet", "/etc/kubernetes"].iter().find(|p| ctx.exists(p)).map(|p| format!("a Kubernetes node ({p}): kube-proxy sets route_localnet=1 for NodePorts on localhost"))
}

/// ARP hardening breaks keepalived/VRRP failover addresses: N/A where keepalived is set up.
pub fn guard_vrrp(ctx: &Ctx) -> Option<String> {
    ctx.exists("/etc/keepalived/keepalived.conf").then(|| "keepalived is configured: its floating addresses rely on the kernel's default ARP replies".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Brackets keep `[success=1 default=ignore]` as one control; leading `-` is dropped.
    #[test]
    fn pam_parsing() {
        let l = pam_lines("# x\nauth [success=1 default=ignore] pam_unix.so nullok\n-auth optional /lib/security/pam_gnome_keyring.so\nauth required pam_faillock.so preauth deny=4\n");
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].control, "[success=1 default=ignore]");
        assert_eq!(l[0].module, "pam_unix.so");
        assert_eq!(l[1].typ, "auth");
        assert_eq!(l[1].module, "pam_gnome_keyring.so");
        assert_eq!(pam_arg(&l[2], "deny"), Some("4"));
        assert_eq!(pam_arg(&l[2], "preauth"), Some(""));
        assert_eq!(pam_arg(&l[0], "nullok"), Some(""));
    }

    /// Keys are replaced in place, duplicates dropped, missing ones appended, flags written bare.
    #[test]
    fn conf_keys() {
        let t = "# deny = 3\ndeny = 9\nfoo=1\ndeny=8\n";
        let out = set_conf_keys(t, &[("deny", "3"), ("even_deny_root", "")], " = ");
        assert!(out.contains("# deny = 3\ndeny = 3\nfoo=1\n"), "{out}");
        assert!(!out.contains("deny=8") && out.ends_with("even_deny_root\n"), "{out}");
        let v = conf_values(&out);
        assert_eq!(get(&v, "deny"), Some("3"));
        assert_eq!(get(&v, "even_deny_root"), Some(""));
    }

    /// Settings as the PAM modules read them: a comment after the value, no spaces around the =,
    /// a space instead of it; a rewritten line replaces each of these.
    #[test]
    fn conf_line_forms() {
        for l in ["deny = 50", "deny=50", "deny 50", "  deny\t=\t50  # five tries", "deny = 50#x", "Deny =50"] {
            assert_eq!(get(&conf_values(l), "deny"), Some("50"), "{l}");
            assert_eq!(set_conf_keys(l, &[("deny", "3")], " = "), "deny = 3\n", "{l}");
        }
        assert_eq!(get(&conf_values("even_deny_root # yes"), "even_deny_root"), Some(""));
        assert_eq!(get(&conf_values("badwords = a b = c"), "badwords"), Some("a b = c"));
        assert!(conf_values("# deny = 3\n\n  #x\n").is_empty());
    }

    /// Options go into the matching fstab line only; a missing line is None.
    #[test]
    fn fstab_options() {
        let f = "UUID=1 / ext4 defaults 0 1\nUUID=2 /home ext4 defaults 0 2\n# UUID=3 /var/tmp ext4 defaults 0 2\n";
        let out = fstab_with_options(f, "/home", &["nodev", "nosuid"]).unwrap();
        assert!(out.contains("UUID=2\t/home\text4\tnodev,nosuid\t0\t2"), "{out}");
        assert!(out.contains("UUID=1 / ext4 defaults 0 1"));
        assert!(fstab_with_options(f, "/var/tmp", &["noexec"]).is_none());
    }
}
