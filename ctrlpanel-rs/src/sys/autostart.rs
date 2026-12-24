// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Open the panel when someone logs in over SSH: everyone, or the users and groups named. A login
//! shell reads a hook that asks `ctrlpanel autostart allowed` whether this user is one of them,
//! and if so starts the panel; quitting it leaves the person at their shell.
//!
//! The hook runs only for an interactive SSH login with a terminal: `SSH_TTY` is set (sshd sets
//! it when it allocates a terminal), standard input and output are terminals, and the shell is
//! interactive, and the terminal is at least the 60x17 the panel needs (a terminal with no size,
//! as `ssh -tt` from a script gives, gets the plain shell). So `ssh host command`, scp, sftp and
//! rsync never see it, nor does a shell started inside the panel (`CTRLPANEL_AUTOSTARTED` is set
//! there). A person who doesn't want it touches
//! `~/.config/ctrlpanel/no-autostart` (`ctrlpanel autostart me off`).
//!
//! | Shell | What it reads at login | Hook |
//! |---|---|---|
//! | bash, sh, dash, ksh | /etc/profile, which sources /etc/profile.d/*.sh on every family | /etc/profile.d/zz-ctrlpanel-autostart.sh |
//! | zsh on the RHEL family and Arch | /etc/zprofile or /etc/zsh/zprofile, which source /etc/profile | (the same) |
//! | zsh on Debian and Ubuntu | /etc/zsh/zprofile, which doesn't (it is comments only) | a marked block in /etc/zsh/zprofile |
//! | fish | /etc/fish/conf.d/*.fish | /etc/fish/conf.d/zz-ctrlpanel-autostart.fish |
//!
//! (Checked on Ubuntu 24.04, Debian 12, AlmaLinux 9, Fedora 44 and Arch: their /etc/profile,
//! zprofile and fish directories as installed.)

use serde::Serialize;

use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::util::sanitize;

/// Who gets the panel.
pub const CONF: &str = "/etc/ctrlpanel/autostart.conf";
/// The hook every POSIX login shell reads (zz: after the other profile.d scripts set PATH).
pub const PROFILE_HOOK: &str = "/etc/profile.d/zz-ctrlpanel-autostart.sh";
/// fish's hook.
pub const FISH_HOOK: &str = "/etc/fish/conf.d/zz-ctrlpanel-autostart.fish";
/// Debian's zsh login file, which doesn't read /etc/profile.
pub const ZPROFILE: &str = "/etc/zsh/zprofile";
/// A person's own opt-out, under their home.
pub const OPT_OUT: &str = ".config/ctrlpanel/no-autostart";

/// The marked block the panel adds to Debian's zprofile.
const Z_BEGIN: &str = "# >>> ctrlpanel autostart (managed: ctrlpanel autostart off removes it)";
const Z_END: &str = "# <<< ctrlpanel autostart";

/// The POSIX shell hook.
pub const SH_HOOK: &str = "# Managed by ctrlpanel: open the panel on interactive SSH logins (ctrlpanel autostart).
# Only with a terminal (SSH_TTY, stdin and stdout), in an interactive shell: never for
# `ssh host command`, scp, sftp or rsync, nor inside the panel itself. Who gets it is in
# /etc/ctrlpanel/autostart.conf; ~/.config/ctrlpanel/no-autostart opts a person out.
if [ -n \"${SSH_TTY:-}\" ] && [ -z \"${CTRLPANEL_AUTOSTARTED:-}\" ] && [ \"${TERM:-dumb}\" != dumb ] && [ -t 0 ] && [ -t 1 ]; then
    # the panel needs 60x17; a terminal with no size (ssh -tt from a script) or a smaller one
    # gets the plain shell
    ctrlpanel_size=$(stty size 2>/dev/null)
    case $- in
    *i*)
        if [ \"${ctrlpanel_size% *}\" -ge 17 ] 2>/dev/null && [ \"${ctrlpanel_size#* }\" -ge 60 ] 2>/dev/null && [ ! -e \"${HOME:-/nonexistent}/.config/ctrlpanel/no-autostart\" ] && command -v ctrlpanel >/dev/null 2>&1 && ctrlpanel autostart allowed >/dev/null 2>&1; then
            CTRLPANEL_AUTOSTARTED=1
            export CTRLPANEL_AUTOSTARTED
            ctrlpanel
        fi
        ;;
    esac
    unset ctrlpanel_size
fi
";

/// fish's hook, the same conditions in fish.
pub const FISH_HOOK_TEXT: &str = "# Managed by ctrlpanel: open the panel on interactive SSH logins (ctrlpanel autostart).
# The same conditions as /etc/profile.d/zz-ctrlpanel-autostart.sh.
if status is-login; and status is-interactive; and set -q SSH_TTY; and not set -q CTRLPANEL_AUTOSTARTED; and test \"$TERM\" != dumb; and test -t 0; and test -t 1
    set -l size (stty size 2>/dev/null | string split ' ')
    if test (count $size) -eq 2; and test $size[1] -ge 17; and test $size[2] -ge 60; and not test -e \"$HOME/.config/ctrlpanel/no-autostart\"; and command -q ctrlpanel; and ctrlpanel autostart allowed >/dev/null 2>&1
        set -gx CTRLPANEL_AUTOSTARTED 1
        ctrlpanel
    end
end
";

/// Who the panel opens for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Who {
    /// Everyone who logs in over SSH.
    pub all: bool,
    /// These users.
    pub users: Vec<String>,
    /// Members of these groups.
    pub groups: Vec<String>,
}

impl Who {
    /// "all", or "alice bob @wheel".
    pub fn describe(&self) -> String {
        if self.all {
            return "all".into();
        }
        self.users.iter().cloned().chain(self.groups.iter().map(|g| format!("@{g}"))).collect::<Vec<_>>().join(" ")
    }
}

/// A user or group name as useradd and groupadd take them (NAME_REGEX's default, allowing the
/// trailing $ of machine accounts).
fn valid_name(n: &str) -> bool {
    let n = n.strip_suffix('$').unwrap_or(n);
    !n.is_empty() && n.len() <= 32 && n.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_') && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-.".contains(c))
}

/// "all", or users and @groups separated by spaces or commas.
pub fn parse_who(spec: &str) -> Result<Who, String> {
    let words: Vec<&str> = spec.split([' ', ',', '\t']).map(str::trim).filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return Err("name the users and @groups it opens for, or all".into());
    }
    if words.iter().any(|w| w.eq_ignore_ascii_case("all")) {
        return if words.len() == 1 { Ok(Who { all: true, ..Who::default() }) } else { Err("all can't be combined with names".into()) };
    }
    let mut w = Who::default();
    for x in words {
        let (name, group) = match x.strip_prefix('@') {
            Some(g) => (g, true),
            None => (x, false),
        };
        if !valid_name(name) {
            return Err(format!("{} isn't a user or group name", sanitize(x)));
        }
        let list = if group { &mut w.groups } else { &mut w.users };
        if !list.iter().any(|y| y == name) {
            list.push(name.to_string());
        }
    }
    Ok(w)
}

/// The configuration's "users = ..." line; None when there is none.
pub fn parse_conf(text: &str) -> Option<Who> {
    text.lines().map(str::trim).filter(|l| !l.starts_with('#')).find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "users").then(|| parse_who(v.trim()).ok())?
    })
}

/// The configuration file's text.
pub fn conf_text(w: &Who) -> String {
    format!("# Managed by ctrlpanel (ctrlpanel autostart): who gets the panel when they log in over SSH.\n# all, or user names and @group names.\nusers = {}\n", w.describe())
}

/// Whether `user`, a member of `groups`, gets the panel.
pub fn allowed(w: &Who, user: &str, groups: &[String]) -> bool {
    w.all || w.users.iter().any(|u| u == user) || w.groups.iter().any(|g| groups.contains(g))
}

/// The groups a user is in: the primary group and the supplementary ones in /etc/group (and
/// whatever NSS adds, through `id -Gn` when it runs).
pub fn groups_of(user: &str) -> Vec<String> {
    let o = crate::util::run(&["id", "-Gn", user]);
    if o.ok() {
        return o.out.split_whitespace().map(String::from).collect();
    }
    crate::sys::users::groups().into_iter().filter(|g| g.members.iter().any(|m| m == user)).map(|g| g.name).collect()
}

/// The current state.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// Who it opens for; None when it is off.
    pub who: Option<Who>,
    /// The hooks in place.
    pub hooks: Vec<String>,
    /// Shells installed here that no hook reaches.
    pub missed: Vec<String>,
}

/// zsh's login file on this machine, when zsh is installed and the file doesn't already read
/// /etc/profile (Debian's), so the panel's block is needed.
fn zprofile_needs_hook(ctx: &Ctx) -> bool {
    ctx.file(ZPROFILE).is_some_and(|t| !t.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| l.contains("/etc/profile")) || t.contains(Z_BEGIN))
}

/// Read the state.
pub fn status(ctx: &Ctx) -> State {
    let who = ctx.file(CONF).and_then(|t| parse_conf(&t));
    let mut hooks = Vec::new();
    if ctx.exists(PROFILE_HOOK) {
        hooks.push(PROFILE_HOOK.to_string());
    }
    if ctx.exists(FISH_HOOK) {
        hooks.push(FISH_HOOK.to_string());
    }
    if ctx.file(ZPROFILE).is_some_and(|t| t.contains(Z_BEGIN)) {
        hooks.push(ZPROFILE.to_string());
    }
    let mut missed = Vec::new();
    if who.is_some() {
        if ctx.exists("/etc/fish") && !ctx.exists(FISH_HOOK) {
            missed.push("fish".into());
        }
        if zprofile_needs_hook(ctx) && !ctx.file(ZPROFILE).is_some_and(|t| t.contains(Z_BEGIN)) {
            missed.push("zsh".into());
        }
    }
    State { who, hooks, missed }
}

/// zprofile's text without the panel's block.
fn without_block(text: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for l in text.lines() {
        if l.trim() == Z_BEGIN {
            skip = true;
            continue;
        }
        if skip && l.trim() == Z_END {
            skip = false;
            continue;
        }
        if !skip {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// zprofile's text with the panel's block at the end: the POSIX hook, read in sh emulation.
fn with_block(text: &str) -> String {
    let mut s = without_block(text);
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s.push_str(&format!("{Z_BEGIN}\n[ -r {PROFILE_HOOK} ] && emulate sh -c '. {PROFILE_HOOK}'\n{Z_END}\n"));
    s
}

/// Turn it on (or change who it opens for): the configuration and a hook for each shell here.
pub fn on_plan(ctx: &Ctx, who: &Who) -> Result<Plan, String> {
    let names: Vec<String> = who.users.iter().cloned().chain(who.groups.iter().map(|g| format!("@{g}"))).collect();
    crate::sys::manage::known_names(ctx, &names.iter().map(String::as_str).collect::<Vec<_>>())?;
    let mut plan = Plan::new(format!("Open ctrlpanel on SSH logins for {}", if who.all { "everyone".to_string() } else { who.describe() }), "settings");
    plan.steps.push(Step::Mkdir { path: "/etc/ctrlpanel".into(), mode: 0o755 });
    plan.steps.push(Step::Write { path: CONF.into(), content: conf_text(who), mode: 0o644 });
    plan.steps.push(Step::Write { path: PROFILE_HOOK.into(), content: SH_HOOK.into(), mode: 0o644 });
    plan.steps.push(Step::check(&["sh", "-n", PROFILE_HOOK]));
    if ctx.exists("/etc/fish") {
        plan.steps.push(Step::Mkdir { path: "/etc/fish/conf.d".into(), mode: 0o755 });
        plan.steps.push(Step::Write { path: FISH_HOOK.into(), content: FISH_HOOK_TEXT.into(), mode: 0o644 });
        if ctx.have("fish") {
            plan.steps.push(Step::check(&["fish", "--no-execute", FISH_HOOK]));
        }
    }
    if zprofile_needs_hook(ctx) {
        plan.steps.push(Step::Write { path: ZPROFILE.into(), content: with_block(&ctx.file(ZPROFILE).unwrap_or_default()), mode: 0o644 });
        plan.notes.push(format!("{ZPROFILE} doesn't read /etc/profile here, so zsh logins get a marked block that reads the hook"));
    }
    plan.notes.push("only interactive SSH logins with a terminal: ssh host command, scp, sftp and rsync are untouched; quitting the panel leaves the shell".into());
    plan.notes.push(format!("anyone can opt out for themselves: ctrlpanel autostart me off (creates ~/{OPT_OUT})"));
    Ok(plan)
}

/// Turn it off: every hook and the configuration go.
pub fn off_plan(ctx: &Ctx) -> Result<Plan, String> {
    let st = status(ctx);
    if st.who.is_none() && st.hooks.is_empty() {
        return Err("opening the panel on SSH logins is already off".into());
    }
    let mut plan = Plan::new("Stop opening ctrlpanel on SSH logins", "settings");
    for p in [PROFILE_HOOK, FISH_HOOK, CONF] {
        if ctx.exists(p) {
            plan.steps.push(Step::Remove { path: p.into() });
        }
    }
    if let Some(t) = ctx.file(ZPROFILE).filter(|t| t.contains(Z_BEGIN)) {
        plan.steps.push(Step::Write { path: ZPROFILE.into(), content: without_block(&t), mode: 0o644 });
    }
    Ok(plan)
}

/// A person's own opt-out: create or remove ~/.config/ctrlpanel/no-autostart. Their own file, so
/// no plan and no root.
pub fn me(home: &str, on: bool) -> Result<String, String> {
    let path = format!("{}/{OPT_OUT}", home.trim_end_matches('/'));
    if on {
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(format!("the panel opens again when you log in over SSH (removed {path})")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok("you haven't opted out".into()),
            Err(e) => Err(format!("{path}: {e}")),
        }
    } else {
        let dir = std::path::Path::new(&path).parent().map(|p| p.to_path_buf()).unwrap_or_default();
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::write(&path, "the panel doesn't open at SSH logins for this account (ctrlpanel autostart me on undoes it)\n").map_err(|e| format!("{path}: {e}"))?;
        Ok(format!("the panel no longer opens when you log in over SSH ({path})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A misspelt account or group is refused: the panel would open for nobody, with only a note to say
    /// so, and for a group nothing at all.
    #[test]
    fn it_opens_for_accounts_that_exist() {
        let dir = std::env::temp_dir().join(format!("cp-autostart-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("etc/passwd"), "alice:x:1000:1000::/home/alice:/bin/sh\n").unwrap();
        std::fs::write(dir.join("etc/group"), "wheel:x:10:alice\n").unwrap();
        let ctx = Ctx::fake(crate::fsys::Root(dir.clone()), crate::distro::Family::Rhel, &[]);
        let on = |w: &str| on_plan(&ctx, &parse_who(w).unwrap());
        assert!(on("all").is_ok() && on("alice @wheel").is_ok());
        assert!(on("alcie").unwrap_err().contains("no account named alcie"));
        assert!(on("alice @weel").unwrap_err().contains("no group named weel"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Who it opens for: all, users and @groups; names checked; all alone.
    #[test]
    fn who_parsing() {
        assert_eq!(parse_who("all").unwrap(), Who { all: true, ..Who::default() });
        let w = parse_who("alice, bob @wheel  @sudo alice").unwrap();
        assert_eq!((w.users.clone(), w.groups.clone()), (vec!["alice".to_string(), "bob".into()], vec!["wheel".to_string(), "sudo".into()]));
        assert_eq!(w.describe(), "alice bob @wheel @sudo");
        assert!(parse_who("all alice").is_err());
        assert!(parse_who("").is_err());
        assert!(parse_who("al;ice").is_err() && parse_who("@../x").is_err() && parse_who("Root").is_err());
        assert!(parse_who("host$").is_ok());
        assert_eq!(parse_conf(&conf_text(&w)), Some(w.clone()));
        assert_eq!(parse_conf("# users = all\n"), None);
        assert!(allowed(&w, "bob", &[]) && allowed(&w, "carol", &["wheel".into()]) && !allowed(&w, "carol", &["users".into()]));
        assert!(allowed(&Who { all: true, ..Who::default() }, "anyone", &[]));
    }

    /// Debian's zprofile gets one marked block, which off takes out again, leaving the rest.
    #[test]
    fn zprofile_block() {
        let deb = "# /etc/zsh/zprofile: system-wide .zprofile file for zsh(1).\n#\n# This file is sourced only for login shells\n";
        let on = with_block(deb);
        assert!(on.starts_with(deb) && on.contains(Z_BEGIN) && on.contains(PROFILE_HOOK) && on.ends_with(&format!("{Z_END}\n")));
        assert_eq!(with_block(&on), on, "added once");
        assert_eq!(without_block(&on), deb);
    }

    /// The hooks' conditions: a terminal, SSH_TTY, interactive, not inside the panel, the
    /// opt-out file, and the allowed check.
    #[test]
    fn hooks_guard_their_conditions() {
        for c in ["SSH_TTY", "CTRLPANEL_AUTOSTARTED", "-t 0", "-t 1", "*i*", "no-autostart", "autostart allowed", "dumb", "stty size", "-ge 17", "-ge 60"] {
            assert!(SH_HOOK.contains(c), "sh: {c}");
        }
        for c in ["is-login", "is-interactive", "SSH_TTY", "CTRLPANEL_AUTOSTARTED", "test -t 0", "no-autostart", "autostart allowed", "stty size", "-ge 17", "-ge 60"] {
            assert!(FISH_HOOK_TEXT.contains(c), "fish: {c}");
        }
    }
}
