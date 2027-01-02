// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Whether an auth stack lets somebody in who has no password, key or token to show: the stack is
//! walked as libpam walks it, with every module that checks one refusing, in each way it can.
//!
//! A tampered stack needn't hold a line that looks wrong. With `auth requisite pam_deny.so` taken
//! out of Debian's common-auth, or `default=1` written for `default=ignore`, each line left is a
//! usual one and any password will do; with `maxtries=1` added to pam_unix's, the third wrong
//! password does. So the rules are run rather than matched: jumps, done, die,
//! bad, ok, ignore and reset, include, substack and `@include`, as in
//! <https://github.com/linux-pam/linux-pam/blob/master/libpam/pam_dispatch.c> (the walk),
//! pam_handlers.c (the rules) and pam_misc.c (`[value=action]`).

use super::persist::{never_refuses, pam_lines_all};
use super::Ctx;

/// Where libpam looks for a service's file, the administrator's first (pam.d(5)).
const DIRS: [&str; 2] = ["/etc/pam.d", "/usr/lib/pam.d"];
/// How deep includes go in libpam (PAM_SUBSTACK_MAX_LEVEL): one deeper fails there too.
const MAX_LEVEL: usize = 16;
/// The rules and included files of one stack at most. Files that include each other several times
/// over would make millions; such a stack isn't judged.
const MAX_RULES: usize = 4096;

/// What a module's answer does (pam.conf(5)).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Action {
    Ignore,
    Ok,
    Done,
    Bad,
    Die,
    Reset,
    /// Skip this many modules.
    Jump(usize),
}

/// A module's answer, as its place in [`VALUES`].
type Answer = usize;
const SUCCESS: Answer = 0;
/// libpam's own answer for a rule it can't use (PAM_MUST_FAIL_CODE).
const PERM_DENIED: Answer = 6;
const AUTH_ERR: Answer = 7;
const NEW_AUTHTOK_REQD: Answer = 12;
const IGNORE: Answer = 25;
/// libpam's own answer for a module that isn't there, a leading - on its rule or not.
const MODULE_UNKNOWN: Answer = 28;
/// A module that wants to be called again: libpam hands that to the application there and then.
const INCOMPLETE: Answer = 31;
/// What else says nothing about somebody's credentials: libpam's own, for a file or a function it
/// can't load, and two that send the application round again.
const NOT_FAILURES: [&str; 6] = ["open_err", "symbol_err", "bad_item", "abort", "conv_again", "incomplete"];

/// A rule's action for each [`Answer`], in its order.
type Actions = [Action; VALUES.len() - 1];
/// Those of a rule libpam can't use.
const ALL_BAD: Actions = [Action::Bad; VALUES.len() - 1];

/// One handler of the stack.
#[derive(Clone, Debug)]
struct Handler {
    /// How many substacks it is in.
    level: usize,
    actions: Actions,
    kind: Kind,
}

#[derive(Clone, Debug)]
enum Kind {
    /// A module; the rule as the file has it is in `text`, and whether the module's file is there.
    Module { module: String, args: Vec<String>, text: String, there: bool },
    /// The place a substack begins at: it counts as one module for a jump, with all in it.
    Substack,
    /// A rule libpam can't use: an include it can't open, no module named, no such type.
    Fails,
}

/// What an auth stack makes of somebody without credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// They are refused.
    Refuses,
    /// They are let in: the rule that says yes last, and why it does.
    LetsIn(String),
    /// Some of them are, those a module goes by.
    LetsInSome(String),
    /// A file of the stack is there and can't be read, or it has too many rules.
    Unknown(String),
}

/// The actions of a control value, in lower case: a keyword or a `[value=action ...]` list. In one
/// that can't be parsed everything is bad, as in libpam.
fn control(c: &str) -> Actions {
    use Action::*;
    // success, a password to be changed (a yes too), ignore, and the rest
    let keyword = |yes: Action, no: Action| std::array::from_fn(|v| match v {
        SUCCESS | NEW_AUTHTOK_REQD => yes,
        IGNORE => Ignore,
        _ => no,
    });
    match c {
        "required" => keyword(Ok, Bad),
        "requisite" => keyword(Ok, Die),
        "sufficient" => keyword(Done, Ignore),
        "optional" => keyword(Ok, Ignore),
        _ => bracketed(c.strip_prefix('[').and_then(|c| c.strip_suffix(']')).unwrap_or(c)).unwrap_or(ALL_BAD),
    }
}

/// What a module may answer, as `[value=action]` names it, in the order of its numbers, and what it
/// does (pam_tokens.h).
const VALUES: [&str; 33] = [
    "success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied", "auth_err", "cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd", "acct_expired",
    "session_err", "cred_unavail", "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err", "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again", "ignore", "abort",
    "authtok_expired", "module_unknown", "bad_item", "conv_again", "incomplete", "default",
];
const ACTIONS: [(&str, Action); 6] = [("ignore", Action::Ignore), ("ok", Action::Ok), ("done", Action::Done), ("bad", Action::Bad), ("die", Action::Die), ("reset", Action::Reset)];

/// `value=action` pairs, with or without blanks around the = and between them. `default` is for
/// the values not named by then; what nothing names is bad.
fn bracketed(list: &str) -> Option<Actions> {
    let mut set: [Option<Action>; VALUES.len() - 1] = [None; VALUES.len() - 1];
    let mut rest = list.trim_start();
    while !rest.is_empty() {
        let value = VALUES.iter().position(|v| rest.starts_with(v))?;
        rest = rest[VALUES[value].len()..].trim_start().strip_prefix('=')?.trim_start();
        let action = if let Some((name, a)) = ACTIONS.into_iter().find(|(n, _)| rest.starts_with(n)) {
            rest = &rest[name.len()..];
            a
        } else {
            let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
            // libpam's ints, and no jump over nothing
            let n = rest[..end].parse::<i32>().ok().filter(|n| *n > 0)?;
            rest = &rest[end..];
            Action::Jump(n as usize)
        };
        rest = rest.trim_start();
        match set.get_mut(value) {
            Some(s) => *s = Some(action),
            None => set = set.map(|s| Some(s.unwrap_or(action))),
        }
    }
    Some(set.map(|s| s.unwrap_or(Action::Bad)))
}

/// The file of a service or an include: its path, and its text unless it can't be read. None when
/// there is none.
fn open(ctx: &Ctx, name: &str) -> Option<(String, Option<String>)> {
    let path = if name.starts_with('/') { Some(name.to_string()) } else { DIRS.iter().map(|d| format!("{d}/{name}")).find(|p| ctx.exists(p)) }?;
    ctx.exists(&path).then(|| (path.clone(), ctx.file(&path)))
}

/// Whether libpam finds a module: a path is its file, a name one in the module directory. Yes where
/// it isn't known which directory that is.
fn there(ctx: &Ctx, module: &str) -> bool {
    let is_file = |p: String| ctx.root.p(&p).is_file();
    if module.starts_with('/') {
        return is_file(module.into());
    }
    let mut dirs = crate::sys::pkgverify::PAM_DIRS.iter().filter(|d| ["pam_unix.so", "pam_permit.so", "pam_deny.so"].iter().any(|m| is_file(format!("{d}/{m}")))).peekable();
    dirs.peek().is_none() || dirs.any(|d| is_file(format!("{d}/{module}")))
}

/// Why the handlers of a stack aren't known.
enum Halt {
    /// Not to be judged, and why.
    Unknown(String),
    /// libpam gives up on the whole service, which refuses everybody.
    Aborts,
}

/// The auth handlers of the file `path`, those of the files it includes in their place; `left`:
/// how many more rules and files are taken.
fn load(ctx: &Ctx, path: &str, text: &str, depth: usize, level: usize, left: &mut usize, out: &mut Vec<Handler>) -> Result<(), Halt> {
    for (typ, ctl, module, args) in pam_lines_all(text) {
        *left = left.saturating_sub(1);
        if *left == 0 {
            return Err(Halt::Unknown(format!("{path} and the files it includes have more than {MAX_RULES} rules")));
        }
        let whole = typ == "@include";
        // a rule of a type libpam doesn't know fails in every stack
        if !whole && matches!(typ.as_str(), "account" | "password" | "session") {
            continue;
        }
        if whole || ctl == "include" || ctl == "substack" {
            let sub = usize::from(ctl == "substack");
            if sub == 1 {
                out.push(Handler { level, actions: ALL_BAD, kind: Kind::Substack });
            }
            match open(ctx, &module) {
                Some((p, Some(t))) if depth + 1 < MAX_LEVEL => load(ctx, &p, &t, depth + 1, level + sub, left, out)?,
                Some((p, None)) => return Err(Halt::Unknown(format!("{path} includes {p}, which can't be read"))),
                // for an include of one type it only makes the rule fail
                _ if whole => return Err(Halt::Aborts),
                _ => out.push(Handler { level, actions: ALL_BAD, kind: Kind::Fails }),
            }
            continue;
        }
        let kind = if typ == "auth" && !module.is_empty() { Kind::Module { text: format!("{path}: auth {ctl} {}", module.rsplit('/').next().unwrap_or("")), there: there(ctx, &module), module, args } } else { Kind::Fails };
        out.push(Handler { level, actions: control(&ctl), kind });
    }
    Ok(())
}

/// What a module may answer somebody without credentials, each with the reason a yes has; `some`:
/// they are among those a module goes by (see [`never_refuses`]). One that checks says auth_err,
/// and whatever other failure its own rule names: which it is depends on the account and the
/// moment (user_unknown for a local account asked of pam_sss, maxtries at the third wrong password,
/// authinfo_unavail while a server is down), and those the rule doesn't name are treated alike. A module
/// that `takes` names may say yes as well.
fn answers(h: &Handler, module: &str, args: &[String], there: bool, some: bool, takes: &dyn Fn(&str) -> bool) -> Vec<(Answer, String)> {
    if !there {
        return vec![(MODULE_UNKNOWN, String::new())];
    }
    let module = module.rsplit('/').next().unwrap_or(module);
    match never_refuses(module, args) {
        Some(Ok(why)) => return vec![(SUCCESS, why)],
        Some(Err(why)) if some => return vec![(SUCCESS, why)],
        _ => {}
    }
    let one = |a: Answer| vec![(a, String::new())];
    match module {
        // what it counts is a locked account's failures; authfail refuses
        "pam_faillock.so" if args.iter().any(|a| a == "preauth" || a == "authsucc") => vec![(SUCCESS, "only counts failures".into())],
        "pam_deny.so" | "pam_faillock.so" => one(AUTH_ERR),
        // it says what it is told to
        "pam_debug.so" => one(args.iter().find_map(|a| VALUES.iter().position(|v| a.strip_prefix("auth=") == Some(v))).unwrap_or(SUCCESS)),
        // these have no say in who somebody is (each module's pam_sm_authenticate)
        "pam_env.so" | "pam_nologin.so" | "pam_faildelay.so" | "pam_group.so" | "pam_warn.so" | "pam_echo.so" | "pam_issue.so" | "pam_cap.so" | "pam_motd.so" | "pam_umask.so" | "pam_keyinit.so" | "pam_loginuid.so" | "pam_wheel.so" => one(IGNORE),
        _ => {
            let failure = |v: &Answer| ![SUCCESS, NEW_AUTHTOK_REQD, IGNORE, MODULE_UNKNOWN, AUTH_ERR].contains(v) && !NOT_FAILURES.contains(&VALUES[*v]);
            let mut v = one(AUTH_ERR);
            v.extend((0..h.actions.len()).filter(|a| failure(a) && h.actions[*a] != h.actions[AUTH_ERR]).map(|a| (a, String::new())));
            if takes(module) {
                v.extend(one(SUCCESS));
            }
            v
        }
    }
}

/// The states a walk may go through before a stack isn't judged: a module that may answer in
/// several ways splits it, and those that lead to the same place are one again.
const MAX_STATES: usize = 50_000;

/// Walk the stack (_pam_dispatch_aux) with every answer its modules may give. Some: one way through
/// it ends in success, with the rule that said yes last and why. Err: too many ways.
fn walk(stack: &[Handler], some: bool, takes: &dyn Fn(&str) -> bool) -> Result<Option<String>, String> {
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum So {
        Undefined,
        Positive,
        Negative,
    }
    /// Where a walk is: the handler, the level of the one before, the impression so far and whether
    /// the status that goes with it is success, and the same at the entry of each level.
    type At = (usize, usize, (So, bool), [(So, bool); MAX_LEVEL + 1]);
    // the end of what a jump or a decision may skip, for each: this level and those in it
    let mut ends = vec![stack.len(); stack.len()];
    let mut above = [stack.len(); MAX_LEVEL + 2];
    for (i, h) in stack.iter().enumerate().rev() {
        let level = h.level.min(MAX_LEVEL);
        ends[i] = above[level];
        above[level + 1..].fill(i);
    }
    let start = (So::Undefined, false);
    let mut seen: std::collections::HashSet<At> = Default::default();
    // each with the last yes, and the answers other than auth_err it took to get there
    let mut todo: Vec<(At, String, String)> = vec![((0, 0, start, [start; MAX_LEVEL + 1]), String::new(), String::new())];
    while let Some((at, yes, odd)) = todo.pop() {
        if !seen.insert(at) {
            continue;
        }
        if seen.len() > MAX_STATES {
            return Err("its modules may answer in more ways than are tried".into());
        }
        let (i, before, now, mut entered) = at;
        let Some(h) = stack.get(i) else {
            if now == (So::Positive, true) {
                return Ok(Some(if odd.is_empty() { yes } else { format!("{yes} once {odd}") }));
            }
            continue;
        };
        let level = h.level.min(MAX_LEVEL);
        if before < level {
            entered[level] = now;
        }
        let end = ends[i];
        let (says, rule, name) = match &h.kind {
            Kind::Substack => {
                todo.push(((i + 1, level, now, entered), yes, odd));
                continue;
            }
            Kind::Fails => (vec![(PERM_DENIED, String::new())], "", ""),
            Kind::Module { module, args, text, there } => (answers(h, module, args, *there, some, takes), text.as_str(), module.rsplit('/').next().unwrap_or("")),
        };
        // (the first is tried first: the plain failure, before a rarer one)
        for (says, why) in says.into_iter().rev().filter(|(a, _)| *a != INCOMPLETE) {
            let (mut now, mut next, mut yes, mut odd) = (now, i + 1, yes.clone(), odd.clone());
            if !name.is_empty() && !matches!(says, SUCCESS | IGNORE | AUTH_ERR) {
                let and = if odd.is_empty() { String::new() } else { format!("{odd} and ") };
                odd = format!("{and}{name} {}{}", if says == MODULE_UNKNOWN { "isn't there, and so answers " } else { "answers " }, VALUES[says]);
            }
            match h.actions[says] {
                Action::Ignore => {}
                Action::Reset => now = entered[level],
                a @ (Action::Ok | Action::Done) => {
                    if now.0 == So::Undefined || now == (So::Positive, true) {
                        now = (So::Positive, says == SUCCESS);
                        if now.1 {
                            yes = format!("{rule} {why}");
                        }
                    }
                    if a == Action::Done && now.0 == So::Positive {
                        next = end;
                    }
                }
                a @ (Action::Bad | Action::Die) => {
                    now = (So::Negative, false);
                    if a == Action::Die {
                        next = end;
                    }
                }
                Action::Jump(mut n) => {
                    while n > 0 && next < end {
                        next += 1;
                        while next < end && stack[next].level > h.level {
                            next += 1;
                        }
                        n -= 1;
                    }
                    // "bad jump in stack"
                    if n > 0 {
                        now = (So::Negative, false);
                    }
                }
            }
            todo.push(((next, level, now, entered), yes, odd));
        }
    }
    Ok(None)
}

/// What the auth stack of the service `name` makes of somebody without credentials. None when
/// there is no such service.
pub fn judge(ctx: &Ctx, name: &str) -> Option<Verdict> {
    judge_with(ctx, name, &|_| false)
}

/// The same of somebody who has nothing but what the modules that `takes` names ask for (a code, a key in
/// an agent): a second factor lets nobody in by itself.
pub(super) fn judge_with(ctx: &Ctx, name: &str, takes: &dyn Fn(&str) -> bool) -> Option<Verdict> {
    let (path, text) = open(ctx, name)?;
    let mut stack = Vec::new();
    let read = match &text {
        Some(t) => load(ctx, &path, t, 0, 0, &mut MAX_RULES.clone(), &mut stack),
        None => Err(Halt::Unknown(format!("{path} can't be read"))),
    };
    // a rule that decides before the part that couldn't be read would do so anyway, but what is
    // read is whole files: nothing is said about half a stack
    Some(match read {
        Err(Halt::Unknown(e)) => Verdict::Unknown(e),
        Err(Halt::Aborts) => Verdict::Refuses,
        Ok(()) => match (walk(&stack, false, takes), walk(&stack, true, takes)) {
            (Ok(Some(why)), _) => Verdict::LetsIn(why),
            (_, Ok(Some(why))) => Verdict::LetsInSome(why),
            (Err(e), _) | (_, Err(e)) => Verdict::Unknown(format!("{path}: {e}")),
            (Ok(None), Ok(None)) => Verdict::Refuses,
        },
    })
}

/// The rules of one type (account, auth) of a service, those of the files it includes in their place:
/// control, module, arguments. A file that can't be read, or that isn't there, leaves its rules out.
pub(super) fn rules_of(ctx: &Ctx, name: &str, of: &str) -> Vec<(String, String, Vec<String>)> {
    fn walk(ctx: &Ctx, name: &str, of: &str, depth: usize, left: &mut usize, out: &mut Vec<(String, String, Vec<String>)>) {
        let Some((_, Some(text))) = open(ctx, name) else { return };
        for (typ, ctl, module, args) in pam_lines_all(&text) {
            *left = left.saturating_sub(1);
            if *left == 0 {
                return;
            }
            if typ == "@include" || (typ == of && (ctl == "include" || ctl == "substack")) {
                if depth + 1 < MAX_LEVEL {
                    walk(ctx, &module, of, depth + 1, left, out);
                }
            } else if typ == of && !module.is_empty() {
                out.push((ctl, module, args));
            }
        }
    }
    let mut v = Vec::new();
    walk(ctx, name, of, 0, &mut MAX_RULES.clone(), &mut v);
    v
}

/// Every file libpam may read for a service here: those of its directories, one in /etc hiding the
/// vendor's of the same name, and the files elsewhere that they include.
pub fn files(ctx: &Ctx) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut v: Vec<String> = Vec::new();
    for d in DIRS {
        v.extend(ctx.list(d).into_iter().filter(|n| seen.insert(n.clone())).map(|n| format!("{d}/{n}")));
    }
    let mut i = 0;
    while i < v.len() && v.len() < MAX_RULES {
        for (typ, ctl, name, _) in pam_lines_all(&ctx.file(&v[i]).unwrap_or_default()) {
            if (typ == "@include" || ctl == "include" || ctl == "substack") && name.starts_with('/') && seen.insert(name.clone()) && !v.contains(&name) {
                v.push(name);
            }
        }
        i += 1;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::sys::startup::testutil::tree;

    /// What the stack `sshd` of these files makes of somebody without credentials.
    fn sshd(tag: &str, files: &[(&str, &str)]) -> Verdict {
        let root = tree(&format!("pamstack-{tag}"), files);
        let v = judge(&Ctx::fake(root.clone(), Family::Debian, &[]), "sshd").unwrap();
        let _ = std::fs::remove_dir_all(&root.0);
        v
    }

    /// The ways a stack without a strange line lets anyone in, and stacks that look so and refuse
    /// (see [`the_walk_is_libpams`]).
    #[test]
    fn stacks_walked_as_libpam_does() {
        for (i, (t, lets_in)) in [
            // Debian's, then without its deny, with default=1, and with the deny made optional
            ("auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so", false),
            ("auth [success=1 default=ignore] pam_unix.so nullok\nauth required pam_permit.so", true),
            ("auth [success=1 default=1] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so", true),
            ("auth [success=1 default=ignore] pam_unix.so nullok\nauth optional pam_deny.so\nauth required pam_permit.so", true),
            ("auth [success=1 auth_err=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so", true),
            ("auth required pam_permit.so", true),
            ("auth optional pam_permit.so", true),
            ("auth [success = done default = ignore] pam_permit.so\nauth required pam_unix.so", true),
            ("auth [success=donedefault=ignore] pam_permit.so\nauth required pam_unix.so", true),
            ("auth [success=ok] pam_permit.so\nauth required pam_unix.so", false),
            // unix's failure is ok, and what it says then: a failure that no later rule changes
            ("auth [default=ok] pam_unix.so\nauth required pam_permit.so", false),
            ("auth [default=done] pam_unix.so\nauth required pam_permit.so", false),
            ("auth [default=reset] pam_unix.so\nauth required pam_permit.so", true),
            ("auth required pam_unix.so\nauth [default=reset] pam_unix.so\nauth required pam_permit.so", true),
            ("auth required pam_unix.so\nauth sufficient pam_permit.so", false),
            ("auth optional pam_unix.so\nauth optional pam_env.so", false),
            ("auth sufficient pam_nologin.so\nauth required pam_env.so", false),
            // jumps: past the end, to the end, and over nothing (all bad)
            ("auth [success=2 default=ignore] pam_permit.so\nauth required pam_deny.so", false),
            ("auth required pam_permit.so\nauth [default=1] pam_unix.so\nauth required pam_deny.so", true),
            ("auth [success=0 default=ignore] pam_permit.so", false),
            ("auth [success=ok default=ignroe] pam_permit.so", false),
            // rules libpam can't use fail, as what their control says
            ("auth required pam_permit.so\nauth required", false),
            ("auth optional\nauth required pam_permit.so", true),
            ("aauth required pam_permit.so\nauth required pam_permit.so", false),
            ("session required pam_permit.so\naccount sufficient pam_permit.so", false),
            // Arch's and RHEL's, with pam_unix's failure ignored
            ("auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth optional pam_permit.so", false),
            ("auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth required pam_env.so", true),
            // authselect's fingerprint-auth on Fedora 44 and RHEL 10, and pam_debug told otherwise
            ("auth required pam_debug.so auth=authinfo_unavail\nauth required pam_deny.so", false),
            ("auth required pam_debug.so auth=authinfo_unavail", false),
            ("auth required pam_debug.so auth=ignore\nauth required pam_permit.so", true),
            ("auth required pam_debug.so auth=success", true),
        ]
        .iter()
        .enumerate()
        {
            let v = sshd(&format!("walk-{i}"), &[("/etc/pam.d/sshd", t)]);
            assert_eq!(matches!(v, Verdict::LetsIn(_)), *lets_in, "{t}\n{v:?}");
        }
        let v = sshd("why", &[("/etc/pam.d/sshd", "auth optional pam_env.so\nauth required pam_permit.so\n")]);
        assert_eq!(v, Verdict::LetsIn("/etc/pam.d/sshd: auth required pam_permit.so lets anyone in".into()));
    }

    /// The numbers of the answers used here are pam_tokens.h's.
    #[test]
    fn answers_by_name() {
        assert_eq!([SUCCESS, PERM_DENIED, AUTH_ERR, NEW_AUTHTOK_REQD, IGNORE, MODULE_UNKNOWN, INCOMPLETE].map(|a| VALUES[a]), ["success", "perm_denied", "auth_err", "new_authtok_reqd", "ignore", "module_unknown", "incomplete"]);
        assert!(NOT_FAILURES.iter().all(|n| VALUES.contains(n)) && VALUES.last() == Some(&"default"));
    }

    /// A module says no in more ways than auth_err, and one that isn't there in its own: a rule
    /// that jumps past the deny for one of these lets people in, though not at the first try or
    /// not everybody. Each was tried with su and sudo on Debian 13: they gave root to a wrong
    /// password. Rules that name such an answer and refuse on it stay quiet.
    #[test]
    fn every_way_a_module_refuses() {
        const DENY: &str = "auth requisite pam_deny.so\nauth required pam_permit.so\n";
        let modules: &[(&str, &str)] = &[("/usr/lib/x86_64-linux-gnu/security/pam_unix.so", ""), ("/usr/lib/x86_64-linux-gnu/security/pam_deny.so", ""), ("/usr/lib/x86_64-linux-gnu/security/pam_permit.so", ""), ("/usr/lib/x86_64-linux-gnu/security/pam_here.so", "")];
        for (i, (rules, why)) in [
            ("auth [success=2 default=ignore] pam_unix.so\n-auth [success=1 module_unknown=1 default=ignore] pam_sss.so use_first_pass\n", "pam_sss.so isn't there, and so answers module_unknown"),
            ("auth [success=1 module_unknown=1 default=ignore] /opt/gone.so\n", "gone.so isn't there"),
            ("auth [success=1 maxtries=1 default=ignore] pam_unix.so nullok\n", "pam_unix.so answers maxtries"),
            ("auth [success=2 default=ignore] pam_unix.so\nauth [success=1 user_unknown=1 default=ignore] pam_here.so\n", "pam_here.so answers user_unknown"),
            ("auth [success=1 authinfo_unavail=1 default=die] pam_here.so\n", "pam_here.so answers authinfo_unavail"),
            ("auth sufficient pam_unix.so\nauth [perm_denied=1 default=die] pam_here.so\n", "pam_here.so answers perm_denied"),
            // two at once
            ("auth [user_unknown=1 default=die] pam_unix.so\nauth requisite pam_deny.so\nauth [authinfo_unavail=1 default=die] pam_here.so\n", "pam_unix.so answers user_unknown and pam_here.so answers authinfo_unavail"),
        ]
        .into_iter()
        .enumerate()
        {
            let text = format!("{rules}{DENY}");
            let v = sshd(&format!("ways-{i}"), &[&[("/etc/pam.d/sshd", text.as_str())], modules].concat());
            assert!(matches!(&v, Verdict::LetsIn(w) if w.contains(why)), "{rules}: {v:?}");
        }
        for (i, rules) in [
            // sssd's smart card and pam_pkcs11's rules on RHEL, cockpit's, OS Login's, pam_krb5's
            "auth [success=done authinfo_unavail=ignore ignore=ignore default=die] pam_here.so\nauth sufficient pam_unix.so\n",
            "auth [success=done new_authtok_reqd=done user_unknown=die default=ignore] pam_here.so\nauth sufficient pam_unix.so\n",
            "auth [success=done perm_denied=die default=ignore] pam_here.so\nauth [default=ignore] pam_group.so\nauth sufficient pam_unix.so\n",
            "auth [success=3 user_unknown=ignore authinfo_unavail=ignore default=die] pam_here.so\nauth [success=2 maxtries=die default=ignore] pam_unix.so\n",
            // these say nothing about anybody's password
            "auth [success=1 symbol_err=1 open_err=1 conv_again=1 incomplete=1 new_authtok_reqd=1 default=ignore] pam_unix.so\n",
            // a deny that isn't there still refuses, and so does a permit
            "auth sufficient pam_gone.so\n",
        ]
        .into_iter()
        .enumerate()
        {
            let text = format!("{rules}{DENY}");
            let v = sshd(&format!("ways-ok-{i}"), &[&[("/etc/pam.d/sshd", text.as_str())], modules].concat());
            assert_eq!(v, Verdict::Refuses, "{rules}");
        }
        assert_eq!(sshd("ways-permit", &[&[("/etc/pam.d/sshd", "auth required /opt/pam_permit.so\n")], modules].concat()), Verdict::Refuses, "a permit that isn't there lets nobody in");
        // modules each with two answers, a jump for either: the ways double with each, the places
        // they lead to don't
        let long = "auth [user_unknown=ignore auth_err=1 default=bad] pam_here.so\n".repeat(2000);
        let from = crate::sys::conns::worked();
        assert_eq!(sshd("ways-many", &[&[("/etc/pam.d/sshd", long.as_str())], modules].concat()), Verdict::Refuses);
        let took = crate::sys::conns::worked() - from;
        assert!(took.as_secs() < 20, "{took:?}");
    }

    /// The walk against libpam itself, where this machine has one: stacks made at random of
    /// modules that answer what they are told (pam_debug), ones that aren't there, permits and
    /// denies, with every control and any value in it, in files that include each other. libpam
    /// lets in exactly where the walk says so.
    #[test]
    fn the_walk_is_libpams() {
        use std::ffi::{c_char, c_int, c_void, CString};
        type Start = unsafe extern "C" fn(*const c_char, *const c_char, *const Conv, *const c_char, *mut *mut c_void) -> c_int;
        type Call = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
        #[repr(C)]
        struct Conv {
            conv: extern "C" fn(c_int, *const c_void, *mut *mut c_void, *mut c_void) -> c_int,
            data: *mut c_void,
        }
        /// pam_debug says what it does: nothing is asked, and nothing answered.
        extern "C" fn converse(n: c_int, _: *const c_void, resp: *mut *mut c_void, _: *mut c_void) -> c_int {
            // SAFETY: libpam frees the responses (struct pam_response: a pointer and an int)
            unsafe { *resp = libc::calloc(n.max(1) as usize, 16) };
            0
        }
        let dirs = crate::sys::pkgverify::PAM_DIRS;
        let Some(dir) = dirs.iter().find(|d| ["pam_debug.so", "pam_permit.so", "pam_deny.so"].iter().all(|m| std::path::Path::new(&format!("{d}/{m}")).is_file())) else { return };
        // SAFETY: the functions have these signatures (security/pam_appl.h)
        let (start, auth, end) = unsafe {
            let lib = libc::dlopen(c"libpam.so.0".as_ptr(), libc::RTLD_NOW);
            let f = |n: &std::ffi::CStr| if lib.is_null() { lib } else { libc::dlsym(lib, n.as_ptr()) };
            let (a, b, c) = (f(c"pam_start_confdir"), f(c"pam_authenticate"), f(c"pam_end"));
            if a.is_null() || b.is_null() || c.is_null() {
                return;
            }
            (std::mem::transmute::<*mut c_void, Start>(a), std::mem::transmute::<*mut c_void, Call>(b), std::mem::transmute::<*mut c_void, Call>(c))
        };
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut below = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 16) as usize % n
        };
        let mut rules = |files: &[&str]| -> String {
            let mut t = String::new();
            for _ in 0..1 + below(7) {
                let any = |r: usize| VALUES[r % VALUES.len()];
                let control = match below(8) {
                    0 => "required".to_string(),
                    1 => "requisite".into(),
                    2 => "sufficient".into(),
                    3 => "optional".into(),
                    4 if !files.is_empty() => format!("{} {}", ["include", "substack"][below(2)], files[below(files.len())]),
                    _ => {
                        let list: Vec<String> = (0..1 + below(4)).map(|_| format!("{}={}", [any(below(33)), "default", "auth_err", "success", "module_unknown", "user_unknown"][below(6)], ["ignore", "ok", "done", "bad", "die", "reset", "1", "2", "3"][below(9)])).collect();
                        format!("[{}]", list.join(" "))
                    }
                };
                let module = match below(9) {
                    0 => "pam_permit.so".to_string(),
                    1 => "pam_deny.so".into(),
                    2 => "pam_nosuch.so".into(),
                    3 => "pam_debug.so auth=success".into(),
                    4 => "pam_debug.so auth=user_unknown".into(),
                    5 => "pam_debug.so auth=auth_err".into(),
                    // "default" is no answer
                    _ => format!("pam_debug.so auth={}", any(below(32))),
                };
                let module = if control.contains("include ") || control.contains("substack ") { String::new() } else { module };
                t.push_str(&format!("{}auth {control} {module}\n", ["", "-"][below(2)]));
            }
            t
        };
        let modules = ["pam_debug.so", "pam_permit.so", "pam_deny.so"].map(|m| (format!("{dir}/{m}"), String::new()));
        let root = tree("pamstack-real", &modules.iter().map(|(p, t)| (p.as_str(), t.as_str())).chain([("/etc/pam.d/other", "")]).collect::<Vec<_>>());
        let mut let_in = 0;
        const STACKS: usize = 6000;
        for i in 0..STACKS {
            let mut files = vec![("/etc/pam.d/walk".to_string(), rules(&["one", "two"])), ("/etc/pam.d/one".into(), rules(&["two"])), ("/etc/pam.d/two".into(), rules(&[]))];
            // whatever isn't said is refused
            files.push(("/etc/pam.d/other".into(), "auth required pam_deny.so\n".into()));
            for (p, t) in &files {
                std::fs::write(root.p(p), t).unwrap();
            }
            let ours = matches!(judge(&Ctx::fake(root.clone(), Family::Debian, &[]), "walk"), Some(Verdict::LetsIn(_)));
            let conf = CString::new(root.p("/etc/pam.d").to_string_lossy().into_owned()).unwrap();
            let conv = Conv { conv: converse, data: std::ptr::null_mut() };
            // SAFETY: NUL-terminated strings and a conversation that outlive the handle
            let theirs = unsafe {
                let mut h = std::ptr::null_mut();
                assert_eq!(start(c"walk".as_ptr(), c"nobody".as_ptr(), &conv, conf.as_ptr(), &mut h), 0);
                let r = auth(h, 0);
                end(h, r);
                r
            };
            let_in += usize::from(theirs == 0);
            assert_eq!(ours, theirs == 0, "stack {i}: libpam says {theirs}\n{}", files[..3].iter().map(|(p, t)| format!("{p}\n{t}")).collect::<String>());
        }
        let _ = std::fs::remove_dir_all(&root.0);
        assert!((STACKS / 20..STACKS / 2).contains(&let_in), "{let_in} of them let anyone in");
    }

    /// include and @include put a file's rules in place; a substack is one module to a jump, and a
    /// decision in it ends only the substack. A file that isn't there refuses, as in libpam; one
    /// that can't be judged is unknown.
    #[test]
    fn included_files() {
        const DENY: &str = "auth sufficient pam_unix.so\nauth required pam_deny.so\n";
        const EVIL: &str = "auth sufficient pam_permit.so\nauth required pam_deny.so\n";
        for (i, (t, sub, lets_in)) in [
            ("@include sub\n", EVIL, true),
            ("@include /etc/pam.d/sub\n", EVIL, true),
            ("Auth Include sub\n", EVIL, true),
            ("auth substack sub\n", EVIL, true),
            ("auth substack sub\nauth required pam_deny.so", EVIL, false),
            // done ends the whole stack from an include
            ("auth include sub\nauth required pam_deny.so", EVIL, true),
            ("auth substack sub\nauth required pam_permit.so", DENY, false),
            // over the whole substack, not one rule of it
            ("auth [success=1 default=1] pam_unix.so\nauth substack sub\nauth required pam_permit.so", DENY, true),
            ("auth [success=1 default=1] pam_unix.so\nauth include sub\nauth required pam_permit.so", DENY, false),
            // reset goes back to before the substack
            ("auth required pam_permit.so\nauth substack sub", "auth required pam_unix.so\nauth [default=reset] pam_unix.so\n", true),
            ("auth include gone\nauth required pam_permit.so", "", false),
            ("auth sufficient pam_permit.so\nauth include gone", "", true),
            ("auth sufficient pam_permit.so\n@include gone", "", false),
            ("session include sub", EVIL, false),
        ]
        .iter()
        .enumerate()
        {
            let v = sshd(&format!("inc-{i}"), &[("/etc/pam.d/sshd", t), ("/etc/pam.d/sub", sub)]);
            assert_eq!(matches!(v, Verdict::LetsIn(_)), *lets_in, "{t}\n{v:?}");
        }
        // the vendor's directory, and files that include each other
        assert!(matches!(sshd("vendor", &[("/usr/lib/pam.d/sshd", "auth include sub"), ("/usr/lib/pam.d/sub", EVIL)]), Verdict::LetsIn(_)));
        assert_eq!(sshd("hidden", &[("/usr/lib/pam.d/sshd", EVIL), ("/etc/pam.d/sshd", DENY)]), Verdict::Refuses);
        assert_eq!(sshd("loop", &[("/etc/pam.d/sshd", "@include sshd\nauth required pam_permit.so")]), Verdict::Refuses);
        let twice = "auth required pam_env.so\nauth include sshd\nauth include sshd\nauth include sshd\n";
        assert!(matches!(sshd("many", &[("/etc/pam.d/sshd", twice)]), Verdict::Unknown(_)));
        // ten files, each including the next forty times over, and no rule in any
        let deep: Vec<(String, String)> = (0..10).map(|i| (if i == 0 { "/etc/pam.d/sshd".into() } else { format!("/etc/pam.d/s{i}") }, format!("@include s{}\n", i + 1).repeat(40))).collect();
        let mut deep: Vec<(&str, &str)> = deep.iter().map(|(p, t)| (p.as_str(), t.as_str())).collect();
        deep.push(("/etc/pam.d/s10", "# nothing\n"));
        assert!(matches!(sshd("deep", &deep), Verdict::Unknown(_)));
        if !crate::util::is_root() {
            let root = tree("pamstack-shut", &[("/etc/pam.d/sshd", "@include shut\n"), ("/etc/pam.d/shut", DENY)]);
            root.chmod("/etc/pam.d/shut", 0).unwrap();
            assert!(matches!(judge(&Ctx::fake(root.clone(), Family::Debian, &[]), "sshd"), Some(Verdict::Unknown(_))));
            let _ = std::fs::remove_dir_all(&root.0);
        }
    }
}
