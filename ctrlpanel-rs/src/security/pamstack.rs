// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Whether an auth stack lets somebody in who has no password, key or token to show: the stack is
//! walked as libpam walks it, with every module that checks one refusing.
//!
//! A tampered stack needn't hold a line that looks wrong. With `auth requisite pam_deny.so` taken
//! out of Debian's common-auth, or `default=1` written for `default=ignore`, each line left is a
//! usual one and any password will do. So the rules are run rather than matched: jumps, done, die,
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

/// The answers modules give here. The last is libpam's own for a rule it can't use
/// (PAM_MUST_FAIL_CODE).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    Success,
    AuthErr,
    Ignore,
    PermDenied,
}

/// A rule's action for each [`Answer`], in its order.
type Actions = [Action; 4];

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
    /// A module; the rule as the file has it is in `text`.
    Module { module: String, args: Vec<String>, text: String },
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
    match c {
        "required" => [Ok, Bad, Ignore, Bad],
        "requisite" => [Ok, Die, Ignore, Die],
        "sufficient" => [Done, Ignore, Ignore, Ignore],
        "optional" => [Ok, Ignore, Ignore, Ignore],
        _ => bracketed(c.strip_prefix('[').and_then(|c| c.strip_suffix(']')).unwrap_or(c)).unwrap_or([Bad; 4]),
    }
}

/// What a module may answer, as `[value=action]` names it, and what it does (pam_tokens.h).
const VALUES: [&str; 33] = [
    "success", "open_err", "symbol_err", "service_err", "system_err", "buf_err", "perm_denied", "auth_err", "cred_insufficient", "authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd", "acct_expired",
    "session_err", "cred_unavail", "cred_expired", "cred_err", "no_module_data", "conv_err", "authtok_err", "authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging", "try_again", "ignore", "abort",
    "authtok_expired", "module_unknown", "bad_item", "conv_again", "incomplete", "default",
];
const ACTIONS: [(&str, Action); 6] = [("ignore", Action::Ignore), ("ok", Action::Ok), ("done", Action::Done), ("bad", Action::Bad), ("die", Action::Die), ("reset", Action::Reset)];

/// `value=action` pairs, with or without blanks around the = and between them. `default` is for
/// the values not named by then; what nothing names is bad.
fn bracketed(list: &str) -> Option<Actions> {
    let mut set: [Option<Action>; 4] = [None; 4];
    let mut rest = list.trim_start();
    while !rest.is_empty() {
        let value = VALUES.into_iter().find(|v| rest.starts_with(v))?;
        rest = rest[value.len()..].trim_start().strip_prefix('=')?.trim_start();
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
        match value {
            "success" => set[Answer::Success as usize] = Some(action),
            "auth_err" => set[Answer::AuthErr as usize] = Some(action),
            "ignore" => set[Answer::Ignore as usize] = Some(action),
            "perm_denied" => set[Answer::PermDenied as usize] = Some(action),
            "default" => set = set.map(|s| Some(s.unwrap_or(action))),
            _ => {}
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
                out.push(Handler { level, actions: [Action::Bad; 4], kind: Kind::Substack });
            }
            match open(ctx, &module) {
                Some((p, Some(t))) if depth + 1 < MAX_LEVEL => load(ctx, &p, &t, depth + 1, level + sub, left, out)?,
                Some((p, None)) => return Err(Halt::Unknown(format!("{path} includes {p}, which can't be read"))),
                // for an include of one type it only makes the rule fail
                _ if whole => return Err(Halt::Aborts),
                _ => out.push(Handler { level, actions: [Action::Bad; 4], kind: Kind::Fails }),
            }
            continue;
        }
        let kind = if typ == "auth" && !module.is_empty() { Kind::Module { text: format!("{path}: auth {ctl} {}", module.rsplit('/').next().unwrap_or("")), module, args } } else { Kind::Fails };
        out.push(Handler { level, actions: control(&ctl), kind });
    }
    Ok(())
}

/// What a module answers somebody without credentials, and why when it says yes; `some`: they are
/// among those a module goes by (see [`never_refuses`]).
fn answer(module: &str, args: &[String], some: bool) -> (Answer, String) {
    let module = module.rsplit('/').next().unwrap_or(module);
    match never_refuses(module, args) {
        Some(Ok(why)) => return (Answer::Success, why),
        Some(Err(why)) if some => return (Answer::Success, why),
        _ => {}
    }
    match module {
        // what it counts is a locked account's failures; authfail refuses
        "pam_faillock.so" if args.iter().any(|a| a == "preauth" || a == "authsucc") => (Answer::Success, "only counts failures".into()),
        "pam_debug.so" if args.iter().any(|a| a == "auth=ignore") => (Answer::Ignore, String::new()),
        // these have no say in who somebody is (each module's pam_sm_authenticate)
        "pam_env.so" | "pam_nologin.so" | "pam_faildelay.so" | "pam_group.so" | "pam_warn.so" | "pam_echo.so" | "pam_issue.so" | "pam_cap.so" | "pam_motd.so" | "pam_umask.so" | "pam_keyinit.so" | "pam_loginuid.so" | "pam_wheel.so" => (Answer::Ignore, String::new()),
        _ => (Answer::AuthErr, String::new()),
    }
}

/// Walk the stack (_pam_dispatch_aux). Some: it ends in success, with the rule that said yes last
/// and why.
fn walk(stack: &[Handler], some: bool) -> Option<String> {
    #[derive(Clone, Copy, PartialEq)]
    enum So {
        Undefined,
        Positive,
        Negative,
    }
    // the impression so far, and whether the status that goes with it is success
    let mut now = (So::Undefined, false);
    let mut entered = [now; MAX_LEVEL + 1];
    let (mut before, mut yes) = (0, String::new());
    let mut i = 0;
    while i < stack.len() {
        let h = &stack[i];
        let level = h.level.min(MAX_LEVEL);
        if before < level {
            entered[level] = now;
        }
        before = level;
        // the end of what a jump or a decision may skip: this level and those in it
        let end = (i + 1..stack.len()).find(|j| stack[*j].level < h.level).unwrap_or(stack.len());
        i += 1;
        let (says, why) = match &h.kind {
            Kind::Substack => continue,
            Kind::Fails => (Answer::PermDenied, String::new()),
            Kind::Module { module, args, text } => {
                let (a, why) = answer(module, args, some);
                (a, format!("{text} {why}"))
            }
        };
        let done = match h.actions[says as usize] {
            Action::Ignore => false,
            Action::Reset => {
                now = entered[level];
                false
            }
            a @ (Action::Ok | Action::Done) => {
                if now.0 == So::Undefined || now == (So::Positive, true) {
                    now = (So::Positive, says == Answer::Success);
                    if now.1 {
                        yes = why;
                    }
                }
                a == Action::Done && now.0 == So::Positive
            }
            a @ (Action::Bad | Action::Die) => {
                now = (So::Negative, false);
                a == Action::Die
            }
            Action::Jump(mut n) => {
                while n > 0 && i < end {
                    i += 1;
                    while i < end && stack[i].level > h.level {
                        i += 1;
                    }
                    n -= 1;
                }
                // "bad jump in stack"
                if n > 0 {
                    now = (So::Negative, false);
                }
                false
            }
        };
        if done {
            i = end;
        }
    }
    (now == (So::Positive, true)).then_some(yes)
}

/// What the auth stack of the service `name` makes of somebody without credentials. None when
/// there is no such service.
pub fn judge(ctx: &Ctx, name: &str) -> Option<Verdict> {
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
        Ok(()) => match (walk(&stack, false), walk(&stack, true)) {
            (Some(why), _) => Verdict::LetsIn(why),
            (None, Some(why)) => Verdict::LetsInSome(why),
            (None, None) => Verdict::Refuses,
        },
    })
}

/// The account rules of a service, those of the files it includes in their place: control, module,
/// arguments. A file that can't be read, or that isn't there, leaves its rules out.
pub(super) fn account_rules(ctx: &Ctx, name: &str) -> Vec<(String, String, Vec<String>)> {
    fn walk(ctx: &Ctx, name: &str, depth: usize, left: &mut usize, out: &mut Vec<(String, String, Vec<String>)>) {
        let Some((_, Some(text))) = open(ctx, name) else { return };
        for (typ, ctl, module, args) in pam_lines_all(&text) {
            *left = left.saturating_sub(1);
            if *left == 0 {
                return;
            }
            if typ == "@include" || (typ == "account" && (ctl == "include" || ctl == "substack")) {
                if depth + 1 < MAX_LEVEL {
                    walk(ctx, &module, depth + 1, left, out);
                }
            } else if typ == "account" && !module.is_empty() {
                out.push((ctl, module, args));
            }
        }
    }
    let mut v = Vec::new();
    walk(ctx, name, 0, &mut MAX_RULES.clone(), &mut v);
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

    /// The ways a stack without a strange line lets anyone in, and stacks that look so and refuse.
    /// The walk was compared with libpam 1.5.3 itself on 6000 stacks made at random of these parts
    /// (pam_start_confdir, pam_authenticate): the same answer for each.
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
