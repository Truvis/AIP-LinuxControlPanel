// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Who can still become root once root itself can't log in: asked before a fix closes root's own
//! way in. An account counts only when three things are certain:
//!
//! | It | Read from |
//! |---|---|
//! | may run any command as root | sudoers as sudo reads it, doas.conf: the last rule about the account decides |
//! | has what sudo asks for | NOPASSWD, or a password in /etc/shadow |
//! | gets in over SSH | `sshd -T` and the Match blocks about it, its authorized keys and who may change them, its shell, its password's age, the account rules of /etc/pam.d/sshd |
//!
//! What isn't resolved here (an alias, a netgroup, a rule for one host, commands taken away by a
//! pattern, a Match block that restricts the account) counts against it: a fix refused for
//! nothing can be made by hand, a server nobody can get into can't be mended from afar.

use std::collections::HashSet;

use super::sudoers::{self, RootRule, Sudoers};
use super::{glob_match, root_grants, Ctx, Matched};
use crate::distro::Family;
use crate::fsys::Meta;
use crate::sys::sshkeys;

/// One account, as the rules of sudo, doas and sshd see it.
struct Account {
    name: String,
    uid: u32,
    /// The groups it is in, by name and ID, its own included.
    groups: HashSet<String>,
    gids: HashSet<u32>,
    home: String,
    shell: String,
    /// Its field in /etc/shadow.
    hash: String,
    /// Why its password's age keeps it out, its keys too (see [`aged`]).
    aged: Option<String>,
}

/// Why a login is stopped by the age of the password, if it is: `f` is the account's line in
/// /etc/shadow and `today` the day (shadow(5)). PAM and sshd look at it whichever way somebody
/// logs in, with a key too: a password that has to be changed is asked for, which nobody can give
/// where it is locked, and once the days of field 7 have passed as well nobody gets in at all
/// (check_shadow_expiry in
/// <https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/passverify.c>).
fn aged(f: &[&str], today: u64) -> Option<String> {
    let days = |i: usize| f.get(i).and_then(|d| d.trim().parse::<u64>().ok());
    let changed = days(2)?;
    if changed == 0 {
        return Some("its password has to be changed at the next login (chage -d 0), before it gets a shell".into());
    }
    // 99999 is how login.defs writes never
    let max = days(4).filter(|m| *m < 99_999)?;
    (changed.saturating_add(max) < today).then(|| format!("its password expired {} days ago (chage -l), which stops a login with a key too", today - changed - max))
}

/// The accounts that have a login shell and haven't expired, root left out.
fn accounts(ctx: &Ctx) -> Vec<Account> {
    logins(ctx).into_iter().filter(|a| a.uid != 0).collect()
}

/// The accounts that have a login shell and haven't expired.
fn logins(ctx: &Ctx) -> Vec<Account> {
    let shadow = ctx.file("/etc/shadow").unwrap_or_default();
    let group = ctx.file("/etc/group").unwrap_or_default();
    let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400);
    let mut v = Vec::new();
    for (name, uid, gid, _, home, shell) in crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default()) {
        if shell.ends_with("nologin") || shell.ends_with("false") {
            continue;
        }
        let entry: Vec<&str> = shadow.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == name).unwrap_or_default();
        // shadow(5): the eighth field is the day the account expires
        if entry.get(7).and_then(|d| d.parse::<u64>().ok()).is_some_and(|d| d <= today) {
            continue;
        }
        let (mut groups, mut gids) = (HashSet::new(), HashSet::from([gid]));
        for f in group.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 4) {
            let id = f[2].parse().ok();
            if id == Some(gid) || f[3].split(',').any(|m| m == name) {
                groups.insert(f[0].to_string());
                gids.extend(id);
            }
        }
        v.push(Account { hash: entry.get(1).unwrap_or(&"").to_string(), aged: aged(&entry, today), name, uid, groups, gids, home, shell });
    }
    v
}

impl Account {
    fn has_password(&self) -> bool {
        crate::sys::users::password_state(&self.hash) == "set"
    }

    /// Whether a sudoers user list names this account, the last entry that does deciding; None
    /// when an entry that isn't resolved here (an alias, a netgroup) could decide otherwise.
    fn listed(&self, who: &[String]) -> Option<bool> {
        let mut is = Some(false);
        for w in who {
            let (neg, w) = w.strip_prefix('!').map_or((false, w.as_str()), |w| (true, w));
            let id = |s: &str| s.strip_prefix('#').map(|n| n.parse::<u32>().ok());
            let hit = match w.strip_prefix('%') {
                Some(g) if g.starts_with(':') => None,
                Some(g) => Some(id(g).map_or_else(|| self.groups.contains(g), |n| n.is_some_and(|n| self.gids.contains(&n)))),
                None if w == "ALL" => Some(true),
                None if w.starts_with('+') || is_alias(w) => None,
                None => Some(id(w).map_or_else(|| w == self.name, |n| n == Some(self.uid))),
            };
            match hit {
                Some(true) => is = Some(!neg),
                Some(false) => {}
                // it can only change the answer to its own
                None if is != Some(!neg) => is = None,
                None => {}
            }
        }
        is
    }
}

/// An alias's name (sudoers(5)): upper case letters, digits and _, a letter first.
fn is_alias(w: &str) -> bool {
    w.starts_with(|c: char| c.is_ascii_uppercase()) && w.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A rule of doas.conf(5).
struct DoasRule {
    permit: bool,
    /// The user, or `:group`, by name or number.
    who: String,
    nopass: bool,
    /// Any command as root, not one command or another user's.
    full: bool,
}

/// The rules of doas.conf: `permit|deny [options] identity [as target] [cmd command [args]]`.
fn doas_rules(text: &str) -> Vec<DoasRule> {
    let mut v = Vec::new();
    for l in text.lines().map(|l| l.split('#').next().unwrap_or("").trim()) {
        let mut w = l.split_whitespace();
        let permit = match w.next() {
            Some("permit") => true,
            Some("deny") => false,
            _ => continue,
        };
        let mut nopass = false;
        let mut in_env = false;
        let who = w.by_ref().find(|t| {
            if in_env || t.starts_with('{') {
                in_env = !t.ends_with('}');
                return false;
            }
            nopass |= *t == "nopass";
            in_env = *t == "setenv";
            !matches!(*t, "nopass" | "nolog" | "persist" | "keepenv" | "setenv")
        });
        let Some(who) = who else { continue };
        let rest: Vec<&str> = w.collect();
        let full = matches!(rest.as_slice(), [] | ["as", "root"]);
        v.push(DoasRule { permit, who: who.to_string(), nopass, full });
    }
    v
}

/// Users and groups (`:name`) that doas.conf permit rules name; deny rules are skipped.
pub(super) fn doas_grants(text: &str) -> (HashSet<String>, HashSet<String>) {
    let (mut users, mut groups) = (HashSet::new(), HashSet::new());
    for r in doas_rules(text).into_iter().filter(|r| r.permit) {
        match r.who.strip_prefix(':') {
            Some(g) => groups.insert(g.to_string()),
            None => users.insert(r.who),
        };
    }
    (users, groups)
}

/// What the rules let an account do.
enum Root {
    /// Nothing that would make it root for certain.
    No,
    /// Any command as root, once it gave the password that is asked for: none, or a password that
    /// isn't there.
    NoPassword(&'static str),
    Yes,
}

/// The rules as sudo and doas read them.
struct Rules {
    sudo: Vec<RootRule>,
    /// Whose password sudo asks for isn't the user's (targetpw, rootpw, runaspw): root's.
    roots_password: bool,
    doas: Vec<DoasRule>,
    root_has_password: bool,
}

impl Rules {
    fn read(ctx: &Ctx) -> Rules {
        let there = |b: &str| ["/usr/bin/", "/usr/local/bin/", "/bin/", "/run/wrappers/bin/"].iter().any(|d| ctx.exists(&format!("{d}{b}")));
        // a removed package leaves its sudoers behind (Debian: apt remove)
        let read = if there("sudo") { Sudoers::of(ctx).unwrap_or_default() } else { Sudoers::default() };
        let options = read.options();
        let last = |on: &str| options.iter().rev().find(|o| o.trim_start_matches('!') == on).is_some_and(|o| !o.starts_with('!'));
        let asks = options.iter().rev().find(|o| o.ends_with("authenticate")).is_none_or(|o| o == "authenticate");
        // another default target than root: a rule without one of its own isn't about root
        let to_root = options.iter().rev().find_map(|o| o.strip_prefix("runas_default=")).is_none_or(|u| u.trim_matches('"') == "root");
        let sudo = read.lines.iter().filter_map(|l| l.root_rule(to_root)).map(|r| RootRule { password: r.password && asks, ..r }).collect();
        let doas = if there("doas") { doas_rules(&ctx.file("/etc/doas.conf").unwrap_or_default()) } else { Vec::new() };
        let shadow = ctx.file("/etc/shadow").unwrap_or_default();
        let root_has_password = shadow.lines().find_map(|l| l.strip_prefix("root:")).is_some_and(|r| crate::sys::users::password_state(r.split(':').next().unwrap_or("")) == "set");
        Rules { sudo, roots_password: ["targetpw", "rootpw", "runaspw"].into_iter().any(last), doas, root_has_password }
    }

    /// Whether `a` becomes root; in both files the last rule about it decides.
    fn root(&self, a: &Account) -> Root {
        let mut password = None;
        for r in &self.sudo {
            match a.listed(&r.who) {
                Some(true) if r.gives => password = Some(r.password),
                Some(true) | None if !r.gives => password = None,
                _ => {}
            }
        }
        let doas = self.doas.iter().rfind(|r| {
            let named = match r.who.strip_prefix(':') {
                Some(g) => a.groups.contains(g) || g.parse().is_ok_and(|g| a.gids.contains(&g)),
                None => r.who == a.name || r.who.parse() == Ok(a.uid),
            };
            // a rule about one command changes nothing for the others
            named && r.full
        });
        match (password, doas.filter(|r| r.permit)) {
            (Some(false), _) => Root::Yes,
            (_, Some(d)) if d.nopass || a.has_password() => Root::Yes,
            (Some(true), _) if self.roots_password => if self.root_has_password { Root::Yes } else { Root::NoPassword("sudo asks for root's password, and there is none that works") },
            (Some(true), _) if a.has_password() => Root::Yes,
            (Some(true), _) => Root::NoPassword("sudo asks for a password, and it has none that works"),
            (_, Some(_)) => Root::NoPassword("doas asks for a password, and it has none that works"),
            _ => Root::No,
        }
    }
}

/// Whether a comma-separated pattern list (ssh_config(5), PATTERNS) names one of `names`: a
/// negated pattern that does excludes it.
fn pattern_list(list: &str, names: &[&str]) -> bool {
    let hit = |p: &str| names.iter().any(|n| glob_match(p, n));
    list.split(',').any(|p| !p.starts_with('!') && hit(p)) && !list.split(',').filter_map(|p| p.strip_prefix('!')).any(hit)
}

/// Whether a Match block can be about the account: its User and Group criteria say so, and any
/// other (an address, a port) may.
fn about(m: &Matched, a: &Account) -> bool {
    let words: Vec<&str> = m.criteria.split(|c: char| c.is_whitespace() || c == '=').filter(|w| !w.is_empty()).collect();
    let groups: Vec<&str> = a.groups.iter().map(String::as_str).collect();
    !words.is_empty()
        && words.chunks(2).all(|c| match c {
            [k, v] if k.eq_ignore_ascii_case("user") => pattern_list(v.trim_matches('"'), &[&a.name]),
            [k, v] if k.eq_ignore_ascii_case("group") => pattern_list(v.trim_matches('"'), &groups),
            _ => true,
        })
}

/// The key options that take nothing from a session at a terminal, from anywhere, at any time
/// (sshd(8), AUTHORIZED_KEYS FILE FORMAT). Any other may: an address, a date, a command.
const HARMLESS: [&str; 13] = [
    "agent-forwarding", "no-agent-forwarding", "port-forwarding", "no-port-forwarding", "x11-forwarding", "no-x11-forwarding", "user-rc", "no-user-rc", "pty", "environment", "permitopen", "permitlisten", "no-touch-required",
];

/// The first option of a key that may keep somebody out or give no shell. Options are parted by
/// commas outside quotes.
fn limiting(options: &str) -> Option<String> {
    let (mut quoted, mut escaped) = (false, false);
    let parts = options.split(|c: char| {
        let comma = c == ',' && !quoted;
        quoted ^= c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        comma
    });
    let names = parts.map(|o| o.split('=').next().unwrap_or(o).trim().to_string()).filter(|o| !o.is_empty());
    names.into_iter().find(|o| !HARMLESS.contains(&o.to_ascii_lowercase().as_str()))
}

/// The bits of an RSA key: its modulus, the second number after the type (RFC 4253 section 6.6).
fn rsa_bits(line: &str) -> Option<u64> {
    let data = line.split([' ', '\t']).skip_while(|w| *w != "ssh-rsa").nth(1)?;
    let blob = sshkeys::b64_decode(data)?;
    let mut rest = blob.as_slice();
    let mut field = || {
        let n = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let f = rest.get(4..4 + n)?;
        rest = &rest[4 + n..];
        Some(f)
    };
    let n = field().and_then(|_| field()).and_then(|_| field())?;
    let n = &n[n.iter().position(|b| *b != 0)?..];
    Some(n.len() as u64 * 8 - u64::from(n[0].leading_zeros()))
}

/// Whether a file or folder is one of the account's own (in a test's tree: of whoever runs it).
fn own(a: &Account, m: &Meta) -> bool {
    m.uid == a.uid || (m.uid != 0 && m.uid == crate::util::euid())
}

/// Why sshd doesn't read the key file `file` for the account, if it doesn't: it opens it as the
/// account, and with StrictModes only where nobody else could change it: the file, and each folder
/// up to the home (or /), is the account's or root's and not writable by group or others
/// (safe_path in <https://github.com/openssh/openssh-portable/blob/master/misc.c>). Debian's sshd
/// lets a group of one write; that isn't taken for certain.
fn unread(ctx: &Ctx, a: &Account, file: &str, strict: bool) -> Option<String> {
    let real = |p: &str| std::fs::canonicalize(ctx.root.p(p)).ok()?.strip_prefix(std::fs::canonicalize(&ctx.root.0).ok()?).ok().map(|r| format!("/{}", r.to_string_lossy()));
    let Some(path) = real(file) else { return Some(format!("{file} can't be read")) };
    let home = real(&a.home);
    // what it may do there: 4 read, 1 search
    let may = |m: &Meta, bit: u32| m.mode & if own(a, m) { bit << 6 } else if a.gids.contains(&m.gid) { bit << 3 } else { bit } != 0;
    let (mut at, mut within) = (path.as_str(), strict);
    loop {
        let Some(m) = ctx.root.stat(at) else { return Some(format!("{at} can't be read")) };
        if !may(&m, if at == path { 4 } else { 1 }) {
            return Some(format!("{at} (mode {:04o}, owner {}) can't be {} by {}, as whom sshd reads its keys", m.mode, m.uid, if at == path { "read" } else { "entered" }, a.name));
        }
        if within && m.uid != 0 && !own(a, &m) {
            return Some(format!("{at} belongs to uid {}, and sshd (StrictModes) then ignores the keys in it", m.uid));
        }
        if within && m.mode & 0o022 != 0 {
            return Some(format!("{at} can be changed by others (mode {:04o}), and sshd (StrictModes) then ignores the keys in it", m.mode));
        }
        // sshd looks no further up than the home; to get there the account has to
        within &= home.as_deref() != Some(at);
        if at == "/" {
            return None;
        }
        at = at.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
    }
}

/// Modules in the account rules of sshd's PAM stack that let any local account in whose password
/// hasn't expired; pam_access and pam_time do while their files hold no rule.
const ACCOUNT_OK: [&str; 11] = ["pam_unix.so", "pam_permit.so", "pam_deny.so", "pam_nologin.so", "pam_localuser.so", "pam_usertype.so", "pam_sss.so", "pam_winbind.so", "pam_systemd_home.so", "pam_faillock.so", "pam_sepermit.so"];

/// A rule of PAM's that may keep the account out after its key or password was right.
fn pam_may_refuse(ctx: &Ctx) -> Option<String> {
    super::pamstack::account_rules(ctx, "sshd").into_iter().find_map(|(ctl, module, args)| {
        let m = module.rsplit('/').next().unwrap_or(&module);
        // its no changes nothing
        if ACCOUNT_OK.contains(&m) || ctl == "sufficient" || ctl == "optional" {
            return None;
        }
        let file = |option: &str, usual: &str| args.iter().find_map(|a| a.strip_prefix(option)).unwrap_or(usual).to_string();
        let conf = match m {
            "pam_access.so" => file("accessfile=", "/etc/security/access.conf"),
            "pam_time.so" => file("conffile=", "/etc/security/time.conf"),
            _ => return Some(format!("{m} in the account rules of /etc/pam.d/sshd decides as well, and what it says isn't known here")),
        };
        let rule = |l: &str| !l.trim().is_empty() && !l.trim_start().starts_with('#');
        ctx.file(&conf).is_some_and(|t| t.lines().any(rule)).then(|| format!("{conf} has rules about who may log in, which aren't resolved here"))
    })
}

/// Whether the SSH server lets the account in with a key of its own or its password, wherever it
/// comes from. Err: what isn't certain about it.
fn lets_in(ctx: &Ctx, a: &Account) -> Result<(), String> {
    lets_in_with(ctx, a, true)
}

/// The same; without `passwords`, only with a key.
fn lets_in_with(ctx: &Ctx, a: &Account, passwords: bool) -> Result<(), String> {
    let s = ctx.sshd().as_ref().map_err(|e| format!("the SSH server's settings can't be read ({e})"))?;
    let get = |k: &str| s.values.get(k).map_or("", String::as_str);
    let off = |k: &str| get(k).eq_ignore_ascii_case("no");
    let set = |k: &str| !matches!(get(k).to_ascii_lowercase().as_str(), "" | "none" | "any");
    // several lines of one keyword are joined with commas
    let list = |k: &str| get(k).split([',', ' ']).filter(|p| !p.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let user = |p: &str| glob_match(p, &a.name);
    let group = |p: &String| a.groups.iter().any(|g| glob_match(p, g));
    // USER@HOST: only from some places unless HOST is *, so it doesn't let in for certain, and may
    // keep out
    if list("denyusers").iter().any(|p| user(p.split('@').next().unwrap_or(p))) || list("denygroups").iter().any(group) {
        return Err("DenyUsers or DenyGroups keeps it out".into());
    }
    if set("allowusers") && !list("allowusers").iter().any(|p| user(p.strip_suffix("@*").unwrap_or(p))) || set("allowgroups") && !list("allowgroups").iter().any(group) {
        return Err("AllowUsers or AllowGroups doesn't let it in from everywhere".into());
    }
    if set("forcecommand") {
        return Err("ForceCommand gives it no shell".into());
    }
    let (mut by_key, mut by_password) = (!off("pubkeyauthentication"), passwords && get("passwordauthentication").eq_ignore_ascii_case("yes"));
    for m in super::sshd_matched(ctx).iter().filter(|m| about(m, a)) {
        match m.key.as_str() {
            "pubkeyauthentication" => by_key &= !m.value.eq_ignore_ascii_case("no"),
            "passwordauthentication" => by_password &= !m.value.eq_ignore_ascii_case("no"),
            // (a value that lets root in with a key, whatever else it allows)
            "permitrootlogin" if a.uid == 0 && !matches!(m.value.to_ascii_lowercase().as_str(), "yes" | "prohibit-password" | "without-password") => return Err(format!("{}: a Match block sets PermitRootLogin {} for some connections", m.place, m.value)),
            "allowusers" | "allowgroups" | "denyusers" | "denygroups" | "authenticationmethods" | "authorizedkeysfile" | "forcecommand" | "chrootdirectory" | "permittty" => return Err(format!("{}: a Match block sets {} for it", m.place, m.key)),
            _ => {}
        }
    }
    // without PAM sshd refuses an account whose password is locked (auth.c)
    if off("usepam") && a.hash.starts_with('!') {
        return Err("its password is locked, and without PAM sshd refuses such an account".into());
    }
    if let Some(why) = &a.aged {
        return Err(why.clone());
    }
    if ctx.exists("/etc/nologin") {
        return Err("/etc/nologin keeps everybody but root out".into());
    }
    // sshd looks at the shell itself (allowed_user in auth.c)
    let shell = if a.shell.is_empty() { "/bin/sh" } else { a.shell.as_str() };
    if !ctx.root.stat(shell).is_some_and(|m| !m.is_dir && m.mode & 0o111 != 0) {
        return Err(format!("its shell {shell} isn't there or can't be run, and sshd refuses such an account"));
    }
    if !off("usepam")
        && let Some(why) = pam_may_refuse(ctx)
    {
        return Err(why);
    }
    let key = if by_key { has_key(ctx, a, &get, off("strictmodes")) } else { Err("key logins are off (PubkeyAuthentication)".to_string()) };
    let password = by_password && a.has_password();
    let locked = if by_password { "it has no password that works" } else { "password logins are off" };
    if !set("authenticationmethods") {
        return if password { Ok(()) } else { key.map_err(|e| format!("{e}, and {locked}")) };
    }
    // each list of methods is one way in; every method of it is asked for
    let mut why = String::new();
    for l in get("authenticationmethods").split_whitespace() {
        // what isn't certain to be answered: a code or a password may be asked for with
        // keyboard-interactive, and PAM's modules say which
        let no = l.split(',').find_map(|m| match (m, &key) {
            ("publickey", Ok(())) => None,
            ("publickey", Err(e)) => Some(e.clone()),
            ("password", _) if password => None,
            ("password", _) => Some(locked.to_string()),
            _ => Some(format!("sshd asks it for {m} as well (AuthenticationMethods {l}), and whether it can answer that, with a code from an app for one, isn't known here")),
        });
        match no {
            None => return Ok(()),
            Some(n) if why.is_empty() => why = n,
            Some(_) => {}
        }
    }
    Err(why)
}

/// Whether a key of the account's lets it in with a shell. Err: why none is certain to.
fn has_key<'a>(ctx: &Ctx, a: &Account, get: &dyn Fn(&str) -> &'a str, lax: bool) -> Result<(), String> {
    let files = match get("authorizedkeysfile") {
        "" => ".ssh/authorized_keys .ssh/authorized_keys2",
        f if f.eq_ignore_ascii_case("none") => return Err("sshd reads no key files (AuthorizedKeysFile none)".into()),
        f => f,
    };
    if !matches!(get("revokedkeys"), "" | "none") {
        return Err(format!("whether {} revokes its keys isn't known here (RevokedKeys)", get("revokedkeys")));
    }
    let algorithms: Vec<&str> = get("pubkeyacceptedalgorithms").split(',').filter(|a| !a.is_empty()).collect();
    let smallest = get("requiredrsasize").parse::<u64>().unwrap_or(0);
    let mut why: Option<String> = None;
    for f in super::extra::key_files(files, &a.name, &a.home) {
        let keys = sshkeys::keys(&ctx.file(&f).unwrap_or_default());
        if keys.is_empty() {
            continue;
        }
        if let Some(w) = unread(ctx, a, &f, !lax) {
            why.get_or_insert(w);
            continue;
        }
        for k in keys {
            let taken = |a: &&str| *a == k.kind || (k.kind == "ssh-rsa" && a.starts_with("rsa-sha2-"));
            let no = if let Some(o) = limiting(&k.options) {
                format!("its key in {f} is limited ({o})")
            } else if !algorithms.is_empty() && !algorithms.iter().any(taken) {
                format!("its key in {f} is of a kind sshd doesn't take here ({})", k.kind)
            } else if k.kind == "ssh-rsa" && rsa_bits(&k.line).is_none_or(|b| b < smallest) {
                format!("its RSA key in {f} is shorter than the {smallest} bits sshd asks for")
            } else {
                return Ok(());
            };
            why.get_or_insert(no);
        }
    }
    Err(why.unwrap_or_else(|| "it has no key".into()))
}

/// Refuse to limit root's SSH logins to `new` (a value of PermitRootLogin) unless somebody is certain
/// to get in and be root afterwards. Allowing more than now needs nobody; where root may still come in
/// with a key, a key of its own that works will do.
pub(super) fn root_guard(ctx: &Ctx, new: &str) -> Result<(), String> {
    let rank = |v: &str| match v.to_ascii_lowercase().as_str() {
        "yes" => 3,
        "prohibit-password" | "without-password" => 2,
        "forced-commands-only" => 1,
        _ => 0,
    };
    let now = ctx.sshd().as_ref().ok().and_then(|s| s.values.get("permitrootlogin")).map_or(3, |v| rank(v));
    if rank(new) > now || rank(new) == 3 {
        return Ok(());
    }
    if rank(new) == 2 && logins(ctx).iter().any(|a| a.uid == 0 && lets_in_with(ctx, a, false).is_ok()) {
        return Ok(());
    }
    guard(ctx)
}

/// Refuse to take passwords away from SSH unless somebody is certain to get in with a key and to be
/// root then: root itself where it may log in, or an account that sudo or doas lets become root.
pub(super) fn keys_guard(ctx: &Ctx) -> Result<(), String> {
    let rules = Rules::read(ctx);
    let root_may = ctx.sshd().as_ref().is_ok_and(|s| s.values.get("permitrootlogin").is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "prohibit-password" | "without-password")));
    let mut why = Vec::new();
    for a in logins(ctx) {
        let root = if a.uid != 0 { rules.root(&a) } else if root_may { Root::Yes } else { Root::No };
        match root {
            Root::No => {}
            // a key lets it in, and then it can't become root: a robot's account in the group sudo
            Root::NoPassword(w) => why.push(format!("{}: {w}", a.name)),
            Root::Yes => match lets_in_with(ctx, &a, false) {
                Ok(()) => return Ok(()),
                Err(w) => why.push(format!("{}: {w}", a.name)),
            },
        }
    }
    Err(format!(
        "refusing to turn off password logins: nobody who can become root is certain to get in with a key, so this could lock you out{}. Add your key first (Users › SSH keys, n) and log in with it once",
        if why.is_empty() { String::new() } else { format!(" ({})", why.iter().take(3).map(|w| crate::util::sanitize(w)).collect::<Vec<_>>().join("; ")) }
    ))
}

/// Refuse to turn off root SSH logins unless another account is certain to log in and become root.
pub(super) fn guard(ctx: &Ctx) -> Result<(), String> {
    let rules = Rules::read(ctx);
    let mut why = Vec::new();
    for a in accounts(ctx) {
        match rules.root(&a) {
            Root::No => {}
            Root::NoPassword(w) => why.push(format!("{}: {w}", a.name)),
            Root::Yes => match lets_in(ctx, &a) {
                Ok(()) => return Ok(()),
                Err(w) => why.push(format!("{}: {w}", a.name)),
            },
        }
    }
    let more = if why.len() > 3 { format!("; and {} more", why.len() - 3) } else { String::new() };
    Err(format!(
        "refusing to turn off root logins: no account is certain to log in over SSH and run any command as root with sudo or doas, so this could lock you out{}{}{more}. Create one first, for example: useradd -m -G {} NAME, give it an SSH key and a password, and make sure {} grants that group{}",
        if why.is_empty() { "" } else { " (" },
        if why.is_empty() { String::new() } else { format!("{})", why.iter().take(3).map(|w| crate::util::sanitize(w)).collect::<Vec<_>>().join("; ")) },
        if ctx.family == Family::Debian { "sudo" } else { "wheel" },
        sudoers::main_file(ctx),
        if root_grants(ctx).commented { " (a %group line in /etc/sudoers is commented out here)" } else { "" }
    ))
}

/// What a change to an account or a group takes away, for [`leaves_an_admin`].
#[derive(Clone, Copy, Debug)]
pub enum Takes<'a> {
    /// The use of this account: it is deleted, it expires, or its shell lets nobody in.
    Login(&'a str),
    /// The password of this account: it is locked.
    Password(&'a str),
    /// These groups from this account.
    Groups(&'a str, &'a [String]),
    /// This group from everybody in it.
    Group(&'a str),
}

/// Refuse a change after which nobody could become root any more: not root itself, with its password
/// or with a key over SSH, and no account that logs in and may run any command with sudo or doas. A
/// change that takes it from nobody is never refused. Ok(Some): nobody could as far as this machine's
/// own files say, but accounts or rules that aren't looked at here may name somebody.
pub fn leaves_an_admin(ctx: &Ctx, takes: Takes) -> Result<Option<String>, String> {
    let rules = Rules::read(ctx);
    let gid = |g: &str| ctx.file("/etc/group").unwrap_or_default().lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == g).and_then(|f| f.get(2)?.parse::<u32>().ok());
    let without = |a: &mut Account, groups: &[String]| {
        let own = crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default()).into_iter().find(|p| p.0 == a.name).map(|p| p.2);
        for g in groups {
            let id = gid(g);
            // its primary group stays, whatever the list in /etc/group says
            if id.is_none() || id != own {
                a.groups.remove(g);
                if let Some(id) = id {
                    a.gids.remove(&id);
                }
            }
        }
    };
    // Err: why not; empty where nothing says that it might
    let may = |a: &Account| match rules.root(a) {
        _ if a.uid == 0 => Ok(()),
        Root::Yes => Ok(()),
        Root::NoPassword(why) => Err(why.to_string()),
        Root::No => Err(String::new()),
    };
    let can = |a: &Account| {
        may(a)?;
        // a password works at the console, whatever sshd says
        if a.has_password() {
            return Ok(());
        }
        if a.uid == 0 && !ctx.sshd().as_ref().is_ok_and(|s| s.values.get("permitrootlogin").is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "prohibit-password" | "without-password"))) {
            return Err("it has no password that works, and sshd doesn't let it in".into());
        }
        // (what it says of passwords is about this question, which leaves them out, not about sshd)
        lets_in_with(ctx, a, false).map_err(|e| format!("it has no password that works, and over SSH {}", e.trim_end_matches(", and password logins are off")))
    };
    let (mut lost, mut left) = (false, Vec::new());
    for mut a in logins(ctx) {
        let before = may(&a).is_ok();
        let touched = match takes {
            Takes::Login(n) | Takes::Password(n) | Takes::Groups(n, _) => n == a.name,
            Takes::Group(g) => a.groups.contains(g),
        };
        if touched {
            match takes {
                Takes::Login(_) => {
                    lost |= before;
                    continue;
                }
                Takes::Password(_) => a.hash.insert(0, '!'),
                Takes::Groups(_, g) => without(&mut a, g),
                Takes::Group(g) => without(&mut a, &[g.to_string()]),
            }
            lost |= before && can(&a).is_err();
        }
        left.push(a);
    }
    if !lost || left.iter().any(|a| can(a).is_ok()) {
        return Ok(None);
    }
    let why: Vec<String> = left.iter().filter_map(|a| can(a).err().filter(|w| !w.is_empty()).map(|w| format!("{}: {w}", a.name))).take(4).collect();
    let why = if why.is_empty() { String::new() } else { format!(" ({})", crate::util::sanitize(&why.join("; "))) };
    // who else there may be: accounts from a directory, and rules that name people another way
    let elsewhere = ctx.file("/etc/nsswitch.conf").unwrap_or_default().lines().find_map(|l| l.trim().strip_prefix("passwd:").map(str::to_string)).unwrap_or_default();
    let elsewhere: Vec<&str> = elsewhere.split_whitespace().take_while(|w| !w.starts_with('#')).filter(|w| !w.starts_with('[') && !matches!(*w, "files" | "compat" | "systemd" | "altfiles" | "db" | "extrausers")).collect();
    let unresolved = rules.sudo.iter().filter(|r| r.gives).flat_map(|r| &r.who).map(|w| w.trim_start_matches('!')).any(|w| w.starts_with('+') || w.starts_with("%:") || (w != "ALL" && is_alias(w)));
    let maybe = match (elsewhere.is_empty(), unresolved) {
        (true, false) => {
            return Err(format!("refusing: nobody could become root here afterwards{why}. First give root a password (passwd root), or give another account a password and the right to use sudo"));
        }
        (false, _) => format!("accounts from {}", elsewhere.join(", ")),
        (true, true) => "a sudo rule that names an alias or a netgroup".to_string(),
    };
    Ok(Some(format!("CHECK FIRST: as far as this machine's own files say, nobody could become root here afterwards{why}. Only {maybe} may still let somebody, which isn't looked at here: log in as that account and try sudo before you go on")))
}
