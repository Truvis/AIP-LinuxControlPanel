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
//!
//! [`leaves_an_admin`], asked before an account loses something, keeps what isn't certain apart from
//! what can't be ([`Not`]): it refuses only when nobody can be left, and warns where somebody may be.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use super::sudoers::{self, Gives, RootRule, Sudoers};
use super::{glob_match, pamstack, root_grants, Ctx, Matched};
use crate::distro::Family;
use crate::fsys::Meta;
use crate::sys::aging::Aging;
use crate::sys::{directory, sshkeys};

/// One account, as the rules of sudo, doas and sshd see it.
struct Account {
    name: String,
    uid: u32,
    /// Its own group.
    gid: u32,
    /// The groups it is in, by name and ID, its own included.
    groups: HashSet<String>,
    gids: HashSet<u32>,
    home: String,
    shell: String,
    /// Its field in /etc/shadow.
    hash: String,
    /// Why its password's age keeps it out, its keys too (see [`aged`]).
    aged: Option<String>,
    /// Its password expired, and the days in which that could still be changed are over.
    over: bool,
}

/// Why an account doesn't count.
#[derive(Clone)]
enum Not {
    /// It can't: this machine's own files say so.
    Cant(String),
    /// It may, by something that isn't known here.
    Unsure(String),
}
use Not::{Cant, Unsure};

impl Not {
    fn why(&self) -> &str {
        let (Cant(w) | Unsure(w)) = self;
        w
    }

    fn maybe(&self) -> bool {
        matches!(self, Unsure(_))
    }

    /// The same, said otherwise.
    fn map(self, say: impl FnOnce(String) -> String) -> Not {
        match self {
            Cant(w) => Cant(say(w)),
            Unsure(w) => Unsure(say(w)),
        }
    }
}

/// Today, in days since 1970.
fn today() -> i64 {
    (crate::util::now_epoch() / 86_400) as i64
}

/// Why a login is stopped by the age of the password on the day `today`, if it is (shadow(5)). PAM and
/// sshd look at it whichever way somebody logs in, with a key too: a password that has to be changed is
/// asked for, which nobody can give where it is locked.
fn aged(a: &Aging, today: i64) -> Option<String> {
    let from = a.asks_from().filter(|d| *d <= today)?;
    Some(if from == 0 {
        "its password has to be changed at the next login (chage -d 0), before it gets a shell".into()
    } else {
        format!("its password expired {} days ago (chage -l), which stops a login with a key too", today - from + 1)
    })
}

/// The accounts that have a login shell and haven't expired, root left out.
fn accounts(ctx: &Ctx) -> Vec<Account> {
    logins(ctx).into_iter().filter(|a| a.uid != 0).collect()
}

/// The accounts that have a login shell and haven't expired.
fn logins(ctx: &Ctx) -> Vec<Account> {
    let (shadow, group) = (ctx.file("/etc/shadow").unwrap_or_default(), ctx.file("/etc/group").unwrap_or_default());
    // read once and looked up by name: a server may have thousands of accounts
    let mut entries: HashMap<&str, Vec<&str>> = HashMap::new();
    for f in shadow.lines().map(|l| l.split(':').collect::<Vec<_>>()) {
        entries.entry(f[0]).or_insert(f);
    }
    let (mut own, mut of): (HashMap<u32, Vec<&str>>, HashMap<&str, Vec<(&str, Option<u32>)>>) = Default::default();
    for f in group.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 4) {
        let id = f[2].parse().ok();
        if let Some(id) = id {
            own.entry(id).or_default().push(f[0]);
        }
        for m in f[3].split(',') {
            of.entry(m).or_default().push((f[0], id));
        }
    }
    let today = today();
    let mut v = Vec::new();
    for (name, uid, gid, _, home, shell) in crate::sys::users::parse_passwd(&ctx.file("/etc/passwd").unwrap_or_default()) {
        if shell.ends_with("nologin") || shell.ends_with("false") {
            continue;
        }
        let entry = entries.get(name.as_str()).map_or(&[][..], Vec::as_slice);
        let aging = Aging::of(entry);
        if aging.expire.is_some_and(|d| (0..=today).contains(&d)) {
            continue;
        }
        let member = of.get(name.as_str()).map_or(&[][..], Vec::as_slice);
        let groups = own.get(&gid).into_iter().flatten().chain(member.iter().map(|(g, _)| g)).map(|g| g.to_string()).collect();
        let gids = member.iter().filter_map(|(_, id)| *id).chain([gid]).collect();
        v.push(Account { hash: entry.get(1).unwrap_or(&"").to_string(), aged: aged(&aging, today), over: aging.over(today), name, uid, gid, groups, gids, home, shell });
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
    /// Nothing that would make it root.
    No,
    /// Any command as root, once it gave the password that is asked for: none, or a password that
    /// isn't there.
    NoPassword(&'static str),
    /// Whether it does isn't known here, and why.
    Perhaps(String),
    Yes,
}

/// How many accounts sudo is asked about at most, and for how long: a rule for a netgroup or a
/// directory's group may be about any of thousands.
const ASKED: usize = 20;
/// See [`ASKED`].
const PATIENCE: Duration = Duration::from_secs(5);

/// The rules as sudo and doas read them.
struct Rules {
    /// Each with the words that say which it is.
    sudo: Vec<(String, RootRule)>,
    /// Every line of sudoers and doas.conf that isn't a comment, without its backslashes.
    text: Vec<String>,
    /// Why sudo may have rules that aren't in `sudo`.
    unread: Option<String>,
    /// sudo asks for a password (not with `Defaults !authenticate`).
    asks: bool,
    /// Some accounts aren't asked for one (`Defaults:NAME !authenticate`, exempt_group).
    asks_some: bool,
    /// Whose password sudo asks for isn't the user's (targetpw, rootpw, runaspw): root's.
    roots_password: bool,
    doas: Vec<DoasRule>,
    root_has_password: bool,
    /// [`passes_otherwise`] of sudo and doas, and of the logins, looked up when it is asked for.
    sudo_otherwise: OnceCell<Option<String>>,
    login_otherwise: OnceCell<Option<String>>,
}

impl Rules {
    fn read(ctx: &Ctx) -> Rules {
        let there = |b: &str| ["/usr/bin/", "/usr/local/bin/", "/bin/", "/run/wrappers/bin/"].iter().any(|d| ctx.exists(&format!("{d}{b}")));
        // a removed package leaves its sudoers behind (Debian: apt remove)
        let sudo_here = there("sudo");
        let read = if sudo_here { Sudoers::of(ctx).unwrap_or_default() } else { Sudoers::default() };
        let options = read.options();
        let last = |on: &str| options.iter().rev().find(|o| o.trim_start_matches('!') == on).is_some_and(|o| !o.starts_with('!'));
        let asks = options.iter().rev().find(|o| o.ends_with("authenticate")).is_none_or(|o| o == "authenticate");
        // another default target than root: a rule without one of its own isn't about root
        let to_root = options.iter().rev().find_map(|o| o.strip_prefix("runas_default=")).is_none_or(|u| u.trim_matches('"') == "root");
        let asks_some = read.lines.iter().filter_map(sudoers::Line::defaults).any(|(global, o)| o.iter().any(|o| sudoers::exempts(o).is_some() || !global && o == "!authenticate"));
        let sudo = read.lines.iter().filter_map(|l| Some((format!("at {}", l.place()), l.root_rule(to_root)?))).collect();
        let doas = if there("doas") { ctx.file("/etc/doas.conf").unwrap_or_default() } else { String::new() };
        let text = read.lines.iter().map(|l| l.text.as_str()).chain(doas.lines()).map(|l| l.replace('\\', "")).collect();
        let from = if sudo_here { directory::elsewhere(ctx, "sudoers") } else { Vec::new() };
        let unread = if from.is_empty() { read.unread.first().map(|f| format!("{f}, which sudoers includes, can't be read")) } else { Some(format!("sudo has rules from {} as well", from.join(", "))) };
        let shadow = ctx.file("/etc/shadow").unwrap_or_default();
        let root_has_password = shadow.lines().find_map(|l| l.strip_prefix("root:")).is_some_and(|r| crate::sys::users::password_state(r.split(':').next().unwrap_or("")) == "set");
        Rules { sudo, text, unread, asks, asks_some, roots_password: ["targetpw", "rootpw", "runaspw"].into_iter().any(last), doas: doas_rules(&doas), root_has_password, sudo_otherwise: OnceCell::new(), login_otherwise: OnceCell::new() }
    }

    /// Whether `a` becomes root.
    fn root(&self, a: &Account) -> Root {
        match self.by(&self.sudo, a) {
            Root::No if self.unread.is_some() => Root::Perhaps(self.unread.clone().unwrap_or_default()),
            r => r,
        }
    }

    /// The same as sudo itself says (`sudo -l -U`), for what the files leave open: it knows every alias,
    /// this host's names, netgroups and a directory's rules, of the account as it is now. None: it
    /// didn't say.
    fn asked(&self, ctx: &Ctx, a: &Account) -> Option<Root> {
        let o = ctx.cmd_within(&["sudo", "-l", "-U", &a.name], Some(PATIENCE));
        if o.out.contains("is not allowed to run sudo on") {
            return Some(self.by(&[], a));
        }
        // each rule on a line of its own: `    (ALL : ALL) NOPASSWD: ALL`
        let rules = o.out.lines().skip_while(|l| !l.contains(" may run the following commands on ")).skip(1).map(str::trim).filter(|l| l.starts_with('('));
        let rules: Vec<_> = rules.filter_map(|l| Some((format!("\"{l}\""), sudoers::Line { file: String::new(), no: 0, text: format!("ALL ALL={l}") }.root_rule(true)?))).collect();
        (!rules.is_empty() || o.out.contains(" may run the following commands on ")).then(|| self.by(&rules, a))
    }

    /// Whether a rule names the group, read roughly: any line its name is in counts, and any that has a
    /// group by its number.
    fn names(&self, group: &str) -> bool {
        self.unread.is_some() || self.text.iter().any(|l| l.contains(group) || l.contains("%#"))
    }

    /// Whether `a` becomes root by these rules of sudo's and by doas's; in both the last one about it
    /// decides.
    fn by(&self, sudo: &[(String, RootRule)], a: &Account) -> Root {
        let (mut password, mut perhaps) = (None, None);
        for (place, r) in sudo {
            match (a.listed(&r.who), r.gives) {
                (Some(false), _) => {}
                (Some(true), Gives::All) => (password, perhaps) = (Some(r.password && self.asks), None),
                (Some(true), Gives::Nothing) => (password, perhaps) = (None, None),
                // it may give what isn't given yet
                (_, Gives::All | Gives::Perhaps) if password.is_some() => {}
                // or take away what is
                (_, Gives::Nothing) if password.is_none() => {}
                _ => (password, perhaps) = (None, Some(place)),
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
            _ if perhaps.is_some() => Root::Perhaps(format!("whether the sudo rule {} lets it isn't known here", perhaps.map_or("", String::as_str))),
            (Some(true), _) if self.roots_password => if self.root_has_password { Root::Yes } else { Root::NoPassword("sudo asks for root's password, and there is none that works") },
            (Some(true), _) if a.has_password() => Root::Yes,
            (Some(true), _) if self.asks_some => Root::Perhaps("it has no password that works, and whether sudo asks it for one isn't known here (Defaults for some users, exempt_group)".into()),
            (Some(true), _) => Root::NoPassword("sudo asks for a password, and it has none that works"),
            (_, Some(_)) => Root::NoPassword("doas asks for a password, and it has none that works"),
            _ => Root::No,
        }
    }
}

/// What may let somebody without a password in /etc/shadow through one of the programs `services` all
/// the same: a stack that asks for none, or a module that takes something else (an SSH agent's key, a
/// token, a password kept elsewhere).
fn passes_otherwise(ctx: &Ctx, services: &[&str]) -> Option<String> {
    services.iter().find_map(|s| match pamstack::judge(ctx, s)? {
        pamstack::Verdict::Refuses => {
            let other = |module: &String| {
                let m = module.rsplit('/').next().unwrap_or(module);
                !AUTH_USUAL.contains(&m) && (m != "pam_sss.so" || directory::sssd_answers(ctx)) && pamstack::there(ctx, module)
            };
            pamstack::rules_of(ctx, s, "auth").into_iter().map(|(_, module, _)| module).find(other).map(|m| format!("{m} in /etc/pam.d/{s} may take something else"))
        }
        pamstack::Verdict::LetsIn(why) | pamstack::Verdict::LetsInSome(why) | pamstack::Verdict::Unknown(why) => Some(why),
    })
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

/// A key's options, names and values. They are parted by commas outside quotes.
fn key_options(options: &str) -> Vec<(String, &str)> {
    let (mut quoted, mut escaped) = (false, false);
    let parts = options.split(|c: char| {
        let comma = c == ',' && !quoted;
        quoted ^= c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        comma
    });
    parts.map(|o| o.split_once('=').unwrap_or((o, ""))).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim_matches('"'))).filter(|(k, _)| !k.is_empty()).collect()
}

/// Why the options of a key may keep somebody out or give no shell, if they do.
fn limiting(options: &str) -> Option<Not> {
    let options = key_options(options);
    // expiry-time="YYYYMMDD[HHMM[SS]]", with a Z for UTC
    let now = crate::sys::aging::day_to_date(today()).replace('-', "");
    if let Some((_, v)) = options.iter().find(|(k, v)| k == "expiry-time" && v.get(..8).is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit()) && d < now.as_str())) {
        return Some(Cant(format!("is limited (expiry-time): it ended on {v}")));
    }
    options.into_iter().find(|(k, _)| !HARMLESS.contains(&k.as_str())).map(|(k, _)| Unsure(format!("is limited ({k})")))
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
fn unread(ctx: &Ctx, a: &Account, file: &str, strict: bool) -> Option<Not> {
    let real = |p: &str| std::fs::canonicalize(ctx.root.p(p)).ok()?.strip_prefix(std::fs::canonicalize(&ctx.root.0).ok()?).ok().map(|r| format!("/{}", r.to_string_lossy()));
    let Some(path) = real(file) else { return Some(Unsure(format!("{file} can't be read"))) };
    let home = real(&a.home);
    // what it may do there: 4 read, 1 search
    let may = |m: &Meta, bit: u32| m.mode & if own(a, m) { bit << 6 } else if a.gids.contains(&m.gid) { bit << 3 } else { bit } != 0;
    let (mut at, mut within) = (path.as_str(), strict);
    loop {
        let Some(m) = ctx.root.stat(at) else { return Some(Unsure(format!("{at} can't be read"))) };
        if !may(&m, if at == path { 4 } else { 1 }) {
            return Some(Cant(format!("{at} (mode {:04o}, owner {}) can't be {} by {}, as whom sshd reads its keys", m.mode, m.uid, if at == path { "read" } else { "entered" }, a.name)));
        }
        if within && m.uid != 0 && !own(a, &m) {
            return Some(Cant(format!("{at} belongs to uid {}, and sshd (StrictModes) then ignores the keys in it", m.uid)));
        }
        if within && m.mode & 0o022 != 0 {
            let why = format!("{at} can be changed by others (mode {:04o}), and sshd (StrictModes) then ignores the keys in it", m.mode);
            return Some(if m.mode & 0o002 == 0 && ctx.family == Family::Debian { Unsure(why) } else { Cant(why) });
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

/// Modules in auth rules that take the password in /etc/shadow, or say nothing about who somebody is. A
/// stack in which one of them lets in by itself is told by [`pamstack::judge`].
const AUTH_USUAL: [&str; 28] = [
    "pam_unix.so", "pam_deny.so", "pam_permit.so", "pam_env.so", "pam_faildelay.so", "pam_faillock.so", "pam_tally2.so", "pam_succeed_if.so", "pam_localuser.so", "pam_usertype.so", "pam_nologin.so", "pam_cap.so", "pam_group.so", "pam_securetty.so",
    "pam_shells.so", "pam_rootok.so", "pam_wheel.so", "pam_access.so", "pam_keyinit.so", "pam_umask.so", "pam_motd.so", "pam_issue.so", "pam_warn.so", "pam_echo.so", "pam_loginuid.so", "pam_sepermit.so", "pam_gnome_keyring.so", "pam_systemd_home.so",
];

/// A rule of PAM's that may keep the account out after its key or password was right.
fn pam_may_refuse(ctx: &Ctx) -> Option<String> {
    pamstack::rules_of(ctx, "sshd", "account").into_iter().find_map(|(ctl, module, args)| {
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
/// comes from. Err: what isn't certain about it, and before that what keeps it out for certain.
fn lets_in(ctx: &Ctx, a: &Account) -> Result<(), Not> {
    lets_in_with(ctx, a, true)
}

/// The same; without `passwords`, only with a key.
fn lets_in_with(ctx: &Ctx, a: &Account, passwords: bool) -> Result<(), Not> {
    let s = ctx.sshd().as_ref().map_err(|e| if e == "not installed" { Cant("there is no SSH server".into()) } else { Unsure(format!("the SSH server's settings can't be read ({e})")) })?;
    let get = |k: &str| s.values.get(k).map_or("", String::as_str);
    let off = |k: &str| get(k).eq_ignore_ascii_case("no");
    let set = |k: &str| !matches!(get(k).to_ascii_lowercase().as_str(), "" | "none" | "any");
    // several lines of one keyword are joined with commas
    let list = |k: &str| get(k).split([',', ' ']).filter(|p| !p.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let group = |k: &str| list(k).iter().any(|p| a.groups.iter().any(|g| glob_match(p, g)));
    // Some(false): named as USER@HOST, so from some places only (unless HOST is *)
    let user = |k: &str| list(k).iter().filter(|p| glob_match(p.split('@').next().unwrap_or(p), &a.name)).map(|p| !p.contains('@') || p.ends_with("@*")).max();
    let (mut by_key, mut by_password) = (!off("pubkeyauthentication"), passwords && get("passwordauthentication").eq_ignore_ascii_case("yes"));
    let (mut unsure, mut block) = (None, None);
    for m in super::sshd_matched(ctx).into_iter().filter(|m| about(m, a)) {
        let key = if m.key == "permitrootlogin" { "PermitRootLogin" } else { &m.key };
        let says = format!("{}: a Match block sets {key} {} for some connections", m.place, m.value);
        let no = m.value.eq_ignore_ascii_case("no");
        match m.key.as_str() {
            "passwordauthentication" => by_password &= !no,
            // (a value that lets root in with a key, whatever else it allows)
            "permitrootlogin" if a.uid != 0 || matches!(m.value.to_ascii_lowercase().as_str(), "yes" | "prohibit-password" | "without-password") => {}
            "pubkeyauthentication" | "authorizedkeyscommand" | "trustedusercakeys" => {
                by_key &= m.key != "pubkeyauthentication" || !no;
                block.get_or_insert(says);
            }
            "permitrootlogin" | "allowusers" | "allowgroups" | "denyusers" | "denygroups" | "authenticationmethods" | "authorizedkeysfile" | "forcecommand" | "chrootdirectory" | "permittty" => {
                block.get_or_insert(says.clone());
                unsure.get_or_insert(says);
            }
            _ => {}
        }
    }
    // what a setting says to everybody a Match block may say otherwise
    let cant = |why: String| match &block {
        Some(b) => Unsure(format!("{why}; {b}")),
        None => Cant(why),
    };
    if user("denyusers") == Some(true) || group("denygroups") {
        return Err(cant("DenyUsers or DenyGroups keeps it out".into()));
    }
    if set("allowusers") && user("allowusers").is_none() || set("allowgroups") && !group("allowgroups") {
        return Err(cant("AllowUsers or AllowGroups doesn't let it in".into()));
    }
    // without PAM sshd refuses an account whose password is locked (auth.c)
    if off("usepam") && a.hash.starts_with('!') {
        return Err(Cant("its password is locked, and without PAM sshd refuses such an account".into()));
    }
    if let Some(why) = &a.aged {
        return Err(if off("usepam") { Unsure(why.clone()) } else { Cant(why.clone()) });
    }
    // sshd looks at the shell itself (allowed_user in auth.c)
    let shell = if a.shell.is_empty() { "/bin/sh" } else { a.shell.as_str() };
    if !ctx.root.stat(shell).is_some_and(|m| !m.is_dir && m.mode & 0o111 != 0) {
        return Err(Cant(format!("its shell {shell} isn't there or can't be run, and sshd refuses such an account")));
    }
    let key = if by_key { has_key(ctx, a, &get, off("strictmodes")) } else { Err(Cant("key logins are off (PubkeyAuthentication)".into())) };
    let key = key.map_err(|e| if let Cant(why) = e { cant(why) } else { e });
    let password = by_password && a.has_password();
    let locked = if by_password { "it has no password that works" } else { "password logins are off" };
    if !set("authenticationmethods") {
        if !password {
            key.map_err(|e| e.map(|w| format!("{w}, and {locked}")))?;
        }
    } else {
        // each list of methods is one way in; every method of it is asked for
        let ways = get("authenticationmethods").split_whitespace().map(|l| {
            let no = l.split(',').filter_map(|m| match m {
                "publickey" => key.clone().err(),
                "password" => (!password).then(|| cant(locked.into())),
                // a code or a password may be asked for with keyboard-interactive, and PAM's modules say which
                _ => Some(Unsure(format!("sshd asks it for {m} as well (AuthenticationMethods {l}), and whether it can answer that, with a code from an app for one, isn't known here"))),
            });
            no.min_by_key(Not::maybe)
        });
        // the first list that lets it in, or that may
        if let Some(no) = ways.min_by_key(|no| match no { None => 0, Some(Unsure(_)) => 1, Some(Cant(_)) => 2 }).flatten() {
            return Err(no);
        }
    }
    // it gets in, but for what isn't certain
    if user("denyusers").is_some() || set("allowusers") && user("allowusers") == Some(false) {
        unsure.get_or_insert("DenyUsers or AllowUsers lets it in from some places only".into());
    }
    if set("forcecommand") {
        unsure.get_or_insert(format!("ForceCommand gives it {} for a shell", get("forcecommand")));
    }
    if a.uid != 0 && ctx.exists("/etc/nologin") {
        unsure.get_or_insert("/etc/nologin keeps everybody but root out while it is there".into());
    }
    unsure.or_else(|| if off("usepam") { None } else { pam_may_refuse(ctx) }).map_or(Ok(()), |why| Err(Unsure(why)))
}

/// Whether a key of the account's lets it in with a shell. Err: why none is certain to.
fn has_key<'a>(ctx: &Ctx, a: &Account, get: &dyn Fn(&str) -> &'a str, lax: bool) -> Result<(), Not> {
    let named = |k: &str| !matches!(get(k), "" | "none");
    let files = match get("authorizedkeysfile") {
        "" => ".ssh/authorized_keys .ssh/authorized_keys2",
        f => f,
    };
    let algorithms: Vec<&str> = get("pubkeyacceptedalgorithms").split(',').filter(|a| !a.is_empty()).collect();
    let smallest = get("requiredrsasize").parse::<u64>().unwrap_or(0);
    let mut why: Vec<Not> = Vec::new();
    for f in super::extra::key_files(files, &a.name, &a.home) {
        let keys = sshkeys::keys(&ctx.file(&f).unwrap_or_default());
        if keys.is_empty() {
            continue;
        }
        if let Some(w) = unread(ctx, a, &f, !lax) {
            why.push(w);
            continue;
        }
        for k in keys {
            let taken = |a: &&str| *a == k.kind || (k.kind == "ssh-rsa" && a.starts_with("rsa-sha2-"));
            why.push(if let Some(o) = limiting(&k.options) {
                o.map(|w| format!("its key in {f} {w}"))
            } else if !algorithms.is_empty() && !algorithms.iter().any(taken) {
                Cant(format!("its key in {f} is of a kind sshd doesn't take here ({})", k.kind))
            } else if k.kind == "ssh-rsa" && rsa_bits(&k.line).is_none_or(|b| b < smallest) {
                Cant(format!("its RSA key in {f} is shorter than the {smallest} bits sshd asks for"))
            } else if named("revokedkeys") {
                Unsure(format!("whether {} revokes its keys isn't known here (RevokedKeys)", get("revokedkeys")))
            } else {
                return Ok(());
            });
        }
    }
    // the ways in with a key that no file of the account's shows; systemd's command, which Arch and
    // others set, knows the keys of a user record of its own (userdbctl(1)), where there is one
    let record = || ["/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb"].iter().any(|d| ctx.exists(&format!("{d}/{}.user", a.name)));
    for (k, what) in [("trustedusercakeys", "a certificate"), ("authorizedkeyscommand", "a key it is told of by a program")] {
        if named(k) && (!get(k).ends_with("/userdbctl ssh-authorized-keys %u") || record()) {
            why.push(Unsure(format!("sshd takes {what} as well ({k} {}), and whether it has one isn't known here", get(k))));
        }
    }
    let none = || Cant(if files.eq_ignore_ascii_case("none") { "sshd reads no key files (AuthorizedKeysFile none)" } else { "it has no key" }.into());
    let at = why.iter().position(Not::maybe).unwrap_or(0);
    Err(why.into_iter().nth(at).unwrap_or_else(none))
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
            Root::No | Root::Perhaps(_) => {}
            // a key lets it in, and then it can't become root: a robot's account in the group sudo
            Root::NoPassword(w) => why.push(format!("{}: {w}", a.name)),
            Root::Yes => match lets_in_with(ctx, &a, false) {
                Ok(()) => return Ok(()),
                Err(w) => why.push(format!("{}: {}", a.name, w.why())),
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
            Root::No | Root::Perhaps(_) => {}
            Root::NoPassword(w) => why.push(format!("{}: {w}", a.name)),
            Root::Yes => match lets_in(ctx, &a) {
                Ok(()) => return Ok(()),
                Err(w) => why.push(format!("{}: {}", a.name, w.why())),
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

/// Whether an account that logs in for `root` can become it: with its password, or with a key over SSH.
/// `root`: what `rules` let it do.
fn can(ctx: &Ctx, rules: &Rules, a: &Account, root: Root) -> Result<(), Not> {
    let permits = |v: &str| matches!(v.to_ascii_lowercase().as_str(), "yes" | "prohibit-password" | "without-password");
    let otherwise = |once: &OnceCell<Option<String>>, services: &[&str], why: String| match once.get_or_init(|| passes_otherwise(ctx, services)) {
        Some(m) => Unsure(format!("{why}, but {m}")),
        None => Cant(why),
    };
    let right = match root {
        Root::No if a.uid != 0 => Err(Cant(String::new())),
        _ if a.hash.is_empty() => return Err(Unsure("it has an empty password, which some logins take".into())),
        _ if a.uid == 0 => Ok(()),
        Root::Yes | Root::No => Ok(()),
        Root::NoPassword(why) => Err(otherwise(&rules.sudo_otherwise, &["sudo", "doas"], why.into())),
        Root::Perhaps(why) => Err(Unsure(why)),
    };
    if let Err(Cant(_)) = right {
        return right;
    }
    if a.over {
        return Err(Cant("its password expired, and the days in which it could still be changed are over (chage -l)".into()));
    }
    // a password works at the console, whatever sshd says
    if a.has_password() {
        return right;
    }
    let root_may = || match ctx.sshd() {
        Ok(s) if a.uid == 0 && !s.values.get("permitrootlogin").is_some_and(|v| permits(v)) => match super::sshd_matched(ctx).into_iter().find(|m| m.key == "permitrootlogin" && permits(&m.value)) {
            Some(m) => Err(Unsure(format!("sshd lets it in from some places only ({})", m.place))),
            None => Err(Cant("sshd doesn't let it in".into())),
        },
        _ => Ok(()),
    };
    // (what it says of passwords is about this question, which leaves them out, not about sshd)
    let login = root_may().and_then(|()| lets_in_with(ctx, a, false)).map_err(|e| e.map(|w| format!("it has no password that works, and over SSH {}", w.trim_end_matches(", and password logins are off"))));
    match login {
        // (of one that may have no right to it either there is nothing to say)
        Err(Cant(why)) => Err(match otherwise(&rules.login_otherwise, &["login", "sshd"], why) {
            Cant(_) if right.is_err() => Cant(String::new()),
            no => no,
        }),
        Err(e) => Err(e),
        Ok(()) => right,
    }
}

/// Whether anything that decides who gets in or becomes root goes by one of these groups, read roughly:
/// a line of sudoers or doas.conf that has its name, or a rule of sshd's or PAM's about any group.
fn group_decides(ctx: &Ctx, rules: &Rules, groups: &[String]) -> bool {
    let sshd = match ctx.sshd() {
        Ok(s) => s.values.get("allowgroups").is_some_and(|v| !v.is_empty()),
        Err(e) => e != "not installed",
    };
    sshd || groups.iter().any(|g| rules.names(g)) || super::sshd_matched(ctx).iter().any(|m| m.criteria.to_ascii_lowercase().contains("group")) || pam_may_refuse(ctx).is_some()
}

/// Refuse a change after which nobody could become root any more: not root itself, with its password
/// or with a key over SSH, and no account that logs in and may run any command with sudo or doas.
/// Refused only where that is certain, and where somebody can now; a change that takes it from nobody
/// passes in silence. Ok(Some): a warning, where it hangs on something that isn't known here.
pub fn leaves_an_admin(ctx: &Ctx, takes: Takes) -> Result<Option<String>, String> {
    let rules = Rules::read(ctx);
    let (touched, left): (Vec<Account>, Vec<Account>) = logins(ctx).into_iter().partition(|a| match takes {
        Takes::Login(n) | Takes::Password(n) | Takes::Groups(n, _) => n == a.name,
        Takes::Group(g) => a.groups.contains(g),
    });
    let sure = |a: &Account| match rules.root(a) {
        Root::Perhaps(_) => false,
        r => can(ctx, &rules, a, r).is_ok(),
    };
    // the usual cases first: it is no administrator, or not the only one
    if touched.iter().all(|a| a.uid != 0 && matches!(rules.root(a), Root::No)) || left.iter().any(sure) {
        return Ok(None);
    }
    let gone = match takes {
        Takes::Groups(_, g) => g.to_vec(),
        Takes::Group(g) => vec![g.to_string()],
        Takes::Login(_) | Takes::Password(_) => Vec::new(),
    };
    if !gone.is_empty() && !group_decides(ctx, &rules, &gone) {
        return Ok(None);
    }
    // what the files leave open sudo can say, of an account as it is now
    let (from, asked) = (Instant::now(), std::cell::Cell::new(0));
    let now = |a: &Account| {
        let root = rules.root(a);
        let open = a.uid != 0 && matches!(root, Root::Perhaps(_));
        let r = can(ctx, &rules, a, root);
        if !open || !matches!(r, Err(Unsure(_))) || asked.get() >= ASKED || from.elapsed() >= PATIENCE {
            return r;
        }
        asked.set(asked.get() + 1);
        rules.asked(ctx, a).map_or(r, |root| can(ctx, &rules, a, root))
    };
    let ids: HashMap<String, u32> = ctx.file("/etc/group").unwrap_or_default().lines().filter_map(|l| Some((l.split(':').next()?.to_string(), l.split(':').nth(2)?.parse().ok()?))).collect();
    let said = |a: &Account, no: &Not| format!("{}: {}", a.name, no.why());
    // who could for certain, who may have, and why each of the others can't
    let (mut lost, mut doubts, mut unsure, mut cant) = (false, Vec::new(), Vec::new(), Vec::new());
    let mut note = |a: &Account, no: Not| match no {
        Unsure(_) => unsure.push(said(a, &no)),
        Cant(ref w) if !w.is_empty() => cant.push(said(a, &no)),
        Cant(_) => {}
    };
    for mut a in touched {
        match now(&a) {
            Ok(()) => lost = true,
            Err(no @ Unsure(_)) => doubts.push(said(&a, &no)),
            Err(Cant(_)) => {}
        }
        match takes {
            Takes::Login(_) => continue,
            Takes::Password(_) => a.hash.insert(0, '!'),
            // its primary group stays, whatever the list in /etc/group says
            Takes::Groups(..) | Takes::Group(_) => {
                for (g, id) in gone.iter().map(|g| (g, ids.get(g))).filter(|(_, id)| *id != Some(&a.gid)) {
                    a.groups.remove(g);
                    id.map(|id| a.gids.remove(id));
                }
            }
        }
        // (sudo would answer for the groups it is in now)
        let after = if gone.iter().any(|g| rules.names(g)) { can(ctx, &rules, &a, rules.root(&a)) } else { now(&a) };
        match after {
            Ok(()) => return Ok(None),
            Err(no) => note(&a, no),
        }
    }
    if !lost && doubts.is_empty() {
        return Ok(None);
    }
    for a in &left {
        match now(a) {
            Ok(()) => return Ok(None),
            Err(no) => note(a, no),
        }
    }
    let elsewhere = directory::elsewhere(ctx, "passwd");
    if !elsewhere.is_empty() {
        unsure.push(format!("accounts from {}, which aren't looked at here", elsewhere.join(", ")));
    }
    let list = |v: &[String]| {
        let more = v.len().saturating_sub(4);
        crate::util::sanitize(&format!("{}{}", v[..v.len() - more].join("; "), if more > 0 { format!("; and {more} more") } else { String::new() }))
    };
    let why = if cant.is_empty() { String::new() } else { format!(" ({})", list(&cant)) };
    let first = "First give root a password (passwd root), or give another account a password and the right to use sudo";
    if !unsure.is_empty() {
        let others = if cant.is_empty() { String::new() } else { format!(". Nobody else can{why}") };
        return Ok(Some(format!("CHECK FIRST: it isn't certain that anybody could become root here afterwards. Not known here: {}{others}. Log in as whoever is left and try sudo before you go on", list(&unsure))));
    }
    if !lost {
        return Ok(Some(format!("CHECK FIRST: nobody could become root here afterwards{why}. Whether somebody can now isn't known here: {}. {first}", list(&doubts))));
    }
    Err(format!("refusing: nobody could become root here afterwards{why}. {first}"))
}
