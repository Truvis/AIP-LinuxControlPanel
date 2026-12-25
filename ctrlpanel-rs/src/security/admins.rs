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
//! What isn't resolved here and sudo doesn't explain either (an alias, a netgroup, a rule for one host,
//! commands taken away by a pattern, a Match block that restricts the account) counts against it: a fix
//! refused for nothing can be made by hand, a server nobody can get into can't be mended from afar.
//!
//! [`leaves_an_admin`], asked before an account loses something, has two answers for each account, its
//! right to become root and its way in ([`Chance`]), and keeps what isn't known apart from what can't be
//! ([`Not`]):
//!
//! | Account | Counts |
//! |---|---|
//! | that loses something | by its right alone, unless it is shut already for certain ([`shut`]): people come in over another SSH server, with Kerberos, at a console, which nothing here shows |
//! | that is left | by both: with a yes and a yes nothing is said, with something that isn't known the change comes with a warning, with neither anywhere it is refused |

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
#[derive(Clone)]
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
#[derive(Clone, PartialEq)]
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
                // sudo takes %Adm for adm, and Ann for ann (case_insensitive_group and _user), and sudo-rs doesn't
                Some(g) if !self.groups.contains(g) && self.groups.iter().any(|o| o.eq_ignore_ascii_case(g)) => None,
                None if w != self.name && w.eq_ignore_ascii_case(&self.name) => None,
                Some(g) => Some(id(g).map_or_else(|| self.groups.contains(g), |n| n.is_some_and(|n| self.gids.contains(&n)))),
                None if w == "ALL" => Some(true),
                None if w.starts_with('+') || sudoers::is_alias(w) => None,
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

/// How long sudo is asked about accounts, all of them together: a rule for a netgroup or a directory's
/// group may be about any of thousands.
const PATIENCE: Duration = Duration::from_secs(5);

/// A setting of a Defaults line: for whom (None: everybody; a list that names nobody known here where the line is
/// about hosts, commands or targets), and whether it is on, None where it isn't known what this sudo makes of it.
type Setting = (Option<Vec<String>>, Option<bool>);

/// Whether a setting is on for `a`, which is `usually` so: the last line about it decides (sudoers(5), Defaults).
/// None where that hangs on something that isn't known here.
fn decided(settings: &[Setting], a: &Account, usually: bool) -> Option<bool> {
    let mut is = Some(usually);
    for (who, on) in settings {
        match who.as_ref().map_or(Some(true), |w| a.listed(w)) {
            Some(true) => is = *on,
            // it can only change the answer to its own
            None if is != *on => is = None,
            _ => {}
        }
    }
    is
}

/// Whether sudo passes over a file or a folder of its rules: it isn't root's, or others may write to it
/// (sudo_secure_open in lib/util/secure_path.c; sudo-rs has the same rule).
fn passed_over(ctx: &Ctx, path: &str) -> bool {
    // (in a test's tree the files are those of whoever runs it)
    ctx.root.stat(path).is_some_and(|m| m.uid != 0 && m.uid != crate::util::euid() || m.mode & 0o002 != 0 || m.uid == 0 && m.mode & 0o020 != 0 && m.gid != 0)
}

/// The rules as sudo and doas read them.
struct Rules {
    /// Each with the words that say which it is.
    sudo: Vec<(String, RootRule)>,
    /// Every line of sudoers and doas.conf that isn't a comment, in lower case, without its backslashes.
    text: Vec<String>,
    /// Why sudo may have rules that aren't in `sudo`.
    unread: Option<String>,
    /// What Defaults say of asking for a password.
    asks: Vec<Setting>,
    /// The groups that are never asked for one (exempt_group), each line's: None for one that takes it back.
    exempt: Vec<Option<String>>,
    /// Whether that is certain: one line at the most, for everybody, and a sudo that knows the setting.
    exempts: bool,
    /// Whose password sudo asks for isn't the user's but root's: targetpw, rootpw and runaspw, each by itself.
    roots_password: [Vec<Setting>; 3],
    doas: Vec<DoasRule>,
    /// The sudo here is sudo-rs, and it said more than which lines it passes over: which rules it takes is for it to say.
    rs: bool,
    /// For whom it is set whose a command without a (user) is (runas_default), where that isn't for everybody. `sudo -l`
    /// names the one that is set for root, who asks, and not theirs.
    targets: Vec<Vec<String>>,
    root_has_password: bool,
    /// When sudo was first asked about an account ([`PATIENCE`]).
    since: OnceCell<Instant>,
    /// [`passes_otherwise`] of sudo and doas, of the console's login and of sshd, looked up when it is
    /// asked for.
    sudo_otherwise: OnceCell<Option<String>>,
    login_otherwise: OnceCell<Option<String>>,
    sshd_otherwise: OnceCell<Option<String>>,
}

impl Rules {
    fn read(ctx: &Ctx) -> Rules {
        let there = |b: &str| ["/usr/bin/", "/usr/local/bin/", "/bin/", "/run/wrappers/bin/"].iter().any(|d| ctx.exists(&format!("{d}{b}")));
        // a removed package leaves its sudoers behind (Debian: apt remove)
        let sudo_here = there("sudo");
        let main = sudoers::main_file(ctx);
        let over = std::cell::RefCell::new(Vec::new());
        let is_over = |p: &str| passed_over(ctx, p) && {
            over.borrow_mut().push(p.to_string());
            true
        };
        // sudo-rs looks at the folder of any file, and sudo at that of an @includedir. (What a file includes that is
        // passed over is never come to; without the first one sudo runs nothing)
        let version = std::cell::LazyCell::new(|| ctx.cmd(&["sudo", "-V"]).out);
        let folder = |p: &str| p.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d }).to_string();
        let file = |p: &str| if is_over(p) || p != main && passed_over(ctx, &folder(p)) && !version.contains("Sudo version") && is_over(&folder(p)) { None } else { ctx.file(p) };
        let mut read = if sudo_here { Sudoers::read(&[main], &file, &|d| if is_over(d) { Vec::new() } else { ctx.list(d) }).unwrap_or_default() } else { Sudoers::default() };
        // What a sudo reads that isn't the usual one is its own affair. sudo-rs knows no checksums, neither
        // authenticate, exempt_group, runaspw nor runas_default, and passes over a line of Defaults with anything it
        // doesn't know; but it says which: `/etc/sudoers.d/x:1:15: unknown setting: 'authenticate'`. Without these it
        // reads the others as sudo does. Where it says anything else, or nothing at all, of its settings only one that
        // stands alone is certain
        let complaints = (sudo_here && version.contains("sudo-rs")).then(|| {
            let o = ctx.cmd(&["sudo", "-l", "-U", "root"]);
            let mut lines = Vec::new();
            for l in o.err.lines().chain(o.out.lines()) {
                let Some((at, says)) = l.split_once(": ") else { continue };
                let mut at = at.rsplitn(3, ':');
                let (Some(Ok(_)), Some(Ok(no)), Some(file)) = (at.next().map(str::parse::<usize>), at.next().map(str::parse::<usize>), at.next()) else { continue };
                if says.starts_with("unknown setting") || says.starts_with("digest specifications") {
                    lines.push((file.to_string(), no));
                } else if read.unread.is_empty() && over.borrow().is_empty() || !says.contains(" cannot be ") && !says.starts_with("cannot open") {
                    return None;
                }
            }
            o.ok().then_some(lines)
        });
        let told = matches!(complaints, Some(Some(_)));
        // (a file that is included twice is there twice, and complained of twice)
        let starts: Vec<(String, usize)> = read.lines.iter().map(|l| (l.file.clone(), l.no)).collect();
        for (file, no) in complaints.clone().flatten().unwrap_or_default() {
            // (in the middle of one that goes on over several lines)
            if let Some(at) = starts.iter().filter(|(f, n)| *f == file && *n <= no).map(|(_, n)| *n).max() {
                read.lines.retain(|l| l.file != file || l.no != at);
            }
        }
        const OWN: [&str; 6] = ["authenticate", "exempt_group", "rootpw", "targetpw", "runaspw", "runas_default"];
        let own = |o: &String| OWN.contains(&o.trim_start_matches('!').split('=').next().unwrap_or(""));
        let knows = told || !read.lines.iter().any(|l| l.has_digest() || l.defaults().is_some_and(|(_, o)| o.iter().any(own))) || version.contains("Sudo version");
        let certain = |o: &[String]| knows || o.len() == 1 && matches!(o[0].trim_start_matches('!'), "rootpw" | "targetpw");
        let digest = read.lines.iter().find(|l| !knows && l.has_digest()).map(sudoers::Line::place);
        read.lines.retain(|l| knows || !l.has_digest());
        let aliases = read.aliases();
        let host = ctx.file("/proc/sys/kernel/hostname").unwrap_or_default().trim().split('.').next().unwrap_or("").to_ascii_lowercase();
        // whether a line of Defaults for some is about anything else than any command as root on this host
        let elsewhere = |kind: char, names: &[String]| !names.is_empty() && names.iter().all(|n| match kind {
            '!' => aliases.plain.contains(n) || sudoers::is_plain(n),
            '>' => n != "root" && n.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)),
            '@' => !host.is_empty() && n.contains(|c: char| c.is_ascii_lowercase()) && n.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c)) && n.split('.').next().is_some_and(|n| !n.eq_ignore_ascii_case(&host)),
            _ => false,
        });
        let options = read.options();
        // the settings with this name, by line: those for commands come last, wherever they stand (sudoers(5)), and
        // one for single programs says nothing about the others
        let settings = |on: &str| -> Vec<Setting> {
            let (mut first, mut last) = (Vec::new(), Vec::new());
            for (l, o) in read.lines.iter().filter_map(|l| Some((l, l.defaults()?.1))) {
                let Some(is) = o.iter().rev().find(|o| o.trim_start_matches('!') == on).map(|o| !o.starts_with('!')) else { continue };
                // (that it asks is what it does without such a line, too)
                let is = (certain(&o) || is && on == "authenticate").then_some(is);
                match l.defaults_for() {
                    None => first.push((None, is)),
                    Some((':', who)) => first.push((Some(who), is)),
                    Some((kind, names)) if elsewhere(kind, &names) => {}
                    Some((kind, _)) => if kind == '!' { &mut last } else { &mut first }.push((Some(vec!["+".into()]), is)),
                }
            }
            first.extend(last);
            first
        };
        let asks = settings("authenticate");
        let exempt: Vec<Option<String>> = read.lines.iter().filter_map(sudoers::Line::defaults).flat_map(|(_, o)| o).filter(|o| o.trim_start_matches('!').starts_with("exempt_group")).map(|o| sudoers::exempts(&o).map(str::to_string)).collect();
        let exempts = knows && exempt.len() == 1 && options.iter().any(|o| sudoers::exempts(o).is_some());
        // another default target than root: a rule without one of its own isn't about root. For some only, nobody knows
        // (sudo-rs doesn't know it)
        let sets = |l: &&sudoers::Line| l.defaults().is_some_and(|(_, o)| o.iter().any(|o| o.trim_start_matches('!').starts_with("runas_default")));
        let is_rs = version.contains("sudo-rs");
        let targets: Vec<Vec<String>> = read.lines.iter().filter(|_| !is_rs).filter(sets).filter_map(|l| match l.defaults_for() {
            None => (!knows).then(|| vec!["+".into()]),
            Some((k, n)) if elsewhere(k, &n) => None,
            Some((k, n)) => Some(if k == ':' { n } else { vec!["+".into()] }),
        }).collect();
        let to_root = targets.is_empty().then(|| is_rs || options.iter().rev().find_map(|o| o.strip_prefix("runas_default=")).is_none_or(|u| u.trim_matches('"') == "root"));
        let sudo = read.lines.iter().filter_map(|l| Some((format!("at {}", l.place()), l.root_rule_with(to_root, &aliases)?))).map(|(place, mut rule)| {
            // (an included file isn't there: what this sudo makes of the others is for it to say. 1.9.5 reads no further
            // in that file, or runs nothing at all)
            if !is_rs && read.torn {
                rule.gives.iter_mut().for_each(|(g, _)| *g = match *g {
                    Gives::All => Gives::Perhaps,
                    Gives::Nothing => Gives::Rest,
                    g => g,
                });
            }
            (place, rule)
        }).collect();
        let doas = if there("doas") { ctx.file("/etc/doas.conf").unwrap_or_default() } else { String::new() };
        let text = read.lines.iter().map(|l| l.text.as_str()).chain(doas.lines()).map(|l| l.replace('\\', "").to_ascii_lowercase()).collect();
        let from = if sudo_here { directory::elsewhere(ctx, "sudoers") } else { Vec::new() };
        let rs = sudo_here && !told && !read.lines.is_empty() && version.contains("sudo-rs");
        // (that sudo passes over its first file is certain: there are no rules then)
        let (none, over) = (read.files.is_empty(), over.into_inner());
        let unread = match (from.is_empty(), read.unread.first().filter(|_| !none)) {
            (false, _) => Some(format!("sudo has rules from {} as well", from.join(", "))),
            (_, Some(f)) if over.contains(f) || over.contains(&folder(f)) => Some(format!("sudo passes over {f}, as that or its folder isn't root's, or others may write to it")),
            (_, Some(f)) => Some(format!("{f}, which sudoers includes, can't be read")),
            _ if !over.is_empty() && !none => Some(format!("sudo passes over {}, as it isn't root's or others may write to it", over[0])),
            _ => digest.filter(|_| !version.contains("sudo-rs")).map(|l| format!("whether the sudo here takes the checksum at {l} isn't known")),
        };
        let shadow = ctx.file("/etc/shadow").unwrap_or_default();
        let root_has_password = shadow.lines().find_map(|l| l.strip_prefix("root:")).is_some_and(|r| crate::sys::users::password_state(r.split(':').next().unwrap_or("")) == "set");
        let roots_password = ["targetpw", "rootpw", "runaspw"].map(settings);
        Rules { sudo, text, unread, asks, exempt, exempts, roots_password, doas: doas_rules(&doas), rs, targets, root_has_password, since: OnceCell::new(), sudo_otherwise: OnceCell::new(), login_otherwise: OnceCell::new(), sshd_otherwise: OnceCell::new() }
    }

    /// Whether sudo asks `a` for a password: its rule's `tag` says so, and without one Defaults do. The members of
    /// exempt_group are asked in no case. None where that isn't known here.
    fn asks(&self, a: &Account, tag: Option<bool>) -> Option<bool> {
        // (its name may be written in other letters or be a number, which sudo looks up)
        let group = |g: &String| a.groups.iter().any(|o| o.eq_ignore_ascii_case(g)) || g.starts_with(['#', '%']);
        let asks = tag.or_else(|| decided(&self.asks, a, true));
        if asks == Some(false) || !self.exempt.iter().flatten().any(group) {
            return asks;
        }
        (self.exempts && self.exempt.iter().flatten().any(|g| a.groups.contains(g))).then_some(false)
    }

    /// Whether a rule of sudo's that may be about `a` may ask it for a password.
    fn may_ask(&self, a: &Account) -> bool {
        self.sudo.iter().filter(|(_, r)| a.listed(&r.who) != Some(false)).flat_map(|(_, r)| &r.gives).any(|(gives, tag)| !matches!(gives, Gives::Nothing | Gives::Rest) && self.asks(a, *tag) != Some(false))
    }

    /// Whether the password sudo asks `a` for is root's.
    fn asks_for_roots(&self, a: &Account) -> Option<bool> {
        let each = self.roots_password.each_ref().map(|s| decided(s, a, false));
        if each.contains(&Some(true)) { Some(true) } else if each.contains(&None) { None } else { Some(false) }
    }

    /// Whether `a` becomes root.
    fn root(&self, a: &Account) -> Root {
        match self.by(&self.sudo, a) {
            Root::No if self.unread.is_some() => Root::Perhaps(self.unread.clone().unwrap_or_default()),
            // (sudo-rs leaves out lines that sudo takes)
            Root::Yes | Root::NoPassword(_) if self.rs => Root::Perhaps("whether sudo-rs takes the rules about it isn't known here".into()),
            r => r,
        }
    }

    /// The same as sudo itself says (`sudo -l -U`), for what the files leave open: it knows every alias,
    /// this host's names, netgroups and a directory's rules, of the account as it is now. None: it
    /// didn't say, or there is no time left to ask.
    fn asked(&self, ctx: &Ctx, a: &Account) -> Option<Root> {
        if self.targets.iter().any(|t| a.listed(t) != Some(false)) {
            return None;
        }
        let left = PATIENCE.checked_sub(self.since.get_or_init(Instant::now).elapsed())?;
        let o = ctx.cmd_within(&["sudo", "-l", "-U", &a.name], Some(left));
        if o.out.contains("is not allowed to run sudo on") {
            return Some(self.by(&[], a));
        }
        // each rule on a line of its own: `    (ALL : ALL) NOPASSWD: ALL`. (sudo-rs has no backslash before a colon)
        let printed = sudoers::Aliases { printed: true, ..Default::default() };
        let rules = o.out.lines().skip_while(|l| !l.contains(" may run the following commands on ")).skip(1).map(str::trim).filter(|l| l.starts_with('('));
        let rules: Vec<_> = rules.filter_map(|l| Some((format!("\"{l}\""), sudoers::Line { file: String::new(), no: 0, text: format!("ALL ALL={l}") }.root_rule_with(Some(true), &printed)?))).collect();
        (!rules.is_empty() || o.out.contains(" may run the following commands on ")).then(|| self.by(&rules, a))
    }

    /// The right of `a` to become root. `ask` sudo where its files leave that open.
    fn right(&self, ctx: &Ctx, a: &Account, ask: bool) -> Result<(), Not> {
        let root = match self.root(a) {
            Root::Perhaps(why) => if ask { self.asked(ctx, a) } else { None }.unwrap_or(Root::Perhaps(why)),
            r => r,
        };
        match root {
            _ if a.uid == 0 => Ok(()),
            Root::Yes => Ok(()),
            Root::No => Err(Cant(String::new())),
            Root::Perhaps(why) => Err(Unsure(why)),
            Root::NoPassword(_) if a.hash.is_empty() => Err(Unsure(EMPTY.into())),
            Root::NoPassword(why) => Err(unless(self.sudo_otherwise.get_or_init(|| passes_otherwise(ctx, &["sudo", "doas"])), why.into())),
        }
    }

    /// Whether a rule names the group: any line with its name as a word of its own counts (adm isn't in
    /// %admin), and any that has a group by its number.
    fn names(&self, group: &str) -> bool {
        let part = |c: char| !c.is_whitespace() && !"%,=:!\"()".contains(c);
        let group = group.to_ascii_lowercase();
        let word = |l: &str| l.match_indices(&group).any(|(i, _)| !l[..i].ends_with(part) && !l[i + group.len()..].starts_with(part));
        self.unread.is_some() || self.text.iter().any(|l| word(l) || l.contains("%#"))
    }

    /// Whether `a` becomes root by these rules of sudo's and by doas's; in both the last one about it
    /// decides.
    fn by(&self, sudo: &[(String, RootRule)], a: &Account) -> Root {
        // what may come of sudo's rules: nothing, or root, and whether it asks for a password then (None: that
        // isn't known). One that is certain to be about every command decides over those before it, and one that isn't resolved
        // leaves what they give possible
        let (mut may, mut open): (Vec<Option<Option<bool>>>, _) = (vec![None], "");
        for (place, r) in sudo {
            let named = a.listed(&r.who);
            for &(gives, tag) in r.gives.iter().filter(|_| named != Some(false)) {
                let is = (!matches!(gives, Gives::Nothing | Gives::Rest)).then(|| self.asks(a, tag));
                match gives {
                    Gives::All | Gives::Nothing if named == Some(true) => may = vec![is],
                    // any other command stays free
                    Gives::Few if may.contains(&Some(Some(false))) => {}
                    _ if may.contains(&is) => {}
                    _ => {
                        may.push(is);
                        open = place;
                    }
                }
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
        let doas = doas.filter(|r| r.permit);
        let roots = self.asks_for_roots(a);
        let there = match roots {
            Some(true) => self.root_has_password,
            Some(false) => a.has_password(),
            None => self.root_has_password && a.has_password(),
        };
        let each: Vec<Root> = may.into_iter().map(|asks| match asks {
            None => Root::No,
            Some(Some(false)) => Root::Yes,
            Some(_) if there => Root::Yes,
            Some(None) => Root::Perhaps(format!("{}, and whether sudo asks it for one isn't known here (Defaults for some users, hosts or commands, exempt_group, or a sudo that doesn't know such a setting)", if roots == Some(false) { "it has no password that works" } else { "root has no password that works" })),
            Some(Some(true)) => match roots {
                None => Root::Perhaps("whether sudo asks it for its own password or for root's isn't known here (rootpw, targetpw or runaspw for some)".into()),
                Some(true) => Root::NoPassword("sudo asks for root's password, and there is none that works"),
                Some(false) => Root::NoPassword("sudo asks for a password, and it has none that works"),
            },
        }).collect();
        if each.iter().all(|r| matches!(r, Root::Yes)) || doas.is_some_and(|d| d.nopass || a.has_password()) {
            return Root::Yes;
        }
        if each.len() > 1 {
            return Root::Perhaps(format!("whether the sudo rule {open} lets it isn't known here"));
        }
        let doas = doas.map(|_| Root::NoPassword("doas asks for a password, and it has none that works"));
        each.into_iter().chain(doas).find(|r| !matches!(r, Root::No)).unwrap_or(Root::No)
    }
}

/// Why sshd refuses an account that its settings name.
const DENIED: &str = "DenyUsers or DenyGroups keeps it out";
/// Why an account that has an empty password isn't told for certain.
const EMPTY: &str = "it has an empty password, which some logins take";

/// What can't be, unless a module of PAM's takes something else: `otherwise` ([`passes_otherwise`]) says so.
fn unless(otherwise: &Option<String>, why: String) -> Not {
    match otherwise {
        Some(m) => Unsure(format!("{why}, but {m}")),
        None => Cant(why),
    }
}

/// What may let somebody without a password in /etc/shadow through one of the programs `services` all
/// the same: a stack that asks for none, or a module that takes something else (an SSH agent's key, a
/// token, a password kept elsewhere) and whose yes is enough. A second factor, asked for besides the
/// password, lets nobody in.
fn passes_otherwise(ctx: &Ctx, services: &[&str]) -> Option<String> {
    services.iter().find_map(|s| match pamstack::judge(ctx, s)? {
        pamstack::Verdict::Refuses => {
            let other = |m: &String| !AUTH_USUAL.contains(&m.as_str()) && (m != "pam_sss.so" || directory::sssd_answers(ctx));
            let enough = |m: &String| pamstack::judge_with(ctx, s, &|x| x == m) != Some(pamstack::Verdict::Refuses);
            let mut modules = pamstack::rules_of(ctx, s, "auth").into_iter().map(|(_, module, _)| module.rsplit('/').next().unwrap_or_default().to_string());
            modules.find(|m| other(m) && enough(m)).map(|m| format!("{m} in /etc/pam.d/{s} may take something else"))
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
    // cloud-init's own on root's key: it says which account to take, and ends
    if options.iter().any(|(k, v)| k == "command" && v.starts_with("echo ") && v.contains("Please login as the user")) {
        return Some(Cant("only says which other account to take (command)".into()));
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

/// Whether a list of sshd's (DenyUsers, AllowUsers; several lines of one keyword are joined with commas)
/// names the account. Some(false): as USER@HOST, so from some places only (unless HOST is *).
fn names_user(list: &str, a: &Account) -> Option<bool> {
    list.split([',', ' ']).filter(|p| glob_match(p.split('@').next().unwrap_or(p), &a.name)).map(|p| !p.contains('@') || p.ends_with("@*")).max()
}

/// The same of a list of groups.
fn names_group(list: &str, a: &Account) -> bool {
    list.split([',', ' ']).any(|p| a.groups.iter().any(|g| glob_match(p, g)))
}

/// A value of sshd's that sets nothing.
fn unset(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "" | "none" | "any")
}

/// Whether a value of PermitRootLogin lets root in with a key, whatever else it allows.
fn permits(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "yes" | "prohibit-password" | "without-password")
}

/// The settings in the Match blocks that can be about the account.
fn blocks(ctx: &Ctx, a: &Account) -> Vec<Matched> {
    super::sshd_matched(ctx).into_iter().filter(|m| about(m, a)).collect()
}

/// Why sshd's settings keep the account out, whatever key or password it has. A Match block changes that
/// only with a line about the same keyword that would let the account in.
fn refused(ctx: &Ctx, a: &Account, blocks: &[Matched]) -> Option<Not> {
    let s = ctx.sshd().as_ref().ok()?;
    type Lets<'a> = &'a dyn Fn(&str) -> bool;
    let allow = "AllowUsers or AllowGroups doesn't let it in";
    let rules: [(&str, &str, Lets); 5] = [
        ("permitrootlogin", "sshd doesn't let it in (PermitRootLogin)", &|v| a.uid != 0 || v.is_empty() || permits(v)),
        ("denyusers", DENIED, &|v| names_user(v, a) != Some(true)),
        ("denygroups", DENIED, &|v| !names_group(v, a)),
        ("allowusers", allow, &|v| unset(v) || names_user(v, a).is_some()),
        ("allowgroups", allow, &|v| unset(v) || names_group(v, a)),
    ];
    let closed = rules.into_iter().filter(|(k, _, lets)| !lets(s.values.get(*k).map_or("", String::as_str)));
    closed.map(|(k, why, lets)| but_for(why.into(), blocks.iter().find(|m| m.key == k && lets(&m.value)))).min_by_key(Not::maybe)
}

/// What a setting in a Match block says, for the reason why something isn't certain.
fn says(m: &Matched) -> String {
    format!("{}: a Match block sets {} {} for some connections", m.place, if m.key == "permitrootlogin" { "PermitRootLogin" } else { &m.key }, m.value)
}

/// What can't be, unless a setting in a Match block gives it to some connections.
fn but_for(why: String, block: Option<&Matched>) -> Not {
    match block {
        Some(m) => Unsure(format!("{why}; {}", says(m))),
        None => Cant(why),
    }
}

/// Why the account's shell keeps it out, if it does: sshd looks at it (allowed_user in auth.c), and any
/// other login ends where it can't be run.
fn no_shell(ctx: &Ctx, a: &Account) -> Option<String> {
    let shell = if a.shell.is_empty() { "/bin/sh" } else { a.shell.as_str() };
    let there = ctx.root.stat(shell).is_some_and(|m| !m.is_dir && m.mode & 0o111 != 0);
    (!there).then(|| format!("its shell {shell} isn't there or can't be run, and sshd refuses such an account"))
}

/// Whether sshd's settings can't be told (`why`) because there is no OpenSSH here: a removed package leaves
/// its configuration behind.
fn no_server(ctx: &Ctx, why: &str) -> bool {
    why == "not installed" || !ctx.have("sshd")
}

/// Whether the SSH server lets the account in with a key of its own or its password, wherever it
/// comes from. Err: what isn't certain about it, and before that what keeps it out for certain.
fn lets_in(ctx: &Ctx, rules: &Rules, a: &Account) -> Result<(), Not> {
    lets_in_with(ctx, rules, a, true)
}

/// The same; without `passwords`, only with a key.
fn lets_in_with(ctx: &Ctx, rules: &Rules, a: &Account, passwords: bool) -> Result<(), Not> {
    let s = ctx.sshd().as_ref().map_err(|e| if no_server(ctx, e) && ctx.exists(&format!("{}/.ssh/authorized_keys", a.home)) { Unsure("OpenSSH isn't here, and whether another server takes its key isn't known".into()) } else if no_server(ctx, e) { Cant("there is no SSH server".into()) } else { Unsure(format!("the SSH server's settings can't be read ({e})")) })?;
    let get = |k: &str| s.values.get(k).map_or("", String::as_str);
    let off = |k: &str| get(k).eq_ignore_ascii_case("no");
    let blocks = blocks(ctx, a);
    let mut unsure = match refused(ctx, a, &blocks) {
        Some(no @ Cant(_)) => return Err(no),
        no => no.map(|no| no.why().to_string()),
    };
    let mut by_password = passwords && get("passwordauthentication").eq_ignore_ascii_case("yes");
    for m in &blocks {
        match m.key.as_str() {
            "passwordauthentication" => by_password &= !m.value.eq_ignore_ascii_case("no"),
            "permitrootlogin" if a.uid != 0 || permits(&m.value) => {}
            "permitrootlogin" | "allowusers" | "allowgroups" | "denyusers" | "denygroups" | "authenticationmethods" | "authorizedkeysfile" | "forcecommand" | "chrootdirectory" | "permittty" => {
                unsure.get_or_insert_with(|| says(m));
            }
            _ => {}
        }
    }
    // without PAM sshd refuses an account whose password is locked (auth.c)
    if off("usepam") && a.hash.starts_with('!') {
        return Err(Cant("its password is locked, and without PAM sshd refuses such an account".into()));
    }
    if let Some(why) = &a.aged {
        return Err(if off("usepam") { Unsure(why.clone()) } else { Cant(why.clone()) });
    }
    if let Some(why) = no_shell(ctx, a) {
        return Err(Cant(why));
    }
    let lax = off("strictmodes");
    let key = has_key(ctx, a, &get, lax).map_err(|e| match e {
        // no other setting of a block's can give it one, nor can a file that has none
        Cant(why) => but_for(why, blocks.iter().find(|m| match m.key.as_str() {
            "authorizedkeysfile" => !matches!(has_key(ctx, a, &|k| if k == m.key { &m.value } else { get(k) }, lax), Err(Cant(_))),
            "authorizedkeyscommand" | "trustedusercakeys" => !unset(&m.value),
            _ => false,
        })),
        e => e,
    });
    // a block that says otherwise of keys altogether
    let turned = blocks.iter().find(|m| m.key == "pubkeyauthentication" && m.value.eq_ignore_ascii_case("no") != off("pubkeyauthentication")).map(says);
    let key = match turned {
        Some(b) => key.and(Err(Unsure(b))),
        None if off("pubkeyauthentication") => Err(Cant("key logins are off (PubkeyAuthentication)".into())),
        None => key,
    };
    let password = by_password && a.has_password();
    let locked = if by_password { "it has no password that works" } else { "password logins are off" };
    // what PAM may take for a password it hasn't, where sshd asks PAM for one (of root only with yes)
    let sets = |k: &str| blocks.iter().any(|m| m.key == k && m.value.eq_ignore_ascii_case("yes"));
    let never = |k: &str| off(k) && !sets(k);
    let asks = !off("usepam") && !(never("passwordauthentication") && never("kbdinteractiveauthentication")) && (a.uid != 0 || get("permitrootlogin").eq_ignore_ascii_case("yes") || sets("permitrootlogin"));
    let otherwise = || if asks { rules.sshd_otherwise.get_or_init(|| passes_otherwise(ctx, &["sshd"])) } else { &None };
    if unset(get("authenticationmethods")) {
        if !password {
            key.map_err(|e| match e.map(|w| format!("{w}, and {locked}")) {
                Cant(why) => unless(otherwise(), why),
                e => e,
            })?;
        }
    } else {
        // each list of methods is one way in; every method of it is asked for
        let ways = get("authenticationmethods").split_whitespace().map(|l| {
            let no = l.split(',').filter_map(|m| match m {
                "publickey" => key.clone().err(),
                "password" => (!password).then(|| unless(otherwise(), locked.into())),
                _ if m.starts_with("keyboard-interactive") && !a.has_password() && otherwise().is_none() => Some(Cant(format!("sshd asks it for {m} as well (AuthenticationMethods {l}), and it has no password that works"))),
                // a code or a password may be asked for with keyboard-interactive, and PAM's modules say which
                _ => Some(Unsure(format!("sshd asks it for {m} as well (AuthenticationMethods {l}), and whether it can answer that, with a code from an app for one, isn't known here"))),
            });
            no.min_by_key(Not::maybe)
        });
        // the first list that lets it in, or that may
        if let Some(no) = ways.min_by_key(|no| match no { None => 0, Some(Unsure(_)) => 1, Some(Cant(_)) => 2 }).flatten() {
            // (a block with other methods helps one that has a key)
            return Err(match no {
                Cant(why) if !matches!(key, Err(Cant(_))) => but_for(why, blocks.iter().find(|m| m.key == "authenticationmethods")),
                no => no,
            });
        }
    }
    // it gets in, but for what isn't certain
    let place = |k: &str| names_user(get(k), a) == Some(false);
    if place("denyusers") || place("allowusers") {
        unsure.get_or_insert("DenyUsers or AllowUsers lets it in from some places only".into());
    }
    if !unset(get("forcecommand")) {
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
    if rank(new) == 2 && logins(ctx).iter().any(|a| a.uid == 0 && lets_in_with(ctx, &Rules::read(ctx), a, false).is_ok()) {
        return Ok(());
    }
    guard(ctx)
}

/// Refuse to take passwords away from SSH unless somebody is certain to get in with a key and to be
/// root then: root itself where it may log in, or an account that sudo or doas lets become root.
pub(super) fn keys_guard(ctx: &Ctx) -> Result<(), String> {
    let rules = Rules::read(ctx);
    let root_may = ctx.sshd().as_ref().is_ok_and(|s| s.values.get("permitrootlogin").is_some_and(|v| permits(v)));
    let mut why = Vec::new();
    for a in logins(ctx) {
        let root = if a.uid != 0 { rules.root(&a) } else if root_may { Root::Yes } else { Root::No };
        match root {
            Root::Perhaps(_) if lets_in_with(ctx, &rules, &a, false).is_ok() && matches!(rules.asked(ctx, &a), Some(Root::Yes)) => return Ok(()),
            Root::Perhaps(w) if rules.rs => why.push(format!("{}: {w}", a.name)),
            Root::No | Root::Perhaps(_) => {}
            // a key lets it in, and then it can't become root: a robot's account in the group sudo
            Root::NoPassword(w) => why.push(format!("{}: {w}", a.name)),
            Root::Yes => match lets_in_with(ctx, &rules, &a, false) {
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
            Root::Perhaps(_) if lets_in(ctx, &rules, &a).is_ok() && matches!(rules.asked(ctx, &a), Some(Root::Yes)) => return Ok(()),
            Root::Perhaps(w) if rules.rs => why.push(format!("{}: {w}", a.name)),
            Root::No | Root::Perhaps(_) => {}
            Root::NoPassword(w) => why.push(format!("{}: {w}", a.name)),
            Root::Yes => match lets_in(ctx, &rules, &a) {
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
    /// The groups of this account that aren't among these, which it is in afterwards.
    Groups(&'a str, &'a [String]),
    /// This group from everybody in it.
    Group(&'a str),
}

/// The two answers that say whether an account can become root.
#[derive(Clone, PartialEq)]
struct Chance {
    /// Its right to: Cant("") where no rule is about it.
    right: Result<(), Not>,
    /// Its way in: with a password at the console, or with a key over SSH.
    way: Result<(), Not>,
}

impl Chance {
    /// The two of an account with this `right`: one that has none needs no way in.
    fn of(ctx: &Ctx, rules: &Rules, a: &Account, right: Result<(), Not>) -> Chance {
        let way = if matches!(right, Err(Cant(_))) { Err(Cant(String::new())) } else { way_in(ctx, rules, a) };
        Chance { right, way }
    }

    /// Whether it can: it needs both.
    fn both(self) -> Result<(), Not> {
        match (self.right, self.way) {
            (Err(no @ Cant(_)), _) => Err(no),
            // (of one that may have no right to it either there is nothing to say)
            (Err(_), Err(Cant(_))) => Err(Cant(String::new())),
            (right, way) => way.and(right),
        }
    }

    fn unsure(&self) -> bool {
        [&self.right, &self.way].into_iter().any(|r| r.as_ref().is_err_and(Not::maybe))
    }
}

/// Whether the account is shut for certain, whichever way somebody would come in: its password expired and
/// the days in which it could be changed are over, its shell isn't there, or DenyUsers names it and it has
/// no password for the console. (One that expired isn't among the [`logins`].) That it has no key, that
/// AllowUsers names others or that there is no OpenSSH is no sign of it.
fn shut(ctx: &Ctx, rules: &Rules, a: &Account) -> bool {
    a.over || no_shell(ctx, a).is_some() || matches!(way_in(ctx, rules, a), Err(Cant(why)) if why.ends_with(DENIED))
}

/// The way in of the account.
fn way_in(ctx: &Ctx, rules: &Rules, a: &Account) -> Result<(), Not> {
    if a.over {
        return Err(Cant("its password expired, and the days in which it could still be changed are over (chage -l)".into()));
    }
    if let Some(why) = no_shell(ctx, a) {
        return Err(Cant(why));
    }
    if a.hash.is_empty() {
        return Err(Unsure(EMPTY.into()));
    }
    // a password works at the console, whatever sshd says
    if a.has_password() {
        return Ok(());
    }
    let another = |w: &str| {
        if sshkeys::keys(&ctx.file(&format!("{}/.ssh/authorized_keys", a.home)).unwrap_or_default()).is_empty() {
            return None;
        }
        // (one that systemd starts for each connection isn't running now)
        let waits = |s: &str| ctx.cmd(&["systemctl", "is-active", &format!("{s}.socket")]).out.trim() == "active";
        let server = ["dropbear", "tinysshd"].into_iter().find(|s| crate::sys::logging::running(ctx, &[s]) || waits(s))?;
        Some(format!("{w}, but another SSH server runs here ({server}), and whether that takes its key isn't known"))
    };
    lets_in_with(ctx, rules, a, false).map_err(|e| match e {
        Cant(w) => another(&w).map_or(Cant(w), Unsure),
        e => e,
    }).map_err(|e| {
        // (what it says of passwords is about this question, which leaves them out, not about sshd)
        match e.map(|w| format!("it has no password that works, and over SSH {}", w.replacen(", and password logins are off", "", 1))) {
            Cant(why) => unless(rules.login_otherwise.get_or_init(|| passes_otherwise(ctx, &["login"])), why),
            e => e,
        }
    })
}

/// Refuse a change after which nobody could become root any more: not root itself, with its password
/// or with a key over SSH, and no account that logs in and may run any command with sudo or doas.
/// Refused only where nobody can be left, and where the account that loses something has the right to
/// become root now; a change that takes it from nobody passes in silence. Ok(Some): a warning, where it
/// hangs on something that isn't known here.
pub fn leaves_an_admin(ctx: &Ctx, takes: Takes) -> Result<Option<String>, String> {
    let rules = Rules::read(ctx);
    let (touched, mut left): (Vec<Account>, Vec<Account>) = logins(ctx).into_iter().partition(|a| match takes {
        Takes::Login(n) | Takes::Password(n) | Takes::Groups(n, _) => n == a.name,
        Takes::Group(g) => a.groups.contains(g),
    });
    let sure = |a: &Account| way_in(ctx, &rules, a).is_ok() && rules.right(ctx, a, rules.rs).is_ok();
    // the usual cases first: it is no administrator, or not the only one
    if touched.iter().all(|a| a.uid != 0 && matches!(rules.root(a), Root::No)) || left.iter().any(sure) {
        return Ok(None);
    }
    let ids: HashMap<String, u32> = ctx.file("/etc/group").unwrap_or_default().lines().filter_map(|l| Some((l.split(':').next()?.to_string(), l.split(':').nth(2)?.parse().ok()?))).collect();
    // PAM's rules may go by any group, and so may settings of sshd's that can't be read
    let hidden = pam_may_refuse(ctx).is_some() || ctx.sshd().as_ref().is_err_and(|e| !no_server(ctx, e));
    let said = |a: &Account, no: &Not| format!("{}: {}", a.name, no.why());
    // whether one had it for certain, who may have had it, who may be left, and why each of the others isn't
    let (mut lost, mut doubts, mut unsure, mut cant) = (false, Vec::new(), Vec::new(), Vec::new());
    let mut note = |a: &Account, no: Not| match no {
        Unsure(_) => unsure.push(said(a, &no)),
        Cant(ref w) if !w.is_empty() => cant.push(said(a, &no)),
        Cant(_) => {}
    };
    for a in touched {
        let after = match takes {
            Takes::Login(_) => None,
            Takes::Password(_) => Some(Account { hash: format!("!{}", a.hash), ..a.clone() }),
            Takes::Groups(..) | Takes::Group(_) => {
                let mut b = a.clone();
                // its primary group stays, whatever the list in /etc/group says
                b.groups.retain(|g| ids.get(g) == Some(&a.gid) || matches!(takes, Takes::Group(x) if *g != x));
                if let Takes::Groups(_, want) = takes {
                    b.groups.extend(want.iter().cloned());
                }
                b.gids = b.groups.iter().filter_map(|g| ids.get(g).copied()).chain([a.gid]).collect();
                Some(b)
            }
        };
        let other: Vec<&String> = after.iter().flat_map(|b| a.groups.symmetric_difference(&b.groups)).collect();
        let named = other.iter().any(|g| rules.names(g));
        let files = |a: &Account| Chance::of(ctx, &rules, a, rules.right(ctx, a, false));
        let had = files(&a);
        // it has what it had, and is one of those who are left; unless something that isn't resolved goes by
        // its groups, or by the password it loses
        let by_password = matches!(takes, Takes::Password(_)) && a.has_password() && rules.may_ask(&a);
        if after.as_ref().is_some_and(|b| files(b) == had) && !(had.unsure() && (by_password || !other.is_empty() && (named || hidden))) {
            left.push(a);
            continue;
        }
        match rules.right(ctx, &a, true) {
            _ if shut(ctx, &rules, &a) => {}
            Ok(()) => lost = true,
            Err(no @ Unsure(_)) => doubts.push(said(&a, &no)),
            Err(Cant(_)) => {}
        }
        // (of its groups sudo would answer for those it is in now)
        match after.map(|b| Chance::of(ctx, &rules, &b, rules.right(ctx, &b, !named)).both()) {
            Some(Ok(())) => return Ok(None),
            Some(Err(no)) => note(&a, no),
            None => {}
        }
    }
    if !lost && doubts.is_empty() {
        return Ok(None);
    }
    for a in &left {
        let mut c = Chance::of(ctx, &rules, a, rules.right(ctx, a, false));
        // what the files leave open of its right sudo can say; one that surely doesn't get in needn't be
        // asked about
        if !matches!(c.way, Err(Cant(_))) {
            c.right = rules.right(ctx, a, true);
        }
        match c.both() {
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
