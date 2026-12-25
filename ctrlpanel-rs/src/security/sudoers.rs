// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The one reader of sudoers behind every sudo check: what sudo itself would read, as whole
//! lines with the file and line each came from.
//!
//! The rules are those of sudo's own lexer
//! (<https://github.com/sudo-project/sudo/blob/main/plugins/sudoers/toke.l>) and sudoers(5):
//!
//! | In the file | Means |
//! |---|---|
//! | `@include FILE`, `#include FILE` | another file, read in place; the # is not a comment here |
//! | `@includedir DIR`, `#includedir DIR` | its files in name order, those with a dot in the name or a trailing ~ left out |
//! | `#1000 ALL=(ALL) ALL` | a rule for user ID 1000: # and a digit is an ID, # and anything else a comment |
//! | a trailing backslash | the next line goes on with this one (never inside a comment) |

use super::Ctx;
use crate::fsys::Root;

/// The file sudo starts from.
pub const MAIN: &str = "/etc/sudoers";
/// The one sudo-rs (Ubuntu's sudo from 25.10 on) starts from instead when it exists
/// (<https://github.com/trifectatechfoundation/sudo-rs/blob/main/README.md>): what
/// /etc/sudoers says doesn't count then.
pub const RS: &str = "/etc/sudoers-rs";

/// The file the sudo installed here starts from ([`MAIN`] or [`RS`]).
pub fn main_file(ctx: &Ctx) -> &'static str {
    if ctx.exists(RS) && ctx.cmd(&["sudo", "-V"]).out.starts_with("sudo-rs") { RS } else { MAIN }
}

/// Whether there is a sudoers file of either sudo.
pub fn installed(ctx: &Ctx) -> bool {
    ctx.exists(MAIN) || ctx.exists(RS)
}

/// Files read at most, and levels of includes followed: sudo stops at 128 levels, and a file
/// that includes itself must not keep the audit busy.
const MAX_FILES: usize = 512;
/// See [`MAX_FILES`].
const MAX_DEPTH: usize = 16;

/// One whole line of sudoers: continuation lines joined, comments gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// The file it is in.
    pub file: String,
    /// The number of its first line there, from 1.
    pub no: usize,
    /// The text.
    pub text: String,
}

impl Line {
    /// FILE:LINE, as the findings name it.
    pub fn place(&self) -> String {
        format!("{}:{}", self.file, self.no)
    }

    /// A Defaults line's options, and whether it is for everyone (not for some users, hosts,
    /// commands or targets: `Defaults:bob, ann`). None for any other line. Options are split at the
    /// commas outside quotes, spaces around their operator are dropped (`env_keep += "A B"` reads
    /// `env_keep+="A B"`), and several ! are one when odd in number and none when even, as sudo
    /// reads them.
    pub fn defaults(&self) -> Option<(bool, Vec<String>)> {
        let rest = self.text.strip_prefix("Defaults")?;
        let (global, rest) = match rest.chars().next()? {
            c if c.is_whitespace() => (true, rest),
            ':' | '@' | '>' | '!' => (false, names(&rest[1..]).1),
            _ => return None,
        };
        let mut out = vec![String::new()];
        let (mut quoted, mut escaped) = (false, false);
        for c in rest.chars() {
            match c {
                ',' if !quoted && !escaped => out.push(String::new()),
                c if c.is_whitespace() && !quoted => {}
                c => {
                    if c == '"' && !escaped {
                        quoted = !quoted;
                    }
                    if let Some(o) = out.last_mut() {
                        o.push(c);
                    }
                }
            }
            escaped = c == '\\' && !escaped;
        }
        let out = out.iter().map(|o| (o.len(), o.trim_start_matches('!'))).filter(|(_, o)| !o.is_empty());
        Some((global, out.map(|(n, o)| if (n - o.len()) % 2 == 1 { format!("!{o}") } else { o.to_string() }).collect()))
    }

    /// What a Defaults line for some is about, as written, and what they are: `:` users (`Defaults:bob, %ops`),
    /// `!` commands, `@` hosts, `>` the users a command runs as. None for any other line.
    pub fn defaults_for(&self) -> Option<(char, Vec<String>)> {
        let r = self.text.strip_prefix("Defaults")?;
        let kind = r.chars().next().filter(|c| ":!@>".contains(*c))?;
        Some((kind, names(&r[1..]).0))
    }

    /// What a rule says about running any command as root, `to_root` when a command without a (user)
    /// runs as root; None when it says nothing about that (one command, another user's) and for a line
    /// that isn't a rule. Commands taken away by their path leave the rest. In sudo the last command that
    /// matches decides, so each stands for itself: a later one may bring the password back.
    pub fn root_rule(&self, to_root: bool) -> Option<RootRule> {
        self.root_rule_with(Some(to_root), &Aliases::default())
    }

    /// [`Line::root_rule`] with what is known of the aliases in it ([`Sudoers::aliases`]). `to_root` None: whose a
    /// command without a (user) is isn't known.
    pub fn root_rule_with(&self, to_root: Option<bool>, aliases: &Aliases) -> Option<RootRule> {
        let (who, mut rest) = names(&self.text);
        if self.defaults().is_some() || who.iter().any(|w| w.ends_with("_Alias")) {
            return None;
        }
        let mut gives: Vec<(Gives, Option<bool>)> = Vec::new();
        // HOSTS = COMMANDS, and again after each colon
        loop {
            let (hosts, r) = names(rest);
            let mut r = r.trim_start().strip_prefix('=')?.trim_start();
            let every = hosts == ["ALL"];
            let (mut as_root, mut password, mut sure) = (to_root, None, true);
            loop {
                // (runas), then options (ROLE=x) and tags (NOPASSWD:), each until it is changed
                if let Some(q) = r.strip_prefix('(') {
                    let end = q.find(')')?;
                    as_root = runs_as_root(&q[..end]);
                    r = q[end + 1..].trim_start();
                }
                while let Some(end) = r.find(|c: char| !c.is_ascii_uppercase() && c != '_').filter(|n| *n > 0) {
                    let (word, after) = (&r[..end], r[end..].trim_start());
                    if let Some(v) = after.strip_prefix('=') {
                        sure &= matches!(word, "ROLE" | "TYPE" | "CWD" | "TIMEOUT");
                        r = v.trim_start();
                        r = r[unescaped(r, char::is_whitespace).unwrap_or(r.len())..].trim_start();
                    } else if let Some(v) = after.strip_prefix(':').filter(|_| word == "NOPASSWD" || word == "NOEXEC" || TAGS.contains(&word)) {
                        password = match word {
                            "NOPASSWD" => Some(false),
                            "PASSWD" => Some(true),
                            _ => password,
                        };
                        sure &= word != "NOEXEC";
                        r = v.trim_start();
                    } else {
                        break;
                    }
                }
                // (ALL behind a checksum is every file with that one, which may be a shell's)
                let command = behind_digests(r);
                let digest = command.len() < r.len();
                r = command;
                let end = unescaped(r, |c| c == ',' || c == ':' && !aliases.printed).unwrap_or(r.len());
                let command = r[..end].trim();
                let name = command.trim_start_matches(|c: char| c == '!' || c.is_whitespace());
                let all = name == "ALL" && every && as_root == Some(true);
                let is = if aliases.plain.iter().any(|a| a == name) {
                    None
                } else if command[..command.len() - name.len()].matches('!').count() % 2 == 1 {
                    // (a pattern among its arguments, as in !/usr/bin/passwd root*, takes no more than that program)
                    let program = name.split_whitespace().next().unwrap_or("");
                    let one = program.starts_with('/') && !program.ends_with('/') && !program.contains(['*', '?', '[']);
                    (!one).then_some(if all && !digest { Gives::Nothing } else { Gives::Rest })
                } else if digest && name == "ALL" {
                    (as_root != Some(false)).then_some(Gives::Few)
                } else if all && sure {
                    Some(Gives::All)
                } else if as_root != Some(false) {
                    leads_to(name)
                } else {
                    None
                };
                if matches!(is, Some(Gives::All | Gives::Nothing)) {
                    gives.clear();
                }
                gives.extend(is.map(|is| (is, password)));
                // (what an alias takes away that is taken away itself may be given: Cmnd_Alias X = !ALL, and !X)
                if command.starts_with('!') && aliases.negating.iter().any(|a| a == name) {
                    gives.push((Gives::Perhaps, password));
                }
                match r[end..].chars().next() {
                    Some(',') => r = r[end + 1..].trim_start(),
                    Some(_) => {
                        rest = &r[end + 1..];
                        break;
                    }
                    None => return (!gives.is_empty()).then_some(RootRule { who, gives }),
                }
            }
        }
    }

    /// Whether it has a command with a checksum: `sha256:HASH /bin/x`. sudo-rs doesn't know them, and passes over the
    /// whole line.
    pub fn has_digest(&self) -> bool {
        ["sha224", "sha256", "sha384", "sha512"].iter().any(|d| self.text.match_indices(d).any(|(i, _)| self.text[i + d.len()..].trim_start().starts_with(':')))
    }

    /// Whether a rule carries this tag (`NOPASSWD:`, a space before the colon allowed), rather
    /// than a word that only contains it (an alias named NOPASSWD_USERS).
    pub fn tag(&self, tag: &str) -> bool {
        self.text.match_indices(tag).any(|(i, _)| {
            let before = self.text[..i].chars().next_back();
            before.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_') && self.text[i + tag.len()..].trim_start().starts_with(':')
        })
    }
}

/// What is known of the names in a rule.
#[derive(Clone, Debug, Default)]
pub struct Aliases {
    /// Those that stand for single programs by their path, none of which leads to any other command.
    pub plain: Vec<String>,
    /// Those that take commands away, or may.
    pub negating: Vec<String>,
    /// The rule is one that `sudo -l` printed: there each is a line of its own, and a colon is one of a command's.
    pub printed: bool,
}

/// What sudo would read.
#[derive(Clone, Debug, Default)]
pub struct Sudoers {
    /// Every line that isn't blank, a comment or an include, in the order sudo reads them.
    pub lines: Vec<Line>,
    /// The files read, the one sudo starts from first.
    pub files: Vec<String>,
    /// Files an include names that couldn't be read: what they grant isn't known.
    pub unread: Vec<String>,
    /// Where a line names one of them: file and line. Older versions of sudo (1.9.5) go no further in that file.
    pub torn: Vec<(String, usize)>,
}

impl Sudoers {
    /// Read the files `mains` that are there and all they include; None when none of them can be
    /// read (no sudo, or not root). `file` reads a file, `list` names a directory's entries. Where two
    /// of them include the same files (/etc/sudoers.d), each line of those counts once.
    pub fn read(mains: &[&str], file: &dyn Fn(&str) -> Option<String>, list: &dyn Fn(&str) -> Vec<String>) -> Option<Sudoers> {
        let mut s = Sudoers::default();
        for m in mains {
            if let Some(text) = file(m) {
                s.walk(m, &text, 0, file, list);
            }
        }
        if mains.len() > 1 {
            let mut seen = std::collections::HashSet::new();
            s.lines.retain(|l| seen.insert((l.file.clone(), l.no)));
        }
        (!s.files.is_empty()).then_some(s)
    }

    /// What the sudo here goes by, as the fixes planned so far would leave it.
    pub fn of(ctx: &Ctx) -> Option<Sudoers> {
        Sudoers::read(&[main_file(ctx)], &|p| ctx.file(p), &|d| ctx.list(d))
    }

    /// What sudo and sudo-rs read, whichever is in use: both may be installed (`sudo-rs` is a
    /// command of its own on Debian), and a rule in the file of the one that isn't yet is as
    /// much a way in.
    pub fn of_both(ctx: &Ctx) -> Option<Sudoers> {
        Sudoers::read(&[MAIN, RS], &|p| ctx.file(p), &|d| ctx.list(d))
    }

    /// The same from the files under `root`.
    pub fn of_root(root: &Root) -> Option<Sudoers> {
        Sudoers::read(&[MAIN, RS], &|p| root.read_string(p), &|d| root.list(d))
    }

    /// One file's lines, and those of the files it includes where it includes them.
    fn walk(&mut self, path: &str, text: &str, depth: usize, file: &dyn Fn(&str) -> Option<String>, list: &dyn Fn(&str) -> Vec<String>) {
        self.files.push(path.to_string());
        for (no, l) in logical_lines(text) {
            let Some((dir, target)) = include(&l) else {
                self.lines.push(Line { file: path.to_string(), no, text: l });
                continue;
            };
            // %h is this host's short name; a relative path is next to the file that names it
            let host = if target.contains("%h") { file("/proc/sys/kernel/hostname").unwrap_or_default() } else { String::new() };
            let target = target.replace("%h", host.trim().split('.').next().unwrap_or(""));
            let target = if target.starts_with('/') { target } else { format!("{}/{target}", path.rsplit_once('/').map_or("", |(d, _)| d)) };
            let next: Vec<String> = if dir {
                let d = target.trim_end_matches('/');
                list(d).into_iter().filter(|n| !n.contains('.') && !n.ends_with('~')).map(|n| format!("{d}/{n}")).collect()
            } else {
                vec![target]
            };
            for f in next {
                if depth >= MAX_DEPTH || self.files.len() >= MAX_FILES {
                    self.unread.push(f);
                    break;
                }
                match file(&f) {
                    Some(t) => self.walk(&f, &t, depth + 1, file, list),
                    None => {
                        self.unread.push(f);
                        self.torn.extend((!dir).then(|| (path.to_string(), no)));
                    }
                }
            }
        }
    }

    /// What is known of the aliases of commands: `Cmnd_Alias PRINT = /usr/bin/lp, /usr/bin/cancel : NET = ...`.
    /// sudo takes no name twice.
    pub fn aliases(&self) -> Aliases {
        let (mut plain, mut negating, mut seen) = (Vec::new(), Vec::new(), Vec::new());
        for l in &self.lines {
            let Some(mut rest) = ["Cmnd_Alias", "Cmd_Alias"].iter().find_map(|k| l.text.strip_prefix(k)).filter(|r| r.starts_with(char::is_whitespace)) else { continue };
            loop {
                let end = unescaped(rest, |c| c == ':').unwrap_or(rest.len());
                let (name, commands) = rest[..end].split_once('=').unwrap_or((&rest[..end], ""));
                let (name, mut commands, mut one) = (name.trim().to_string(), commands, true);
                loop {
                    let end = unescaped(commands, |c| c == ',').unwrap_or(commands.len());
                    let c = commands[..end].trim();
                    one &= is_plain(c);
                    // (another alias in it may have one)
                    if c.starts_with('!') || c.starts_with(|c: char| c.is_ascii_uppercase()) {
                        negating.push(name.clone());
                    }
                    match commands.get(end + 1..) {
                        Some(r) => commands = r,
                        None => break,
                    }
                }
                // (sudo takes no alias with the name ALL, and goes on as if the line weren't there)
                if seen.contains(&name) { plain.retain(|p| *p != name) } else if one && is_alias(&name) && name != "ALL" { plain.push(name.clone()) }
                seen.push(name);
                match rest.get(end + 1..) {
                    Some(r) => rest = r,
                    None => break,
                }
            }
        }
        Aliases { plain, negating, printed: false }
    }

    /// Every global Defaults line's options, in order.
    pub fn options(&self) -> Vec<String> {
        self.lines.iter().filter_map(Line::defaults).filter(|(global, _)| *global).flat_map(|(_, o)| o).collect()
    }
}

/// The list `s` starts with, and what follows it: names, quoted names and commands, or regular
/// expressions of commands (`^...$`, to the last $ of the line), with blanks allowed around the
/// commas (toke.l). A backslash escapes a blank, a comma or an = in a name. Each entry has its
/// quotes and escapes off, and one ! in front when an odd number of them was.
fn names(s: &str) -> (Vec<String>, &str) {
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        let start = rest.trim_start();
        rest = start.trim_start_matches(|c: char| c.is_whitespace() || c == '!');
        let not = start[..start.len() - rest.len()].matches('!').count() % 2 == 1;
        let (end, name) = if let Some(q) = rest.strip_prefix('"') {
            let i = q.find('"').unwrap_or(q.len());
            ((i + 2).min(rest.len()), q[..i].to_string())
        } else {
            let end = if rest.starts_with('^') { rest.rfind('$').map(|i| i + 1) } else { unescaped(rest, |c| c.is_whitespace() || c == ',' || c == '=') };
            let end = end.unwrap_or(rest.len());
            (end, rest[..end].replace('\\', ""))
        };
        if !name.is_empty() {
            out.push(if not { format!("!{name}") } else { name });
        }
        rest = &rest[end..];
        match rest.trim_start().strip_prefix(',') {
            Some(r) => rest = r,
            None => return (out, rest),
        }
    }
}

/// Where the first character `ends` names is that no backslash escapes.
fn unescaped(s: &str, ends: impl Fn(char) -> bool) -> Option<usize> {
    let mut escaped = false;
    s.find(|c: char| {
        let end = !escaped && ends(c);
        escaped = c == '\\' && !escaped;
        end
    })
}

/// What a rule gives of any command as root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gives {
    /// All of it, on every host.
    All,
    /// Nothing: it takes it away again.
    Nothing,
    /// All but some commands, named by a pattern or an alias: it isn't known what is left.
    Rest,
    /// What may be all of it: an alias, a rule for some hosts.
    Perhaps,
    /// Some commands that may lead to the same: a shell, a folder, a pattern.
    Few,
}

/// What a rule says about running any command as root (see [`Line::root_rule`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRule {
    /// The rule's users as written, a ! in front of a negated one: names, %groups, #IDs, ALL,
    /// aliases.
    pub who: Vec<String>,
    /// What it gives them, command by command, and whether its tag (PASSWD, NOPASSWD) says that sudo asks for a
    /// password first; None without one, where Defaults decide. All and Nothing come first: nothing before them
    /// counts.
    pub gives: Vec<(Gives, Option<bool>)>,
}

impl RootRule {
    /// Whether it gives any command, and takes none away again but by its path.
    pub fn gives_all(&self) -> bool {
        self.gives.first().is_some_and(|(g, _)| *g == Gives::All) && self.gives.iter().all(|(g, _)| *g != Gives::Rest)
    }
}

/// Tags that change nothing about which commands a rule allows (sudoers(5), Tag_Spec). NOEXEC
/// isn't one: a shell under it can't start anything.
const TAGS: [&str; 14] = ["EXEC", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT", "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT", "MAIL", "NOMAIL", "SETENV", "NOSETENV", "PASSWD"];

/// Whether a runas list `(users:groups)` lets a command run as root, the last entry that says so
/// deciding; None when an alias, a group or a netgroup in it may name root.
fn runs_as_root(list: &str) -> Option<bool> {
    let users = unescaped(list, |c| c == ':').map_or(list, |i| &list[..i]);
    let mut root = Some(false);
    for u in names(users).0 {
        let (is, u) = u.strip_prefix('!').map_or((true, u.as_str()), |u| (false, u));
        if matches!(u, "ALL" | "root" | "#0") {
            root = Some(is);
        } else if u.starts_with(|c: char| c.is_ascii_uppercase() || c == '%' || c == '+') && root != Some(is) {
            root = None;
        }
    }
    root
}

/// Whether a command in a rule may be any command (ALL, an alias) or lead to one (a pattern, a folder, a
/// shell or su). Any other program is one command, whatever can be done with it.
fn leads_to(command: &str) -> Option<Gives> {
    let program = command.split_whitespace().next().unwrap_or("");
    let shell = |p: &str| matches!(p.rsplit('/').next(), Some("sh" | "bash" | "dash" | "zsh" | "ksh" | "mksh" | "fish" | "csh" | "tcsh" | "su"));
    match program.chars().next()? {
        c if c.is_ascii_uppercase() => Some(Gives::Perhaps),
        c => (c != '/' || program.ends_with('/') || program.contains(['*', '?', '[']) || shell(program)).then_some(Gives::Few),
    }
}

/// Whether a command is a single program by its path that leads to no other.
pub fn is_plain(command: &str) -> bool {
    command.starts_with('/') && leads_to(command).is_none()
}

/// An alias's name (sudoers(5)): upper case letters, digits and _, a letter first.
pub fn is_alias(w: &str) -> bool {
    w.starts_with(|c: char| c.is_ascii_uppercase()) && w.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A command without the checksums it may stand behind: `sha256:HASH, sha512:HASH /bin/x` (sudoers(5), Digest_List).
fn behind_digests(mut command: &str) -> &str {
    while let Some(hash) = ["sha224", "sha256", "sha384", "sha512"].iter().find_map(|d| command.strip_prefix(d)?.trim_start().strip_prefix(':')) {
        let hash = hash.trim_start();
        let rest = hash[hash.find(|c: char| c == ',' || c.is_whitespace()).unwrap_or(hash.len())..].trim_start();
        command = rest.strip_prefix(',').unwrap_or(rest).trim_start();
    }
    command
}

/// `l` without its comment, and whether it had one. A # starts a comment unless a number follows
/// (a user or group ID) or it is quoted or escaped.
fn uncomment(l: &str) -> (&str, bool) {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in l.char_indices() {
        if c == '#' && !quoted && !escaped {
            let after = l[i + 1..].strip_prefix('-').unwrap_or(&l[i + 1..]);
            if !after.starts_with(|c: char| c.is_ascii_digit()) {
                return (&l[..i], true);
            }
        }
        if c == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = c == '\\' && !escaped;
    }
    (l, false)
}

/// The lines as sudo takes them: continued ones joined, comments off, blank ones left out, each
/// with the number of its first line. `#include` and `#includedir` stay.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let (mut cur, mut start) = (String::new(), 0);
    for (i, raw) in text.lines().enumerate() {
        if cur.is_empty() {
            start = i + 1;
            if raw.strip_prefix("#include").is_some_and(|r| r.strip_prefix("dir").unwrap_or(r).starts_with([' ', '\t'])) {
                out.push((start, raw.trim_end().to_string()));
                continue;
            }
        }
        cur.push_str(raw);
        let (t, comment) = uncomment(&cur);
        // a comment runs to the end of its line, a backslash there included
        let more = if comment { None } else { t.trim_end().strip_suffix('\\') };
        if let Some(m) = more {
            cur = format!("{m} ");
            continue;
        }
        let t = t.trim();
        if !t.is_empty() {
            out.push((start, t.to_string()));
        }
        cur.clear();
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push((start, t.to_string()));
    }
    out
}

/// An include line: whether it names a directory, and the path (quotes and escapes off), which
/// ends at the first blank that isn't quoted or escaped. sudo reads the file whatever comes after
/// that (gram.y: "INCLUDE WORD error").
fn include(l: &str) -> Option<(bool, String)> {
    let r = l.strip_prefix(['@', '#'])?.strip_prefix("include")?;
    let (dir, r) = match r.strip_prefix("dir") {
        Some(r) => (true, r),
        None => (false, r),
    };
    let r = r.strip_prefix(|c: char| c.is_whitespace() || c == '"' || c == '/').map(|_| r.trim_start())?;
    let p = match r.strip_prefix('"') {
        Some(q) => q.split('"').next().unwrap_or(q).to_string(),
        None => r[..unescaped(r, char::is_whitespace).unwrap_or(r.len())].replace("\\ ", " "),
    };
    (!p.is_empty()).then_some((dir, p))
}

/// Whether an option gives members of a group sudo without a password: `exempt_group=NAME`
/// ("Users in this group are exempt from password and PATH requirements", sudoers(5)).
pub fn exempts(option: &str) -> Option<&str> {
    option.strip_prefix("exempt_group=").map(|g| g.trim_matches('"')).filter(|g| !g.is_empty())
}

/// The loader variable an `env_keep=` or `env_keep+=` option keeps, if any. A `*` in a name
/// matches anything, so "*" and "L*" keep LD_PRELOAD too
/// (<https://github.com/sudo-project/sudo/blob/main/plugins/sudoers/env_pattern.c>).
pub fn keeps_loader(option: &str) -> Option<&'static str> {
    let v = option.strip_prefix("env_keep")?;
    let v = v.strip_prefix("+=").or_else(|| v.strip_prefix('='))?;
    let names: Vec<&str> = v.trim_matches('"').split_whitespace().map(|n| n.split('=').next().unwrap_or(n)).collect();
    ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"].into_iter().find(|var| names.iter().any(|n| super::glob_match(n, var))).or_else(|| names.iter().any(|n| n.starts_with("LD_")).then_some("LD_*"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Read a tree of files given as (path, text).
    fn read(files: &[(&str, &str)]) -> Option<Sudoers> {
        let m: HashMap<String, String> = files.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect();
        let list = |d: &str| {
            let mut v: Vec<String> = m.keys().filter_map(|k| k.strip_prefix(&format!("{d}/"))).filter(|n| !n.contains('/')).map(str::to_string).collect();
            v.sort();
            v
        };
        Sudoers::read(&[MAIN], &|p| m.get(p).cloned(), &list)
    }

    /// The lines' texts.
    fn texts(files: &[(&str, &str)]) -> Vec<String> {
        read(files).unwrap().lines.into_iter().map(|l| l.text).collect()
    }

    /// Comments go, IDs stay, continued lines are one; a backslash in a comment continues
    /// nothing, and a # in quotes or after a backslash is text.
    #[test]
    fn lines_as_sudo_reads_them() {
        let t = "# %wheel ALL=(ALL) ALL\n\n  root ALL=(ALL:ALL) ALL # everyone's boss\n#1000 ALL=(ALL) NOPASSWD: ALL\n#-1 ALL=ALL\nbob ALL=(ALL) \\\n   NOPASSWD: \\  \n ALL\n# a note \\\neve ALL=ALL\nDefaults badpass_message=\"no #hash here\"\nann ALL=/bin/x \\# y\n#includes are fine\n# include /etc/x\n";
        let got: Vec<String> = texts(&[("/etc/sudoers", t)]).iter().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).collect();
        assert_eq!(got, [
            "root ALL=(ALL:ALL) ALL",
            "#1000 ALL=(ALL) NOPASSWD: ALL",
            "#-1 ALL=ALL",
            "bob ALL=(ALL) NOPASSWD: ALL",
            "eve ALL=ALL",
            "Defaults badpass_message=\"no #hash here\"",
            "ann ALL=/bin/x \\# y",
        ]);
        let s = read(&[("/etc/sudoers", t)]).unwrap();
        assert_eq!((s.lines[3].place(), s.lines[4].no), ("/etc/sudoers:6".to_string(), 10));
        assert!(read(&[]).is_none(), "no sudoers");
    }

    /// Every spelling of an include is followed, in place; names sudo skips are skipped; a file
    /// that can't be read is named, and a file that includes itself ends.
    #[test]
    fn includes() {
        let got = texts(&[
            ("/etc/sudoers", "Defaults a\n#include /etc/sudoers.local\n@include rel\n@include \"/etc/with space\"\n@include /etc/with\\ space\n@include /etc/sudoers-%h\n#includedir /etc/sudoers.d\n@includedir\t/etc/more/\nDefaults z\n"),
            ("/etc/sudoers.local", "Defaults local"),
            ("/etc/rel", "Defaults rel"),
            ("/etc/with space", "Defaults space"),
            ("/proc/sys/kernel/hostname", "web1.example.com\n"),
            ("/etc/sudoers-web1", "Defaults host"),
            ("/etc/sudoers.d/b", "Defaults b"),
            ("/etc/sudoers.d/a", "Defaults a1"),
            ("/etc/sudoers.d/README.txt", "Defaults no"),
            ("/etc/sudoers.d/a~", "Defaults no"),
            ("/etc/more/m", "Defaults m"),
        ]);
        assert_eq!(got, ["Defaults a", "Defaults local", "Defaults rel", "Defaults space", "Defaults space", "Defaults host", "Defaults a1", "Defaults b", "Defaults m", "Defaults z"]);
        // what follows the path isn't part of it: a comment, or anything else (gram.y's include)
        for t in ["#include /etc/a # site rules\n", "@include /etc/a # site rules\n", "@include /etc/a junk\n", "#include \"/etc/a\" # x\n", "#includedir /etc/d # x\n"] {
            assert_eq!(texts(&[("/etc/sudoers", t), ("/etc/a", "Defaults a"), ("/etc/d/a", "Defaults a")]), ["Defaults a"], "{t}");
        }
        let s = read(&[("/etc/sudoers", "@include /etc/gone\nDefaults x\n")]).unwrap();
        assert_eq!((s.unread, s.lines.len()), (vec!["/etc/gone".to_string()], 1));
        let s = read(&[("/etc/sudoers", "Defaults x\n@include /etc/sudoers\n@include /etc/sudoers\n")]).unwrap();
        assert!(s.files.len() <= MAX_FILES && !s.unread.is_empty());
    }

    /// /etc/sudoers and /etc/sudoers-rs that both include sudoers.d: a rule in there is one rule.
    #[test]
    fn files_of_both_sudos_are_read_once() {
        let files = [(MAIN, "root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n"), (RS, "%wheel ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n"), ("/etc/sudoers.d/90-cloud", "ubuntu ALL=(ALL) NOPASSWD:ALL\n")];
        let file = |p: &str| files.iter().find(|(f, _)| *f == p).map(|(_, t)| t.to_string());
        let list = |d: &str| if d == "/etc/sudoers.d" { vec!["90-cloud".to_string()] } else { Vec::new() };
        let s = Sudoers::read(&[MAIN, RS], &file, &list).unwrap();
        assert_eq!(s.lines.iter().map(Line::place).collect::<Vec<_>>(), ["/etc/sudoers:1", "/etc/sudoers.d/90-cloud:1", "/etc/sudoers-rs:1"]);
    }

    /// Defaults: options split at commas outside quotes, for everyone or not; tags told from
    /// words that contain them.
    #[test]
    fn defaults_and_tags() {
        let l = |t: &str| Line { file: "f".into(), no: 1, text: t.into() };
        assert_eq!(l("Defaults\tuse_pty, passprompt=\"a, b\" , env_keep += \"A B\"").defaults(), Some((true, vec!["use_pty".into(), "passprompt=\"a, b\"".into(), "env_keep+=\"A B\"".into()])));
        for t in ["Defaults:bob !authenticate", "Defaults: bob !authenticate", "Defaults@host !authenticate", "Defaults>root !authenticate", "Defaults!/bin/x !authenticate", "Defaults:\"a b\" !authenticate"] {
            assert_eq!(l(t).defaults(), Some((false, vec!["!authenticate".into()])), "{t}");
        }
        // a list after the binding, with blanks around its commas; a regular expression; several
        // ! are one when odd in number, none when even
        for t in [
            "Defaults:daemon, bob !authenticate",
            "Defaults:daemon , bob\t!authenticate",
            "Defaults:!daemon,!!bob !authenticate",
            "Defaults:\"a, b\" , bob !authenticate",
            "Defaults:a\\ b, bob !authenticate",
            "Defaults!/usr/bin/id, /usr/bin/ls !authenticate",
            "Defaults!^/usr/bin/(id|ls) .*$ !authenticate",
            "Defaults:bob !!!authenticate",
            "Defaults:bob ! authenticate",
        ] {
            assert_eq!(l(t).defaults(), Some((false, vec!["!authenticate".into()])), "{t}");
        }
        assert_eq!(l("Defaults !!!authenticate, !!use_pty, !!!!x").defaults(), Some((true, vec!["!authenticate".into(), "use_pty".into(), "x".into()])));
        for t in ["Defaults:", "Defaults:bob", "Defaults:bob,", "Defaults:\"bob", "Defaults!^x", "Defaults:,"] {
            assert_eq!(l(t).defaults(), Some((false, vec![])), "{t}");
        }
        assert_eq!(l("root ALL=ALL").defaults(), None);
        for t in ["a ALL=NOPASSWD:ALL", "a ALL=(ALL) NOPASSWD : ALL", "a ALL=(ALL)NOPASSWD: ALL", "a ALL=SETENV:NOPASSWD:ALL"] {
            assert!(l(t).tag("NOPASSWD"), "{t}");
        }
        for t in ["User_Alias NOPASSWD_USERS = a", "a ALL = PASSWD: ALL", "a ALL=(ALL) ALL"] {
            assert!(!l(t).tag("NOPASSWD"), "{t}");
        }
    }

    /// What each shape of a rule says about running any command as root, as sudo 1.9.15 reads it
    /// (checked with `cvtsudoers -f json`).
    #[test]
    fn rules_about_root() {
        let r = |t: &str| Line { file: "f".into(), no: 1, text: t.into() }.root_rule(true).map(|r| (r.who.join(" "), r.gives));
        use Gives::*;
        // (true: no tag, and a password unless Defaults say otherwise)
        let rule = |who: &str, gives: Gives, password: bool| Some((who.to_string(), vec![(gives, (!password).then_some(false))]));
        for (t, want) in [
            ("root\tALL=(ALL:ALL) ALL", rule("root", All, true)),
            ("%sudo , !!bob, !ann ALL = ALL", rule("%sudo bob !ann", All, true)),
            ("\"a b\",c\\ d ALL=(ALL)NOPASSWD:SETENV : ALL", rule("a b c d", All, false)),
            ("a ALL=NOPASSWD: /bin/x, ALL", rule("a", All, false)),
            ("a ALL=NOPASSWD: ALL, PASSWD: /bin/x", rule("a", All, false)),
            ("a ALL=(bob) /bin/x, ALL", None),
            ("a ALL=(bob) /bin/x\\, y, (root:adm) ALL", rule("a", All, true)),
            ("a web=(ALL) ALL : db = /bin/x : ALL=ALL", rule("a", All, true)),
            ("a ALL=ALL, ! ALL", rule("a", Nothing, true)),
            ("a ALL=ALL, !!/usr/bin/id, !!!/bin/su", rule("a", All, true)),
            ("a ALL=/bin/x ALL", None),
            ("a ALL=() ALL", None),
            ("a ALL=sha256:abc ALL", rule("a", Few, true)),
            // what isn't resolved is said, not left out: the host, the alias, the user, what is left
            ("a ALL, !web = ALL", rule("a", Perhaps, true)),
            ("a web01=(ALL:ALL) NOPASSWD: ALL", rule("a", Perhaps, false)),
            ("a ALL=(OP) ALL", rule("a", Perhaps, true)),
            ("a ALL=(%admins, bob) ALL", rule("a", Perhaps, true)),
            ("a ALL=(ALL, !OP) ALL", rule("a", Perhaps, true)),
            ("a ALL=(OP, !root) ALL", None),
            ("a ALL=EVERY", rule("a", Perhaps, true)),
            ("a ALL=/usr/bin/", rule("a", Few, true)),
            ("a ALL=(root) /bin/ls, /usr/bin/su -", rule("a", Few, true)),
            ("a ALL=sudoedit /etc/motd", rule("a", Few, true)),
            ("a ALL=(bob) /bin/bash", None),
            ("a ALL=NOEXEC: ALL", rule("a", Perhaps, true)),
            // each command for itself, as a later one decides over those before it
            ("a ALL=NOPASSWD: ALL, PASSWD: /bin/sh, SHELLS", Some(("a".into(), vec![(All, Some(false)), (Few, Some(true)), (Perhaps, Some(true))]))),
            ("a ALL=ALL, !SHELLS", Some(("a".into(), vec![(All, None), (Rest, None)]))),
            ("a ALL=NOPASSWD: /bin/x, PASSWD: SETENV: ALL", Some(("a".into(), vec![(All, Some(true))]))),
            // a checksum in front of a command
            ("a ALL=sha256:0a1b= /usr/bin/bash", rule("a", Few, true)),
            ("a ALL=NOPASSWD: sha224 : 0a, sha512:1b /usr/bin/id, sha256:0a /bin/x, ALL", rule("a", All, false)),
            ("a ALL=sha256:0a /usr/bin/id", None),
            ("a ALL=sha256:", None),
            ("a ALL=SHELLS, !SHELLS, ALL", rule("a", All, true)),
            ("a web=!ALL", rule("a", Rest, true)),
            ("User_Alias A = ALL", None),
            ("Defaults:a !authenticate", None),
            // not rules at all, and cut short
            ("a", None),
            ("a ALL", None),
            ("a ALL=", None),
            ("a ALL=(ALL", None),
            ("a ALL=NOPASSWD:", None),
            ("a ALL=ROLE=", None),
            ("\"", None),
            ("=", None),
        ] {
            assert_eq!(r(t), want, "{t}");
        }
    }

    /// The options that skip the password or keep loader variables, and those that don't.
    #[test]
    fn options_that_matter() {
        assert_eq!(exempts("exempt_group=adm"), Some("adm"));
        assert_eq!(exempts("exempt_group=\"\""), None);
        assert_eq!(exempts("!exempt_group"), None);
        for o in ["env_keep+=\"LD_PRELOAD\"", "env_keep=\"COLORS LD_LIBRARY_PATH\"", "env_keep+=LD_*", "env_keep+=\"*\"", "env_keep+=\"L*\"", "env_keep+=\"LD_PRELOAD=*\"", "env_keep+=LD_DEBUG"] {
            assert!(keeps_loader(o).is_some(), "{o}");
        }
        // Fedora's and Debian's own, a removal, and the locale variables
        for o in ["env_keep=\"COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS\"", "env_keep+=\"LC_*\"", "env_keep-=\"LD_PRELOAD\"", "env_delete+=\"LD_PRELOAD\"", "env_keep+=\"XMODIFIERS GTK_IM_MODULE\"", "env_reset"] {
            assert_eq!(keeps_loader(o), None, "{o}");
        }
    }
}
