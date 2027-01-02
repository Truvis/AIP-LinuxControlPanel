// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What a shell script runs, and whether that looks like an intruder's.
//!
//! A script is read the way a shell reads it (POSIX.1-2024, Shell Command Language, section 2, and
//! bash's additions), because the words that matter mean something only where they run:
//! `/tmp/*)` in a case, a line of a here-document and an array's element are data, `sh -c '...'`,
//! `eval` and `$(...)` hold commands of their own. What isn't valid shell, or is another shell's, is
//! read as far as it goes; nothing in it can stop the reader or take it longer than its length.
//!
//! | Sign | An intruder's | For review |
//! |---|---|---|
//! | runs a file from /tmp, /var/tmp, /dev/shm | one it finds there, or in a hidden directory there | one the script put there itself, one only read in (`. FILE`) |
//! | downloads something and runs it | over plain HTTP, from a bare public address or a paste site | over HTTPS from a named or a local host, as many installers say to do; nothing where a checksum or signature is checked first |
//! | runs what base64 or the like decodes | text in the script, a file, a download | what another program printed (a secret out of kubectl or vault) |
//! | gives a shell to the network | a shell that reads from /dev/tcp, netcat, telnet, socat or openssl, or an interpreter's one-liner that connects and starts one | |
//! | runs something from a hidden directory | | outside the usual toolchains' |
//!
//! What a function that is never called and an alias would run is judged too, but only the first
//! column of it counts.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::sys::suspect::{base, start_of, INTERPRETERS, JUDGED, SHELLS, STARTERS, TEMP, USUAL_DOT, VALUED};

// ------------------------------------------------------------------------------- reading

/// Substitutions and strings of commands inside each other, and compound commands inside each other,
/// at most: each takes some of the stack a thread has (2 MB). The scripts of nine distributions
/// stay well below; one that doesn't isn't read further, which is a sign for review.
const MAX_DEPTH: usize = 10;
const MAX_NEST: usize = 30;

/// A word, in parts.
#[derive(Clone, Debug, Default)]
struct Word {
    parts: Vec<Part>,
    /// Some of it is quoted or escaped: no keyword, and not split at blanks.
    quoted: bool,
}

#[derive(Clone, Debug)]
enum Part {
    Text(String),
    /// `$NAME` or `${NAME...}`, and what `${NAME:-this}` gives when it isn't set.
    Var(String, Option<String>),
    /// `$(...)` or backquotes.
    Sub(Vec<Pipeline>),
    /// `<(...)` or `>(...)`.
    Proc(Vec<Pipeline>),
}

/// A redirection: the descriptor in front of it, the operator, and where it goes.
#[derive(Clone, Debug)]
struct Redirect {
    fd: String,
    op: &'static str,
    to: Word,
    /// The text of a here-document, read once the line has ended.
    here: Option<Rc<RefCell<Word>>>,
}

/// A command without compound ones: its assignments, words and redirections.
#[derive(Clone, Debug, Default)]
struct Simple {
    line: usize,
    /// It runs only if what is before it failed (`||`), or didn't (`&&`).
    or: bool,
    and: bool,
    /// It runs in a shell of its own (`&`).
    background: bool,
    sets: Vec<(String, Word)>,
    words: Vec<Word>,
    redirects: Vec<Redirect>,
}

#[derive(Clone, Debug)]
enum Node {
    Simple(Simple),
    /// `( )`, `{ }`, if, while, for or case, or a function's body with its name. `arms`: where the branches of
    /// an if with an else begin in `body`, one of which runs in any case.
    Group { kind: Kind, body: Vec<Pipeline>, arms: Vec<usize>, redirects: Vec<Redirect>, function: Option<String> },
}

/// Commands that hand their output on, one to the next.
type Pipeline = Vec<Node>;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Top,
    Paren,
    Brace,
    If,
    Loop,
    Case,
}

/// A compound command being read.
struct Frame {
    kind: Kind,
    done: Vec<Pipeline>,
    now: Pipeline,
    function: Option<String>,
    /// In a case: a pattern comes next, not a command.
    pattern: bool,
    /// In an if: where its branches begin in `done`, and whether there is an else.
    arms: Vec<usize>,
    other: bool,
    /// How many are around it in the same list.
    depth: usize,
}

impl Frame {
    fn new(kind: Kind, function: Option<String>, depth: usize) -> Frame {
        Frame { kind, done: Vec::new(), now: Vec::new(), function, pattern: false, arms: Vec::new(), other: false, depth }
    }
}

struct Reader<'a> {
    s: &'a str,
    i: usize,
    line: usize,
    depth: usize,
    /// Compound commands open around this one, those of the text it is in too.
    open: usize,
    /// Here-documents whose text begins on the next line: tabs stripped, the word that ends each,
    /// whether it was quoted, and where the text goes.
    here: Vec<(bool, String, bool, Rc<RefCell<Word>>)>,
    /// Something was nested too deep, and the rest wasn't read.
    deep: bool,
    /// The last operator was `||`, or `&&`.
    or: bool,
    and: bool,
}

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r')
}

fn name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

impl Word {
    fn text(&mut self, t: &str) {
        match self.parts.last_mut() {
            Some(Part::Text(x)) => x.push_str(t),
            _ => self.parts.push(Part::Text(t.into())),
        }
    }

    /// The word where it is plain text without quotes.
    fn plain(&self) -> Option<&str> {
        match self.parts.as_slice() {
            [Part::Text(t)] if !self.quoted => Some(t),
            _ => None,
        }
    }

    fn ends_with(&self, c: &[char]) -> bool {
        matches!(self.parts.last(), Some(Part::Text(t)) if t.ends_with(c))
    }
}

impl<'a> Reader<'a> {
    fn new(s: &'a str, line: usize, depth: usize, open: usize) -> Reader<'a> {
        Reader { s, i: 0, line, depth, open, here: Vec::new(), deep: false, or: false, and: false }
    }

    fn at(&self, n: usize) -> u8 {
        self.s.as_bytes().get(self.i + n).copied().unwrap_or(0)
    }

    fn end(&self) -> bool {
        self.i >= self.s.len()
    }

    fn starts(&self, t: &str) -> bool {
        self.s.as_bytes()[self.i.min(self.s.len())..].starts_with(t.as_bytes())
    }

    /// Nothing more is read: something is nested too deep.
    fn give_up(&mut self) {
        self.deep = true;
        self.i = self.s.len();
    }

    /// Past blanks and escaped line ends.
    fn blanks(&mut self) {
        loop {
            if !self.end() && blank(self.at(0)) {
                self.i += 1;
            } else if self.starts("\\\n") {
                self.i += 2;
                self.line += 1;
            } else {
                return;
            }
        }
    }

    /// Past the end of a line, and the texts of the here-documents that follow it.
    fn newline(&mut self) {
        self.i += 1;
        self.line += 1;
        for (strip, word, quoted, to) in std::mem::take(&mut self.here) {
            let (start, line) = (self.i, self.line);
            let mut stop = self.i;
            while !self.end() {
                let rest = &self.s[self.i..];
                let l = &rest[..rest.find('\n').unwrap_or(rest.len())];
                self.i = (self.i + l.len() + 1).min(self.s.len());
                self.line += 1;
                if if strip { l.trim_start_matches('\t') } else { l } == word {
                    break;
                }
                stop = self.i;
            }
            let text = &self.s[start..stop];
            let mut w = Word { quoted: true, ..Default::default() };
            if quoted {
                w.text(text);
            } else if self.depth < MAX_DEPTH {
                // $( ) and $NAME mean something in it
                let mut r = Reader::new(text, line, self.depth + 1, self.open);
                r.quoted(&mut w, None);
                self.deep |= r.deep;
            }
            *to.borrow_mut() = w;
        }
    }

    /// Commands, up to the closing parenthesis where `sub`, else to the end.
    fn list(&mut self, sub: bool) -> Vec<Pipeline> {
        let mut frames = vec![Frame::new(Kind::Top, None, 0)];
        let around = self.open;
        let mut cur: Option<Node> = None;
        // the name of a function whose body comes next
        let mut function: Option<String> = None;
        fn end_command(f: &mut Frame, cur: &mut Option<Node>) {
            f.now.extend(cur.take());
        }
        fn end_pipeline(f: &mut Frame, cur: &mut Option<Node>) {
            end_command(f, cur);
            if !f.now.is_empty() {
                f.done.push(std::mem::take(&mut f.now));
            }
        }
        /// Close the innermost compound command of this kind, those in it too; it becomes the
        /// command being read. False when there is none.
        fn close(frames: &mut Vec<Frame>, cur: &mut Option<Node>, kind: Kind) -> bool {
            let Some(at) = frames.iter().rposition(|f| f.kind == kind) else { return false };
            loop {
                let last = frames.len() == at + 1;
                let Some(mut f) = frames.pop() else { return true };
                end_pipeline(&mut f, cur);
                let arms = if f.other && f.kind == Kind::If { f.arms } else { Vec::new() };
                *cur = Some(Node::Group { kind: f.kind, body: f.done, arms, redirects: Vec::new(), function: f.function });
                if last {
                    return true;
                }
            }
        }
        while let Some(top) = frames.last_mut() {
            self.open = around + top.depth;
            if top.kind == Kind::Case && top.pattern {
                if self.pattern() {
                    top.pattern = false;
                } else {
                    end_pipeline(top, &mut cur);
                    close(&mut frames, &mut cur, Kind::Case);
                }
                continue;
            }
            self.blanks();
            if self.end() {
                break;
            }
            match self.at(0) {
                b'\n' => {
                    end_pipeline(top, &mut cur);
                    self.newline();
                }
                b'#' => self.i += self.s[self.i..].find('\n').unwrap_or(self.s.len() - self.i),
                b';' => {
                    end_pipeline(top, &mut cur);
                    self.i += 1;
                    if matches!(self.at(0), b';' | b'&') {
                        self.i += 1 + usize::from(self.starts(";&"));
                        top.pattern = top.kind == Kind::Case;
                    }
                }
                b'&' if self.at(1) == b'>' => self.redirect(&mut cur, String::new()),
                b'&' => {
                    if let (Some(Node::Simple(c)), true) = (&mut cur, self.at(1) != b'&') {
                        c.background = true;
                    }
                    end_pipeline(top, &mut cur);
                    self.and |= self.at(1) == b'&';
                    self.i += 1 + usize::from(self.at(1) == b'&');
                }
                b'|' if self.at(1) == b'|' => {
                    end_pipeline(top, &mut cur);
                    self.i += 2;
                    self.or = true;
                }
                b'|' => {
                    end_command(top, &mut cur);
                    self.i += 1 + usize::from(self.at(1) == b'&');
                }
                b')' => {
                    self.i += 1;
                    if !close(&mut frames, &mut cur, Kind::Paren) && sub {
                        break;
                    }
                }
                b'<' | b'>' if self.at(1) != b'(' => self.redirect(&mut cur, String::new()),
                b'(' if self.at(1) == b'(' && !matches!(&cur, Some(Node::Simple(c)) if c.words.first().and_then(Word::plain) != Some("for")) => {
                    // (( ... )): arithmetic, and for (( ... ))
                    self.i += 2;
                    let (start, line) = (self.i, self.line);
                    let mut w = Word { quoted: true, ..Default::default() };
                    let whole = self.arithmetic(&mut w);
                    if whole || cur.is_some() {
                        self.simple(&mut cur).words.push(w);
                    } else if self.depth < MAX_DEPTH {
                        // ((a); b): two subshells
                        let mut r = Reader::new(&self.s[start - 1..self.i - 1], line, self.depth + 1, self.open);
                        let body = r.list(false);
                        self.deep |= r.deep;
                        cur = Some(Node::Group { kind: Kind::Paren, body, arms: Vec::new(), redirects: Vec::new(), function: None });
                    } else {
                        self.give_up();
                    }
                }
                b'(' => {
                    let named = match &cur {
                        Some(Node::Simple(c)) if c.sets.is_empty() && c.words.len() == 1 => c.words[0].plain().map(str::to_string),
                        _ => None,
                    };
                    self.i += 1;
                    if cur.is_none() {
                        if self.open >= MAX_NEST {
                            self.give_up();
                        } else {
                            let n = frames.len();
                            frames.push(Frame::new(Kind::Paren, function.take(), n));
                        }
                    } else if let Some(n) = named {
                        // NAME()
                        self.blanks();
                        if self.at(0) == b')' {
                            self.i += 1;
                            function = Some(n);
                            cur = None;
                            self.lines();
                        }
                    }
                }
                _ => {
                    // a word after a compound command starts another
                    if matches!(cur, Some(Node::Group { .. })) {
                        end_pipeline(top, &mut cur);
                    }
                    let first = match &cur {
                        None => true,
                        Some(Node::Simple(c)) => c.words.is_empty(),
                        _ => false,
                    };
                    if first && let Some((name, value)) = self.assignment() {
                        self.simple(&mut cur).sets.push((name, value));
                        continue;
                    }
                    let line = self.line;
                    let start = self.i;
                    let w = self.word();
                    if self.i == start {
                        // nothing a word can start with
                        self.i += self.s[self.i..].chars().next().map_or(1, char::len_utf8);
                        continue;
                    }
                    if let Some(t) = w.plain()
                        && matches!(self.at(0), b'<' | b'>')
                        && (t.bytes().all(|c| c.is_ascii_digit()) || (t.starts_with('{') && t.ends_with('}')))
                    {
                        let fd = t.to_string();
                        self.redirect(&mut cur, fd);
                        continue;
                    }
                    let open = match w.plain().filter(|_| cur.is_none()) {
                        Some("if") => Some(Kind::If),
                        Some("while" | "until") => Some(Kind::Loop),
                        Some("{") => Some(Kind::Brace),
                        Some(t @ ("then" | "else")) => {
                            top.arms.push(top.done.len());
                            top.other |= t == "else";
                            continue;
                        }
                        Some("elif" | "do" | "!" | "time" | "coproc") => continue,
                        Some("fi") => {
                            close(&mut frames, &mut cur, Kind::If);
                            continue;
                        }
                        Some("done") => {
                            close(&mut frames, &mut cur, Kind::Loop);
                            continue;
                        }
                        Some("esac") => {
                            close(&mut frames, &mut cur, Kind::Case);
                            continue;
                        }
                        Some("}") => {
                            close(&mut frames, &mut cur, Kind::Brace);
                            continue;
                        }
                        Some("function") => {
                            self.blanks();
                            function = self.word().plain().map(str::to_string);
                            self.blanks();
                            if self.starts("()") {
                                self.i += 2;
                            }
                            self.lines();
                            continue;
                        }
                        Some("for" | "select") => {
                            cur = Some(Node::Simple(Simple { words: vec![w], ..self.begun(line) }));
                            Some(Kind::Loop)
                        }
                        Some("case") => {
                            // the subject, then in
                            let mut c = Simple { words: vec![w], ..self.begun(line) };
                            for _ in 0..4 {
                                self.lines();
                                let w = self.word();
                                let found = w.plain() == Some("in");
                                c.words.push(w);
                                if found {
                                    break;
                                }
                            }
                            cur = Some(Node::Simple(c));
                            Some(Kind::Case)
                        }
                        Some("[[") => {
                            let mut c = Simple { words: vec![w], ..self.begun(line) };
                            self.condition(&mut c.words);
                            cur = Some(Node::Simple(c));
                            continue;
                        }
                        _ => {
                            let c = self.simple(&mut cur);
                            if c.words.is_empty() {
                                c.line = line;
                            }
                            c.words.push(w);
                            continue;
                        }
                    };
                    let Some(kind) = open else { continue };
                    if self.open >= MAX_NEST {
                        self.give_up();
                        continue;
                    }
                    let mut f = Frame::new(kind, function.take().filter(|_| kind == Kind::Brace), frames.len());
                    if kind == Kind::Case {
                        end_pipeline(&mut f, &mut cur);
                        f.pattern = true;
                    }
                    frames.push(f);
                }
            }
        }
        while frames.len() > 1 {
            let kind = frames.last().map_or(Kind::Top, |f| f.kind);
            close(&mut frames, &mut cur, kind);
        }
        self.open = around;
        let Some(mut f) = frames.pop() else { return Vec::new() };
        end_pipeline(&mut f, &mut cur);
        f.done
    }

    /// A new command, after `||` or `&&` if that was read last.
    fn begun(&mut self, line: usize) -> Simple {
        Simple { line, or: std::mem::take(&mut self.or), and: std::mem::take(&mut self.and), ..Default::default() }
    }

    /// The simple command being read, a new one if there is none.
    fn simple<'c>(&mut self, cur: &'c mut Option<Node>) -> &'c mut Simple {
        if !matches!(cur, Some(Node::Simple(_))) {
            *cur = Some(Node::Simple(self.begun(self.line)));
        }
        match cur {
            Some(Node::Simple(c)) => c,
            _ => unreachable!("it was just made one"),
        }
    }

    /// Past blanks, line ends and comments.
    fn lines(&mut self) {
        loop {
            self.blanks();
            match self.at(0) {
                b'\n' => self.newline(),
                b'#' => self.i += self.s[self.i..].find('\n').unwrap_or(self.s.len() - self.i),
                _ => return,
            }
        }
    }

    /// Past a case's pattern and its closing parenthesis. False at esac or the end.
    fn pattern(&mut self) -> bool {
        self.lines();
        if self.end() || (self.starts("esac") && !name_char(self.at(4))) {
            self.i = (self.i + 4).min(self.s.len());
            return false;
        }
        let mut open = 0usize;
        if self.at(0) == b'(' {
            self.i += 1;
        }
        while !self.end() {
            match self.at(0) {
                b')' if open == 0 => {
                    self.i += 1;
                    return true;
                }
                b')' => open -= 1,
                b'(' => open += 1,
                b'\n' => self.line += 1,
                b'\'' | b'"' | b'\\' | b'$' | b'`' => {
                    self.piece(&mut Word::default());
                    continue;
                }
                _ => {}
            }
            self.i += 1;
        }
        false
    }

    /// The words of `[[ ... ]]`, whose operators aren't the shell's.
    fn condition(&mut self, words: &mut Vec<Word>) {
        while !self.end() {
            self.lines();
            let start = self.i;
            let w = self.word();
            if self.i == start {
                self.i += self.s[self.i..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            let last = w.plain() == Some("]]");
            words.push(w);
            if last {
                return;
            }
        }
    }

    /// `NAME=VALUE`, `NAME+=VALUE`, `NAME[...]=VALUE` where a command may start.
    fn assignment(&mut self) -> Option<(String, Word)> {
        let b = &self.s.as_bytes()[self.i..];
        let n = b.iter().take(256).take_while(|c| name_char(**c)).count();
        if n == 0 || b[0].is_ascii_digit() {
            return None;
        }
        let mut at = n;
        if b.get(at) == Some(&b'[') {
            at += b[at..].iter().take(256).position(|c| *c == b']')? + 1;
        }
        at += usize::from(b.get(at) == Some(&b'+'));
        if b.get(at) != Some(&b'=') {
            return None;
        }
        let name = self.s[self.i..self.i + n].to_string();
        self.i += at + 1;
        let w = if self.at(0) == b'(' { self.array() } else { self.word() };
        Some((name, w))
    }

    /// An array's elements, after the =: data, of which only what the substitutions in it run
    /// counts.
    fn array(&mut self) -> Word {
        self.i += 1;
        let mut all = Word { quoted: true, ..Default::default() };
        if self.depth >= MAX_DEPTH {
            self.give_up();
        }
        self.depth += 1;
        while !self.end() {
            self.lines();
            if self.at(0) == b')' {
                self.i += 1;
                break;
            }
            let start = self.i;
            let w = self.word();
            if self.i == start {
                self.i += self.s[self.i..].chars().next().map_or(0, char::len_utf8);
            }
            all.parts.extend(w.parts.into_iter().filter(|p| matches!(p, Part::Sub(_) | Part::Proc(_))));
        }
        self.depth -= 1;
        all
    }

    /// A redirection, at its operator.
    fn redirect(&mut self, cur: &mut Option<Node>, fd: String) {
        const OPS: [&str; 12] = ["<<<", "<<-", "<<", "<>", "<&", "<", "&>>", "&>", ">>", ">&", ">|", ">"];
        let Some(op) = OPS.into_iter().find(|o| self.starts(o)) else {
            self.i += 1;
            return;
        };
        self.i += op.len();
        self.blanks();
        let start = self.i;
        let to = self.word();
        let here = if op == "<<" || op == "<<-" {
            // quoted anywhere, the text is taken as it stands
            let word: String = self.s[start..self.i].chars().filter(|c| !matches!(c, '\'' | '"' | '\\')).collect();
            let text = Rc::new(RefCell::new(Word::default()));
            self.here.push((op == "<<-", word, to.quoted, text.clone()));
            Some(text)
        } else {
            None
        };
        let r = Redirect { fd, op, to, here };
        match cur {
            Some(Node::Group { redirects, .. }) => redirects.push(r),
            _ => self.simple(cur).redirects.push(r),
        }
    }

    /// A word, up to a blank or an operator.
    fn word(&mut self) -> Word {
        let mut w = Word::default();
        while !self.end() {
            match self.at(0) {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b')' => break,
                // X=( ... ) among a command's words (declare, local); @( ... ), an extended pattern
                b'(' if w.ends_with(&['=']) => {
                    let a = self.array();
                    w.parts.extend(a.parts);
                }
                b'(' if w.ends_with(&['?', '*', '+', '@', '!']) => {
                    self.i += 1;
                    let mut open = 1;
                    while !self.end() && open > 0 {
                        match self.at(0) {
                            b'(' => open += 1,
                            b')' => open -= 1,
                            b'\n' => break,
                            _ => {}
                        }
                        self.i += 1;
                    }
                }
                b'(' => break,
                b'<' | b'>' if self.at(1) == b'(' => {
                    self.i += 2;
                    let p = self.inside();
                    w.parts.push(Part::Proc(p));
                }
                b'<' | b'>' => break,
                _ => self.piece(&mut w),
            }
        }
        w
    }

    /// The commands of a substitution, after its opening parenthesis.
    fn inside(&mut self) -> Vec<Pipeline> {
        if self.depth >= MAX_DEPTH {
            self.give_up();
            return Vec::new();
        }
        self.depth += 1;
        let p = self.list(true);
        self.depth -= 1;
        p
    }

    /// The next part of a word: a quoted string, a substitution, an escaped character, or plain
    /// text up to one of those.
    fn piece(&mut self, w: &mut Word) {
        match self.at(0) {
            b'\\' => {
                self.i += 1;
                if self.at(0) == b'\n' {
                    self.i += 1;
                    self.line += 1;
                    return;
                }
                let n = self.s[self.i..].chars().next().map_or(0, char::len_utf8);
                w.text(&self.s[self.i..self.i + n]);
                w.quoted = true;
                self.i += n;
            }
            b'\'' => {
                let rest = &self.s[self.i + 1..];
                let t = &rest[..rest.find('\'').unwrap_or(rest.len())];
                w.text(t);
                w.quoted = true;
                self.line += t.matches('\n').count();
                self.i = (self.i + t.len() + 2).min(self.s.len());
            }
            b'"' => {
                self.i += 1;
                w.quoted = true;
                self.quoted(w, Some(b'"'));
            }
            b'$' => self.dollar(w),
            b'`' => self.backquoted(w),
            _ => {
                let rest = &self.s[self.i..];
                let n = rest.bytes().position(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'\\' | b'\'' | b'"' | b'$' | b'`')).unwrap_or(rest.len());
                if n == 0 {
                    // an operator's character, where a caller takes it as text
                    self.i += 1;
                } else {
                    w.text(&rest[..n]);
                    self.i += n;
                }
            }
        }
    }

    /// Text as in double quotes, up to `stop` or the end: $ and ` mean something in it.
    fn quoted(&mut self, w: &mut Word, stop: Option<u8>) {
        while !self.end() {
            let c = self.at(0);
            if Some(c) == stop {
                self.i += 1;
                return;
            }
            match c {
                b'\\' if matches!(self.at(1), b'$' | b'`' | b'"' | b'\\' | b'\n') => {
                    if self.at(1) == b'\n' {
                        self.line += 1;
                    } else {
                        w.text(&self.s[self.i + 1..self.i + 2]);
                    }
                    self.i += 2;
                }
                b'$' => self.dollar(w),
                b'`' => self.backquoted(w),
                _ => {
                    let rest = &self.s[self.i..];
                    let n = rest.bytes().skip(1).position(|c| matches!(c, b'\\' | b'$' | b'`') || Some(c) == stop).map_or(rest.len(), |n| n + 1);
                    w.text(&rest[..n]);
                    self.line += rest[..n].matches('\n').count();
                    self.i += n;
                }
            }
        }
    }

    /// What starts with a $.
    fn dollar(&mut self, w: &mut Word) {
        match self.at(1) {
            b'(' if self.at(2) == b'(' => {
                self.i += 3;
                self.arithmetic(w);
            }
            b'(' => {
                self.i += 2;
                let p = self.inside();
                w.parts.push(Part::Sub(p));
            }
            b'{' => {
                self.i += 2;
                self.parameter(w);
            }
            b'\'' => {
                self.i += 2;
                w.quoted = true;
                self.escaped(w);
            }
            // $"...": a string to be translated
            b'"' => self.i += 1,
            c if name_char(c) => {
                let rest = &self.s[self.i + 1..];
                let n = if c.is_ascii_digit() { 1 } else { rest.bytes().position(|c| !name_char(c)).unwrap_or(rest.len()) };
                w.parts.push(Part::Var(rest[..n].into(), None));
                self.i += 1 + n;
            }
            b'?' | b'$' | b'!' | b'#' | b'@' | b'*' | b'-' => {
                w.parts.push(Part::Var(self.s[self.i + 1..self.i + 2].into(), None));
                self.i += 2;
            }
            _ => {
                w.text("$");
                self.i += 1;
            }
        }
    }

    /// `${...}`, after the brace: the name, a default that is plain text, and what runs in it.
    fn parameter(&mut self, w: &mut Word) {
        if self.depth >= MAX_DEPTH {
            return self.give_up();
        }
        self.depth += 1;
        let rest = &self.s[self.i..];
        let skip = usize::from(rest.starts_with(['#', '!']));
        let n = rest.bytes().skip(skip).position(|c| !name_char(c)).unwrap_or(rest.len() - skip);
        let name = rest[skip..skip + n].to_string();
        self.i += skip + n;
        let default = [":-", ":=", "-", "="].into_iter().find(|o| self.starts(o));
        self.i += default.map_or(0, str::len);
        let mut inside = Word::default();
        while !self.end() && self.at(0) != b'}' {
            match self.at(0) {
                b'\\' | b'\'' | b'"' | b'$' | b'`' => self.piece(&mut inside),
                c => {
                    self.line += usize::from(c == b'\n');
                    let n = self.s[self.i..].chars().next().map_or(1, char::len_utf8);
                    inside.text(&self.s[self.i..self.i + n]);
                    self.i += n;
                }
            }
        }
        self.i = (self.i + 1).min(self.s.len());
        self.depth -= 1;
        let text = match (default, inside.parts.as_slice()) {
            (Some(_), [Part::Text(t)]) => Some(t.clone()),
            _ => None,
        };
        w.parts.push(Part::Var(name, text));
        w.parts.extend(inside.parts.into_iter().filter(|p| matches!(p, Part::Sub(_) | Part::Proc(_))));
    }

    /// Past arithmetic, after its two opening parentheses; a substitution in it runs. False when they
    /// aren't closed by two in a row: it isn't arithmetic then.
    fn arithmetic(&mut self, w: &mut Word) -> bool {
        let mut open = 2;
        let mut one = None;
        if self.depth >= MAX_DEPTH {
            self.give_up();
        }
        self.depth += 1;
        while !self.end() && open > 0 {
            match self.at(0) {
                b'(' => open += 1,
                b')' => {
                    open -= 1;
                    if open == 1 {
                        one = Some(self.i);
                    }
                }
                b'\n' => self.line += 1,
                b'\'' | b'"' | b'$' | b'`' | b'\\' => {
                    let mut x = Word::default();
                    self.piece(&mut x);
                    w.parts.extend(x.parts.into_iter().filter(|p| matches!(p, Part::Sub(_) | Part::Proc(_))));
                    continue;
                }
                _ => {}
            }
            self.i += 1;
        }
        self.depth -= 1;
        open > 0 || one.is_some_and(|one| one + 2 == self.i)
    }

    /// The commands between two backquotes, in which a backslash escapes $, ` and itself.
    fn backquoted(&mut self, w: &mut Word) {
        self.i += 1;
        let line = self.line;
        let mut t = String::new();
        let mut rest = self.s[self.i..].chars().peekable();
        while let Some(c) = rest.next() {
            self.i += c.len_utf8();
            match c {
                '`' => break,
                '\\' if rest.peek().is_some_and(|n| matches!(n, '`' | '\\' | '$')) => {
                    self.i += 1;
                    t.extend(rest.next());
                }
                c => {
                    self.line += usize::from(c == '\n');
                    t.push(c);
                }
            }
        }
        if self.depth >= MAX_DEPTH {
            return self.give_up();
        }
        let mut r = Reader::new(&t, line, self.depth + 1, self.open);
        let p = r.list(false);
        self.deep |= r.deep;
        w.parts.push(Part::Sub(p));
    }

    /// `$'...'`, after the quote: with C's escapes, a way to write a word so that it can't be read.
    fn escaped(&mut self, w: &mut Word) {
        while !self.end() {
            let rest = &self.s[self.i..];
            let n = rest.find(['\'', '\\']).unwrap_or(rest.len());
            w.text(&rest[..n]);
            self.line += rest[..n].matches('\n').count();
            self.i += n;
            if self.at(0) != b'\\' {
                self.i = (self.i + 1).min(self.s.len());
                return;
            }
            self.i += 1;
            let number = |r: &Reader, skip: usize, most: usize, radix: u32| {
                let d: String = r.s.as_bytes()[(r.i + skip).min(r.s.len())..].iter().take(most).map(|c| *c as char).take_while(|c| c.is_digit(radix)).collect();
                (d.len(), u32::from_str_radix(&d, radix).ok().and_then(char::from_u32))
            };
            let (skip, (n, c)) = match self.at(0) {
                b'x' => (1, number(self, 1, 2, 16)),
                b'u' => (1, number(self, 1, 4, 16)),
                b'0'..=b'7' => (0, number(self, 0, 3, 8)),
                b'n' | b't' | b'r' => (1, (0, Some(' '))),
                _ => {
                    let c = self.s[self.i..].chars().next();
                    (c.map_or(0, char::len_utf8), (0, c))
                }
            };
            w.text(c.unwrap_or('\u{FFFD}').encode_utf8(&mut [0; 4]));
            self.i = (self.i + skip + n).min(self.s.len());
        }
    }
}

// ------------------------------------------------------------------------------- judging

/// Something found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sign {
    /// It leaves little doubt; otherwise it is for review.
    pub sure: bool,
    /// The line of the text it is on, from 1.
    pub line: usize,
    pub what: &'static str,
}

/// The signs, in words the panel has always used for them.
pub const TEMPORARY: &str = "runs something from a temporary directory (/tmp, /var/tmp, /dev/shm)";
pub const DOWNLOADS: &str = "downloads something and runs it straight away (curl or wget into a shell)";
pub const DECODES: &str = "decodes base64 to run it: a way to hide a command";
pub const DECODES_TEXT: &str = "decodes text and runs it: a way to hide a command";
pub const REVERSE: &str = "has the shape of a reverse shell (/dev/tcp, nc -e, an interactive shell redirected)";
pub const HIDDEN: &str = "uses a hidden directory or file (a name starting with a dot)";
const TOO_DEEP: &str = "is nested too deep to be judged to its end: what follows is out of sight";

/// Hidden directories that hold toolchains and their programs: in a script, running something from
/// one is no sign.
const TOOLCHAINS: [&str; 33] = [
    ".acme.sh", ".asdf", ".bun", ".cache", ".cargo", ".composer", ".deno", ".docker", ".dotnet", ".fzf", ".gem", ".go", ".goenv", ".jenv", ".krew", ".krew-plugins", ".linuxbrew", ".nix-profile", ".nodenv", ".npm", ".npm-global",
    ".nvm", ".oh-my-zsh", ".opencode", ".phpenv", ".poetry", ".pyenv", ".rbenv", ".rvm", ".sdkman", ".venv", ".volta", ".yarn",
];

/// What a command writes, or a variable or a file holds, as far as it matters: whoever runs it.
/// Those that say more come later.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Flow {
    /// The script's own text, or a file.
    Text,
    /// What another program printed.
    Program,
    /// Decoded: for certain a way to hide it, or not; from base64 or another way.
    Decoded { sure: bool, base64: bool },
    /// Downloaded: from where only an intruder would, or not.
    Fetched { sure: bool },
}

/// A word with what is known filled in.
#[derive(Clone, Debug, Default)]
struct Arg {
    text: String,
    flow: Option<Flow>,
    /// The same of what it begins with: a string that starts with a download runs it, one that has a
    /// decoded password somewhere in it doesn't.
    leads: Option<Flow>,
    /// `<(...)`: a file with what those commands write.
    proc: bool,
}

/// What a command gets from the one before it, and gives to the next.
#[derive(Clone, Default)]
struct Io {
    flow: Option<Flow>,
    /// It comes from another machine as it is typed there.
    net: bool,
    /// The text itself, where the script has it.
    text: Option<String>,
}

/// A shell that hands on what somebody types to it: its line, and whether it is interactive.
type Open = Option<(usize, bool)>;

/// What is known of a variable.
#[derive(Clone, Default)]
struct Var {
    text: Option<String>,
    flow: Option<Flow>,
}

/// The longest value kept for a variable, and the longest word made with them.
const VALUE_MAX: usize = 1024;
/// The most kept of the directory the script is in, which goes in front of each `./x` after it.
const CD_MAX: usize = 256;
const WORD_MAX: usize = 4 * VALUE_MAX;

/// Walks a script in the order of its lines, as if every command in it ran.
struct Judge {
    signs: Vec<Sign>,
    /// Signs that count only if this function is called.
    held: Vec<(String, Sign)>,
    vars: HashMap<String, Var>,
    files: HashMap<String, Flow>,
    /// Files and folders under the temporary directories that the script itself filled.
    made: HashSet<String>,
    cd: String,
    /// Descriptors that are open to another machine.
    sockets: HashSet<String>,
    called: HashSet<String>,
    functions: Vec<String>,
    /// A checksum or a signature was checked.
    verified: bool,
    /// In an alias: nothing runs it by itself.
    aliased: bool,
    /// The names toolchains have are no sign.
    toolchains: bool,
    /// Strings run as commands inside each other, and compound commands.
    depth: usize,
    open: usize,
    /// How much more text inside the text is read.
    fuel: usize,
    /// The line commands inside a string count for.
    line: Option<usize>,
}

/// The first of a script's or a command's [`JUDGED`] bytes, judged. `toolchains`: in a script a
/// toolchain's hidden directory is no sign.
pub fn judge(text: &str, toolchains: bool) -> Vec<Sign> {
    let mut j = Judge {
        signs: Vec::new(),
        held: Vec::new(),
        vars: HashMap::new(),
        files: HashMap::new(),
        made: HashSet::new(),
        cd: String::new(),
        sockets: HashSet::new(),
        called: HashSet::new(),
        functions: Vec::new(),
        verified: false,
        aliased: false,
        toolchains,
        depth: 0,
        open: 0,
        fuel: 4 * JUDGED,
        line: None,
    };
    let mut r = Reader::new(start_of(text), 1, 0, 0);
    let script = r.list(false);
    let deep = r.deep.then_some(r.line);
    j.pipelines(&script, &Io::default());
    let called = std::mem::take(&mut j.called);
    let held = std::mem::take(&mut j.held);
    j.signs.extend(held.into_iter().filter(|(f, _)| called.contains(f)).map(|(_, s)| s));
    if let Some(line) = deep {
        j.signs.push(Sign { sure: false, line, what: TOO_DEEP });
    }
    j.signs.sort_by_key(|s| (!s.sure, s.line));
    let mut seen = HashSet::new();
    j.signs.retain(|s| seen.insert((s.line, s.what)));
    j.signs
}

/// A umask that a start-up file of the shells sets.
#[derive(Debug, PartialEq)]
pub struct Umask {
    pub line: usize,
    /// In octal digits.
    pub value: String,
    /// Whoever reads the file has another one from here on than before, in any case. Else it depends: it stands in
    /// an if, a loop, a function or braces, after && or ||, or after a return.
    pub all: bool,
}

/// The umasks that a start-up file sets, in its order. An if with an else that sets one in each of its branches
/// (RHEL 8's /etc/profile) does so for everybody: `all` stands at the first of them. Not those set in
/// parentheses, a pipe or $( ), which end with that, or in the background; nor any that isn't written in digits.
pub fn umasks(text: &str) -> Vec<Umask> {
    // Whether everybody has another umask after these commands. `left`: some don't get as far as the next one
    fn walk(list: &[Pipeline], left: &mut bool, out: &mut Vec<Umask>) -> bool {
        let mut set = false;
        for p in list {
            match p.as_slice() {
                [Node::Simple(c)] => match c.words.first().and_then(Word::plain) {
                    Some("return" | "exit") => *left = true,
                    Some("umask") if !c.background => {
                        let digits = |w: &Word| match w.parts.as_slice() {
                            [Part::Text(t)] if (1..=4).contains(&t.len()) && t.bytes().all(|b| matches!(b, b'0'..=b'7')) => Some(format!("{t:0>3}")),
                            _ => None,
                        };
                        if let Some(value) = c.words.last().and_then(digits) {
                            let all = !(c.or || c.and || *left);
                            set |= all;
                            out.push(Umask { line: c.line, value, all });
                        }
                    }
                    _ => {}
                },
                [Node::Group { kind, body, arms, function, .. }] if *kind != Kind::Paren => {
                    let (from, before) = (out.len(), *left);
                    let mut all = !arms.is_empty() && !after_and(body);
                    let starts = if arms.is_empty() { &[0][..] } else { arms };
                    for (a, b) in starts.iter().zip(starts.iter().skip(1).chain([&body.len()])) {
                        let mut gone = before;
                        all &= walk(&body[*a..*b], &mut gone, out);
                        // (a function's return is its own)
                        *left |= gone && function.is_none();
                    }
                    for (n, u) in out[from..].iter_mut().enumerate() {
                        u.all = all && n == 0;
                    }
                    set |= all;
                }
                _ => {}
            }
        }
        set
    }
    // Whether the first command of these runs only after another one: && and || are noted with that
    fn after_and(list: &[Pipeline]) -> bool {
        match list.first().and_then(|p| p.first()) {
            Some(Node::Simple(c)) => c.or || c.and,
            Some(Node::Group { body, .. }) => after_and(body),
            None => false,
        }
    }
    let mut out = Vec::new();
    // (what is cut in the middle of a line would be another command: `umask 02` of `umask 027`)
    let start = start_of(text);
    let whole = if start.len() < text.len() { start.rfind('\n').map_or("", |i| &start[..i]) } else { start };
    walk(&Reader::new(whole, 1, 0, 0).list(false), &mut false, &mut out);
    out
}

/// The host of a URL, and whether anybody on the way could change what comes from it, or nobody
/// says whose it is: plain HTTP or FTP, a bare public address, a site for pasted text. A name or an
/// address of the local network isn't, whatever the scheme.
fn odd_source(url: &str) -> bool {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    let name = if host.starts_with('[') { host.trim_start_matches('[').split(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") }.to_ascii_lowercase();
    if name.is_empty() || name.contains(['$', '(', '{']) {
        return false;
    }
    if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(a) => !(a.is_private() || a.is_loopback() || a.is_link_local()),
            std::net::IpAddr::V6(a) => !(a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80),
        };
    }
    // a number of its own is an address too (http://3405803785/)
    if name.bytes().all(|c| c.is_ascii_digit()) {
        return true;
    }
    const LOCAL: [&str; 11] = [".local", ".lan", ".internal", ".intranet", ".intra", ".corp", ".home", ".localdomain", ".home.arpa", ".private", ".localhost"];
    if !name.contains('.') || LOCAL.iter().any(|l| name.ends_with(l)) {
        return false;
    }
    const PASTED: [&str; 12] = ["pastebin.com", "paste.ee", "paste.rs", "hastebin.com", "ix.io", "termbin.com", "0x0.st", "transfer.sh", "bashupload.com", "temp.sh", "file.io", "oshi.at"];
    !scheme.eq_ignore_ascii_case("https") || name.ends_with(".onion") || name.contains(".tor2web") || PASTED.iter().any(|p| name == *p || name.ends_with(&format!(".{p}")))
}

/// What a curl or wget command does: whether its source is odd, the files it saves, and whether it
/// writes to its output.
fn fetches(prog: &str, args: &[Arg], cd: &str) -> (bool, Vec<String>, bool) {
    let curl = prog != "wget";
    let mut urls: Vec<&str> = Vec::new();
    let (mut saved, mut dir, mut remote, mut out) = (Vec::new(), cd.to_string(), false, false);
    let mut i = 1;
    let value = |i: &mut usize, own: &str| -> String {
        if !own.is_empty() {
            return own.trim_start_matches('=').to_string();
        }
        *i += 1;
        args.get(*i).map(|a| a.text.clone()).unwrap_or_default()
    };
    while let Some(a) = args.get(i) {
        let t = a.text.as_str();
        if let Some(l) = t.strip_prefix("--") {
            let (name, own) = l.split_once('=').map_or((l, None), |(n, v)| (n, Some(v)));
            match name {
                "output" | "output-document" => saved.push(own.map_or_else(|| value(&mut i, ""), str::to_string)),
                "directory-prefix" | "output-dir" => dir = own.map_or_else(|| value(&mut i, ""), str::to_string),
                "remote-name" | "remote-name-all" => remote = true,
                "url" => {
                    if own.is_none() {
                        i += 1;
                    }
                    urls.extend(own.or_else(|| args.get(i).map(|a| a.text.as_str())));
                }
                "header" | "user" | "data" | "data-raw" | "data-binary" | "request" | "user-agent" | "max-time" | "connect-timeout" | "retry" | "retry-delay" | "write-out" | "proxy" | "cacert" | "cert" | "key" | "form" | "referer" | "interface" | "resolve" | "config" | "timeout" | "tries" | "post-data" | "password"
                    if own.is_none() =>
                {
                    i += 1;
                }
                _ => {}
            }
        } else if t.len() > 1 && t.starts_with('-') {
            for (n, c) in t.char_indices().skip(1) {
                let own = &t[n + c.len_utf8()..];
                match c {
                    'o' if curl => saved.push(value(&mut i, own)),
                    'O' if curl => {
                        remote = true;
                        continue;
                    }
                    'O' => saved.push(value(&mut i, own)),
                    'P' if !curl => dir = value(&mut i, own),
                    'H' | 'u' | 'd' | 'X' | 'A' | 'e' | 'm' | 'w' | 'x' | 'b' | 'c' | 'F' | 'T' | 'K' | 'r' | 'E' | 'U' | 'y' | 'Y' | 'z' | 'C' | 'P' | 'Q' | 't' | 'D' if curl => {
                        value(&mut i, own);
                    }
                    'o' | 'a' | 'U' | 't' | 'T' | 'w' | 'Q' | 'e' | 'i' | 'B' | 'A' | 'R' | 'D' | 'I' | 'X' | 'l' if !curl => {
                        value(&mut i, own);
                    }
                    _ => continue,
                }
                break;
            }
        } else if t != "-" {
            urls.push(t);
        }
        i += 1;
    }
    let file = |p: &str| if p.starts_with('/') || dir.is_empty() { p.to_string() } else { format!("{}/{p}", dir.trim_end_matches('/')) };
    let named = !saved.is_empty();
    saved.retain(|p| {
        let shown = matches!(p.as_str(), "-" | "/dev/stdout" | "/dev/fd/1");
        out |= shown;
        !shown && p != "/dev/null"
    });
    let mut paths: Vec<String> = saved.iter().map(|p| file(p)).collect();
    if remote || (!curl && !named) {
        paths.extend(urls.iter().take(16).map(|u| file(base(u.split(['?', '#']).next().unwrap_or(u)))));
    } else if curl && !named {
        out = true;
    }
    (urls.iter().any(|u| odd_source(u)), paths, out)
}

/// Whether a netcat's operands name a socket file of this machine (cloud-init's units run what
/// `nc -U /run/cloud-init/share/x.sock` says): nothing but paths, and the seconds -w and -q want.
fn local_socket(args: &[Arg]) -> bool {
    let (mut before, mut unix, mut path) = ("", false, false);
    for w in args.iter().skip(1).map(|a| a.text.as_str()) {
        if w == "--unixsock" || (w.starts_with('-') && !w.starts_with("--") && !w.contains('x')) {
            unix |= w == "--unixsock" || w.contains('U');
        } else if w.starts_with('/') {
            path = true;
        } else if !(before.ends_with(['w', 'q']) && w.bytes().all(|b| b.is_ascii_digit())) {
            return false;
        }
        before = w;
    }
    unix && path
}

/// What an interpreter's program in one piece of text does, as far as it matters: it connects and
/// starts a shell, runs what it downloads, or what it decodes.
fn inline_code(code: &str) -> Option<&'static str> {
    let c = code.to_ascii_lowercase();
    let any = |v: &[&str]| v.iter().any(|x| c.contains(x));
    let runs = any(&["exec(", "eval(", "eval ", "exec ("]);
    if any(&["socket", "/inet/tcp/", "fsockopen", "net.connect", "ztcp"]) && any(&["/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "sh -i", "pty.spawn", "dup2", "\"sh\"", "'sh'", "\"bash\"", "'bash'", "|& getline", "sh <&", "system$_"]) {
        return Some(REVERSE);
    }
    if runs && any(&["b64decode", "base64_decode", "decode_base64", "from_base64", "frombase64", "'base64'", "\"base64\"", "unhexlify", "fromhex"]) {
        return Some(DECODES);
    }
    (runs && any(&["urlopen", "requests.get", "lwp::", "file_get_contents('http", "file_get_contents(\"http", "http.get(", "open-uri"])).then_some(DOWNLOADS)
}

impl Judge {
    fn sign(&mut self, sure: bool, line: usize, what: &'static str) {
        if !sure && self.aliased {
            return;
        }
        let s = Sign { sure, line: self.line.unwrap_or(line), what };
        match self.functions.last() {
            Some(f) if !sure => self.held.push((f.clone(), s)),
            _ => self.signs.push(s),
        }
    }

    /// What it means that `flow` runs.
    fn ran(&mut self, flow: Option<Flow>, line: usize) {
        match flow {
            Some(Flow::Fetched { sure }) if sure || !self.verified => self.sign(sure && !self.verified, line, DOWNLOADS),
            Some(Flow::Decoded { sure, base64 }) => self.sign(sure, line, if base64 { DECODES } else { DECODES_TEXT }),
            _ => {}
        }
    }

    /// Commands one after the other; what they write together.
    fn pipelines(&mut self, v: &[Pipeline], input: &Io) -> Io {
        let mut out = Io::default();
        for p in v {
            let o = self.pipeline(p, input);
            out.flow = out.flow.max(o.flow);
            out.net |= o.net;
            if let Some(t) = o.text.filter(|t| t.len() + out.text.as_ref().map_or(0, String::len) < WORD_MAX) {
                match &mut out.text {
                    Some(all) => {
                        all.push('\n');
                        all.push_str(&t);
                    }
                    None => out.text = Some(t),
                }
            }
        }
        out
    }

    fn pipeline(&mut self, p: &[Node], input: &Io) -> Io {
        let mut io = input.clone();
        // a shell that reads what isn't in the script, and hands on what it says
        let mut shell: Open = None;
        for n in p {
            let (o, talks) = match n {
                Node::Simple(c) => {
                    let mut open = None;
                    let r = self.simple(c, &io, &mut open);
                    // and what the other side says comes back to it by way of a file
                    let back = c.redirects.iter().any(|r| r.op.starts_with('>') && r.to.plain() != Some("/dev/null"));
                    if let Some((line, _)) = shell.filter(|(_, interactive)| r.1 && (back || *interactive)) {
                        self.sign(true, line, REVERSE);
                    }
                    shell = shell.or(open);
                    r
                }
                Node::Group { body, redirects, function, .. } => {
                    let mut from = io.clone();
                    let line = first_line(body);
                    for r in redirects {
                        let to = self.redirect(r);
                        if self.is_socket(&to.text) {
                            // done < /dev/tcp/HOST/PORT, or <&5
                            from.net |= r.op.starts_with('<');
                        }
                        if r.here.is_some() || r.op == "<" || r.op == "<<<" {
                            from = Io { flow: to.flow.or(Some(Flow::Text)), net: from.net, text: None };
                        }
                    }
                    if from.net && runs_what_it_reads(body) {
                        self.sign(true, line, REVERSE);
                    }
                    let own = self.cd.clone();
                    self.open += 1;
                    if let Some(f) = function {
                        self.functions.push(f.clone());
                    }
                    let mut o = self.pipelines(body, &from);
                    self.open -= 1;
                    if function.is_some() {
                        self.functions.pop();
                        self.cd = own;
                        o = Io::default();
                    }
                    let mut o = self.written(redirects, o);
                    let net = std::mem::take(&mut o.net);
                    (o, net)
                }
            };
            io = Io { net: talks, ..o };
        }
        io
    }

    /// The value of a word; the commands in it are judged on the way.
    fn arg(&mut self, w: &Word) -> Arg {
        let mut a = Arg::default();
        for p in &w.parts {
            let start = a.text.trim_start().is_empty();
            match p {
                Part::Text(t) => a.text.push_str(t),
                Part::Var(name, default) => {
                    let known = self.vars.get(name).filter(|v| v.text.is_some() || v.flow.is_some());
                    a.flow = a.flow.max(known.and_then(|v| v.flow));
                    match known.and_then(|v| v.text.as_ref()).or(default.as_ref()) {
                        Some(t) if a.text.len() + t.len() <= WORD_MAX => a.text.push_str(t),
                        _ => {
                            a.text.push('$');
                            a.text.push_str(name);
                        }
                    }
                }
                Part::Sub(v) => {
                    let o = self.substituted(v);
                    a.flow = a.flow.max(o.flow);
                    match o.text.filter(|t| a.text.len() + t.len() <= WORD_MAX) {
                        Some(t) => a.text.push_str(t.trim_end_matches('\n')),
                        None => a.text.push_str("$()"),
                    }
                }
                Part::Proc(v) => {
                    let o = self.substituted(v);
                    a.flow = a.flow.max(o.flow);
                    a.proc = true;
                    a.text.push_str("<()");
                }
            }
            if start {
                a.leads = a.flow;
            }
        }
        a
    }

    /// The commands of a substitution.
    fn substituted(&mut self, v: &[Pipeline]) -> Io {
        self.depth += 1;
        let o = self.pipelines(v, &Io::default());
        self.depth -= 1;
        o
    }

    fn redirect(&mut self, r: &Redirect) -> Arg {
        match &r.here {
            Some(w) => self.arg(&w.borrow()),
            None => self.arg(&r.to),
        }
    }

    /// Whether this is where another machine is: /dev/tcp/HOST/PORT, or a descriptor opened to it.
    fn is_socket(&self, to: &str) -> bool {
        to.starts_with("/dev/tcp/") || to.starts_with("/dev/udp/") || self.sockets.contains(to.trim_end_matches('-'))
    }

    /// `p`, seen from the directory the script is in.
    fn path(&self, p: &str) -> String {
        let own = p.trim_start_matches("./");
        if p.starts_with(['/', '$', '~']) || self.cd.is_empty() { own.to_string() } else { format!("{}/{own}", self.cd.trim_end_matches('/')) }
    }

    /// What is written goes into a file where a redirection says so.
    fn written(&mut self, redirects: &[Redirect], mut out: Io) -> Io {
        for r in redirects.iter().filter(|r| r.op.contains('>') && r.op != "<>" && matches!(r.fd.as_str(), "" | "1")) {
            let to = self.arg(&r.to).text;
            if to.bytes().all(|c| c.is_ascii_digit() || c == b'-') {
                continue;
            }
            self.saved(&to, &out);
            out = Io::default();
        }
        out
    }

    /// `io` is saved in the file `to`.
    fn saved(&mut self, to: &str, io: &Io) {
        let to = self.path(to);
        if let Some(f) = io.flow.filter(|f| *f > Flow::Program) {
            self.files.insert(to.clone(), f);
        } else {
            self.files.remove(&to);
            // a line for cron, or for a file a shell reads by itself, runs later
            let (_, name) = to.rsplit_once('/').unwrap_or(("", &to));
            if let Some(t) = io.text.as_deref().filter(|_| to.starts_with("/etc/cron") || to.starts_with("/var/spool/cron") || to.starts_with("/etc/profile") || matches!(name, ".bashrc" | ".profile" | ".bash_profile" | ".zshrc" | "rc.local")) {
                self.scheduled(t);
            }
        }
        self.make(&to);
    }

    /// The script puts something at `p`: what it runs from there is its own.
    fn make(&mut self, p: &str) {
        if TEMP.iter().any(|t| p.starts_with(t)) {
            self.made.insert(p.trim_end_matches('/').to_string());
        }
    }

    /// Lines of a crontab: the command after the five times or @reboot (and the user).
    fn scheduled(&mut self, text: &str) {
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let mut rest = l;
            let mut skip = if l.starts_with('@') { 1 } else if l.starts_with(|c: char| c.is_ascii_digit() || c == '*') { 5 } else { 0 };
            while skip > 0 {
                rest = rest.split_once(char::is_whitespace).map_or("", |(_, r)| r.trim_start());
                skip -= 1;
            }
            self.nested(rest);
            // /etc/cron.d has the user first
            if rest.len() < l.len() && let Some((_, r)) = rest.split_once(char::is_whitespace) {
                self.nested(r);
            }
        }
    }

    /// A string that is run as commands.
    fn nested(&mut self, text: &str) -> Io {
        if self.depth >= MAX_DEPTH || self.fuel < text.len() {
            self.sign(false, 1, TOO_DEEP);
            return Io::default();
        }
        self.fuel -= text.len();
        self.depth += 1;
        let mut r = Reader::new(text, 1, self.depth, self.open);
        let script = r.list(false);
        if r.deep {
            self.sign(false, 1, TOO_DEEP);
        }
        let o = self.pipelines(&script, &Io::default());
        self.depth -= 1;
        o
    }

    /// A file that runs: `read` when the shell only reads it in (`. FILE`).
    fn run_file(&mut self, a: &Arg, line: usize, read: bool) {
        if a.proc {
            return self.ran(a.flow, line);
        }
        if a.text.is_empty() || a.text.starts_with('-') {
            return;
        }
        let p = self.path(&a.text);
        if let Some(f) = self.files.get(&p).copied() {
            return self.ran(Some(f), line);
        }
        let hidden = p.split('/').any(|c| c.len() > 1 && c.starts_with('.') && c != ".." && !USUAL_DOT.contains(&c) && !c.starts_with(".config"));
        if TEMP.iter().any(|t| p.starts_with(t)) {
            let parents = std::iter::successors(Some(p.as_str()), |p| p.rsplit_once('/').map(|(d, _)| d));
            let own = parents.take(32).any(|d| self.made.contains(d));
            self.sign(!read && (hidden || !own), line, TEMPORARY);
        } else if hidden && p.starts_with('/') && !(self.toolchains && p.split('/').any(|c| TOOLCHAINS.contains(&c))) {
            self.sign(false, line, HIDDEN);
        }
    }

    /// One command. `open`: the line, when it is a shell that hands on what somebody types to it.
    /// Its output, and whether that is another machine's.
    fn simple(&mut self, c: &Simple, input: &Io, open: &mut Open) -> (Io, bool) {
        let line = self.line.unwrap_or(c.line);
        let mut input = input.clone();
        let mut args: Vec<Arg> = Vec::new();
        for (i, w) in c.words.iter().enumerate() {
            let a = self.arg(w);
            // an unquoted variable is as many words as it holds; {a,b} is two, and names a command
            // where nobody looks for one
            if !w.quoted && a.text.contains(' ') {
                args.extend(a.text.split_whitespace().map(|t| Arg { text: t.into(), ..a.clone() }));
            } else if i == 0 && !w.quoted && a.text.len() > 2 && a.text.starts_with('{') && a.text.ends_with('}') && a.text.contains(',') {
                args.extend(a.text[1..a.text.len() - 1].split(',').map(|t| Arg { text: t.into(), ..Default::default() }));
            } else {
                args.push(a);
            }
        }
        let mut redirects: Vec<(&Redirect, Arg)> = Vec::new();
        for r in &c.redirects {
            let to = self.redirect(r);
            redirects.push((r, to));
        }
        for (name, w) in &c.sets {
            let a = self.arg(w);
            self.set(name, a);
        }
        for (r, to) in &redirects {
            if r.here.is_some() || r.op == "<<<" {
                input = Io { flow: to.flow.or(Some(Flow::Text)), net: false, text: Some(to.text.clone()) };
            } else if r.op == "<" && !self.is_socket(&to.text) {
                let f = if to.proc { to.flow } else { self.files.get(&self.path(&to.text)).copied() };
                input = Io { flow: f.or(Some(Flow::Text)), net: false, text: None };
            }
        }
        // the descriptors that go to another machine, and whether standard input is one
        let sockets: Vec<&(&Redirect, Arg)> = redirects.iter().filter(|(_, to)| self.is_socket(&to.text)).collect();
        let from_net = sockets.iter().any(|(r, _)| (r.op.starts_with('<') && matches!(r.fd.as_str(), "" | "0")) || r.fd == "0")
            || (!sockets.is_empty() && redirects.iter().any(|(r, to)| (r.fd == "0" || (r.fd.is_empty() && r.op == "<&")) && matches!(r.op, ">&" | "<&") && (to.text == "1" || self.is_socket(&to.text))));
        let to_net = !sockets.is_empty();
        if from_net {
            input.net = true;
        }
        let Some(first) = args.first() else {
            // assignments alone; a redirection alone opens what it names, or empties a file
            let o = self.written(&c.redirects, Io::default());
            return (o, false);
        };
        if let Some(f) = Some(first.text.clone()).filter(|f| !f.is_empty() && self.functions.last() != Some(f)) {
            self.called.insert(f);
        }
        // exec 5<>/dev/tcp/HOST/PORT, exec {fd}<>...
        if first.text == "exec" && args.len() == 1 {
            for (r, _) in &sockets {
                match r.fd.trim_matches(['{', '}']) {
                    "" => drop(self.sockets.insert(if r.op.starts_with('<') { "0" } else { "1" }.into())),
                    // a number, or a variable that holds it
                    fd => self.sockets.extend([fd.to_string(), format!("${fd}")]),
                }
            }
        }
        if first.text == "for" && args.len() > 3 {
            let (name, value) = (args[1].text.clone(), args[3].clone());
            self.set(&name, value);
        }
        // a shell started by something that isn't followed here
        if to_net && args[1..].iter().any(|x| SHELLS[..6].contains(&base(&x.text))) && args.iter().any(|x| x.text == "-i") {
            self.sign(true, line, REVERSE);
        }
        // of `cd A || cd B` the first is taken to work
        if c.or && first.text == "cd" && !self.cd.is_empty() {
            return (Io::default(), false);
        }
        let mut out = Io::default();
        let mut talks = false;
        for a in unwrapped(&args, 0) {
            let (o, t) = self.program(&a, line, &input, (to_net, from_net), open);
            out = o;
            talks |= t;
        }
        let out = self.written(&c.redirects, out);
        (out, talks)
    }

    fn set(&mut self, name: &str, a: Arg) {
        let known = !a.text.contains('$') && !a.proc && a.text.len() <= VALUE_MAX;
        self.vars.insert(name.into(), Var { text: known.then_some(a.text), flow: a.flow });
    }

    /// The program `a[0]` with its arguments; `net`: whether it writes to another machine, and
    /// reads from one.
    fn program(&mut self, a: &[Arg], line: usize, input: &Io, net: (bool, bool), open: &mut Open) -> (Io, bool) {
        let Some(first) = a.first() else { return (Io::default(), false) };
        let prog = base(&first.text).to_string();
        let bare = prog.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        let printed = Io { flow: Some(Flow::Program), ..Default::default() };
        if first.text.contains('/') {
            self.run_file(first, line, false);
        } else {
            // $(...) as a command, or a variable with one
            self.ran(first.leads, line);
        }
        if SHELLS[..6].contains(&prog.as_str()) || matches!(first.text.as_str(), "$SHELL" | "$BASH") {
            return self.shell(a, line, input, net, open);
        }
        if INTERPRETERS.contains(&bare) && !bare.is_empty() {
            self.interpreter(a, line, input);
            return (printed, false);
        }
        let operands = || a[1..].iter().filter(|x| !x.text.starts_with('-') || x.text == "-");
        match prog.as_str() {
            "source" | "." => {
                if let Some(f) = a.get(1) {
                    self.run_file(f, line, true);
                }
            }
            "eval" => {
                let flow = a.get(1).and_then(|x| x.leads);
                if flow.is_some_and(|f| f > Flow::Program) {
                    self.ran(flow, line);
                } else if input.net {
                    self.sign(true, line, REVERSE);
                } else {
                    let text = a[1..].iter().map(|x| x.text.as_str()).collect::<Vec<_>>().join(" ");
                    return (self.within(&text, line), false);
                }
            }
            "su" | "runuser" | "script" | "flock" => {
                if let Some(i) = a.iter().position(|x| matches!(x.text.as_str(), "-c" | "--command")) {
                    let text = a.get(i + 1).map(|x| x.text.clone()).unwrap_or_default();
                    self.ran(a.get(i + 1).and_then(|x| x.leads), line);
                    return (self.within(&text, line), false);
                }
            }
            "trap" | "watch" | "parallel" => {
                let text = operands().next().map(|x| x.text.clone()).unwrap_or_default();
                self.within(&text, line);
            }
            "alias" => {
                for x in &a[1..] {
                    if let Some((_, v)) = x.text.split_once('=') {
                        let was = std::mem::replace(&mut self.aliased, true);
                        self.within(v, line);
                        self.aliased = was;
                    }
                }
            }
            "export" | "local" | "declare" | "readonly" | "typeset" => {
                for x in &a[1..] {
                    if let Some((n, v)) = x.text.split_once('=') {
                        self.set(n, Arg { text: v.into(), flow: x.flow, leads: x.flow, proc: false });
                    }
                }
            }
            "cd" | "pushd" => {
                if let Some(d) = operands().next().filter(|d| d.text.starts_with('/')) {
                    self.cd = d.text.chars().take(CD_MAX).collect();
                } else if let Some(d) = operands().next().filter(|d| !d.text.starts_with(['$', '~', '-'])) {
                    self.cd = self.path(&d.text).chars().take(CD_MAX).collect();
                } else {
                    self.cd = String::new();
                }
            }
            "echo" | "printf" => {
                let text = a[1..].iter().skip_while(|x| x.text.len() < 4 && x.text.starts_with('-')).map(|x| x.text.as_str()).collect::<Vec<_>>().join(" ").replace("\\n", "\n");
                let flow = a[1..].iter().filter_map(|x| x.flow).max();
                return (Io { flow: flow.or(Some(Flow::Text)), net: false, text: Some(text).filter(|t| t.len() <= WORD_MAX) }, false);
            }
            // these hand on what they get
            "cat" | "tac" | "head" | "tail" | "tee" | "sed" | "tr" | "grep" | "egrep" | "cut" | "sort" | "uniq" | "awk" | "gawk" | "mawk" | "gzip" | "gunzip" | "zcat" | "xz" | "xzcat" | "unxz" | "bzip2" | "bunzip2" | "bzcat" | "zstd" | "zstdcat" | "dos2unix" | "iconv" | "pv" | "sponge" | "rev" | "dd" | "envsubst" => {
                if prog.ends_with("awk") && a[1..].iter().any(|x| inline_code(&x.text) == Some(REVERSE)) {
                    self.sign(true, line, REVERSE);
                }
                if prog == "tee" || prog == "sponge" {
                    for f in operands().map(|x| x.text.clone()).collect::<Vec<_>>() {
                        self.saved(&f, input);
                    }
                }
                let mut io = Io { net: false, ..input.clone() };
                let files: Vec<Flow> = if prog == "cat" || prog.ends_with("cat") { operands().filter_map(|x| if x.proc { x.flow } else { self.files.get(&self.path(&x.text)).copied() }).collect() } else { Vec::new() };
                io.flow = io.flow.max(files.into_iter().max()).or(Some(Flow::Text));
                if prog != "cat" && prog != "tee" {
                    io.text = None;
                }
                // turned round, to be turned back
                if prog == "rev" && io.flow == Some(Flow::Text) {
                    io.flow = Some(Flow::Decoded { sure: true, base64: false });
                }
                return (io, input.net);
            }
            "base64" | "base32" | "openssl" | "xxd" | "uudecode" | "basenc" => {
                let has = |c: char| a[1..].iter().any(|x| (x.text.starts_with('-') && !x.text.starts_with("--") && x.text.contains(c)) || (c == 'd' && x.text.starts_with("--d")));
                let is = |v: &[&str]| a[1..].iter().any(|x| v.contains(&x.text.as_str()));
                let decodes = match prog.as_str() {
                    "openssl" => is(&["-d"]) && is(&["base64", "-base64", "-a"]),
                    "xxd" => has('r'),
                    "uudecode" => true,
                    _ => has('d') || has('D'),
                };
                if prog == "openssl" && is(&["s_client"]) {
                    return (Io { net: true, ..printed }, true);
                }
                if decodes {
                    let given = operands().filter_map(|x| x.flow).max();
                    let sure = match input.flow.max(given) {
                        Some(Flow::Program) => false,
                        Some(Flow::Decoded { sure, .. }) => sure,
                        _ => true,
                    };
                    let out = Io { flow: Some(Flow::Decoded { sure, base64: prog == "base64" || prog == "openssl" }), ..Default::default() };
                    if let Some(i) = a.iter().position(|x| x.text == "-out" || (prog == "uudecode" && x.text == "-o")) {
                        let to = a.get(i + 1).map(|x| x.text.clone()).unwrap_or_default();
                        self.saved(&to, &out);
                        return (Io::default(), false);
                    }
                    return (out, false);
                }
            }
            "curl" | "wget" | "lwp-download" | "lwp-request" | "GET" | "aria2c" | "CURL" | "WGET" => {
                let (sure, files, shown) = fetches(&prog.to_ascii_lowercase(), a, &self.cd.clone());
                let got = Io { flow: Some(Flow::Fetched { sure }), ..Default::default() };
                for f in files {
                    self.saved(&f, &got);
                }
                return (if shown { got } else { Io::default() }, false);
            }
            "sha256sum" | "sha512sum" | "sha1sum" | "shasum" | "md5sum" | "b2sum" => self.verified |= a[1..].iter().any(|x| x.text.starts_with("--c") || (x.text.starts_with('-') && !x.text.starts_with("--") && x.text.contains('c'))),
            "gpg" | "gpgv" | "gpg2" | "cosign" | "minisign" | "signify" | "rpmkeys" | "slsa-verifier" => {
                self.verified |= prog == "gpgv" || a[1..].iter().any(|x| x.text.contains("verify") || matches!(x.text.as_str(), "-V" | "--checksig"));
                return (Io { net: false, ..input.clone() }, false);
            }
            "cp" | "mv" | "install" | "ln" | "rsync" => {
                let v: Vec<String> = operands().map(|x| self.path(&x.text)).collect();
                if let [from @ .., to] = v.as_slice() {
                    for f in from {
                        if let Some(o) = self.files.get(f).copied() {
                            self.files.insert(to.clone(), o);
                            self.files.insert(format!("{}/{}", to.trim_end_matches('/'), base(f)), o);
                        }
                    }
                    self.make(&to.clone());
                }
            }
            "tar" | "unzip" | "git" | "mktemp" | "virtualenv" | "7z" | "cpio" | "make" | "go" | "gcc" | "cc" | "npm" | "pip" | "mkfifo" => {
                for f in a[1..].iter().map(|x| self.path(x.text.trim_start_matches("-C").trim_start_matches("--directory=").trim_start_matches("-d"))).collect::<Vec<_>>() {
                    self.make(&f);
                }
                self.make(&self.cd.clone());
            }
            "crontab" | "at" | "batch" => {
                if let Some(t) = input.text.clone() {
                    self.scheduled(&t);
                }
                if let Some(f) = input.flow {
                    self.ran(Some(f), line);
                }
            }
            "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd" => {
                // -e and ncat's --exec, --sh-exec and -c run a program; OpenBSD's -c is TLS
                let gives = a.iter().enumerate().any(|(i, x)| {
                    let t = x.text.as_str();
                    let next = a.get(i + 1).map_or("", |n| n.text.as_str());
                    t.starts_with("--exec") || t.starts_with("--sh-exec") || (i > 0 && t.starts_with('-') && !t.starts_with("--") && (t.ends_with('e') || (t.ends_with('c') && SHELLS[..6].contains(&base(next.split(' ').next().unwrap_or(""))))))
                });
                if gives {
                    self.sign(true, line, REVERSE);
                }
                // -z only looks whether the port is open
                let talks = !local_socket(a) && !a.iter().any(|x| x.text.starts_with('-') && !x.text.starts_with("--") && x.text.contains('z'));
                return (Io { net: talks, ..printed }, talks);
            }
            "telnet" => return (Io { net: true, ..printed }, true),
            "ztcp" => {
                self.sockets.extend(["$REPLY".to_string(), "REPLY".to_string()]);
            }
            "socat" => {
                let is = |x: &Arg, k: &[&str]| k.iter().any(|k| x.text.get(..k.len()).is_some_and(|t| t.eq_ignore_ascii_case(k)));
                let remote = a[1..].iter().any(|x| is(x, &["tcp", "udp", "openssl", "ssl", "sctp"]));
                let gives = a[1..].iter().filter(|x| is(x, &["exec:", "system:"])).any(|x| {
                    let p = x.text.split_once(':').map_or("", |(_, p)| p).trim_start_matches(['"', '\'']);
                    let p = p.split([' ', ',', '"', '\'']).next().unwrap_or("");
                    SHELLS[..6].contains(&base(p))
                });
                if remote && gives {
                    self.sign(true, line, REVERSE);
                }
                return (Io { net: remote, ..printed }, remote);
            }
            _ => {
                // what a function of the script's own says isn't followed
                return (printed, false);
            }
        }
        (Io::default(), false)
    }

    /// Commands in a string on this line.
    fn within(&mut self, text: &str, line: usize) -> Io {
        let was = self.line.replace(line);
        let o = self.nested(text);
        self.line = was;
        o
    }

    /// sh, bash and the like: what they are given to run.
    fn shell(&mut self, a: &[Arg], line: usize, input: &Io, (to_net, from_net): (bool, bool), open: &mut Open) -> (Io, bool) {
        let printed = Io { flow: Some(Flow::Program), ..Default::default() };
        let (mut interactive, mut i) = (false, 1);
        while let Some(x) = a.get(i) {
            let t = x.text.as_str();
            if t == "-" || t == "--" {
                i += 1;
                break;
            }
            let Some(o) = t.strip_prefix(['-', '+']) else { break };
            if o.starts_with('-') {
                i += 1 + usize::from(matches!(o, "-rcfile" | "-init-file"));
                continue;
            }
            interactive |= o.contains('i');
            if o.contains('c') {
                let code = a.get(i + 1).cloned().unwrap_or_default();
                if to_net && interactive {
                    self.sign(true, line, REVERSE);
                }
                self.ran(code.leads, line);
                // what the string holds is judged with what it gets: `sh -c 'sh'` reads on
                let was = self.line.replace(line);
                let o = self.nested(&code.text);
                self.line = was;
                return (Io { flow: o.flow.or(Some(Flow::Program)), ..o }, false);
            }
            // -s: the program comes on standard input, the rest are its arguments
            if o.contains('s') {
                i = a.len();
                break;
            }
            i += 1 + usize::from(matches!(o, "o" | "O"));
        }
        // to another machine and back: with -i, or its input from there
        if to_net && (interactive || from_net) && a.get(i).is_none() {
            self.sign(true, line, REVERSE);
            return (printed, false);
        }
        if let Some(f) = a.get(i) {
            self.run_file(f, line, false);
            return (printed, false);
        }
        if input.net {
            self.sign(true, line, REVERSE);
        }
        self.ran(input.flow, line);
        match &input.text {
            Some(t) if input.flow == Some(Flow::Text) => {
                self.within(&t.clone(), line);
            }
            _ if interactive || matches!(input.flow, None | Some(Flow::Text)) => *open = Some((line, interactive)),
            _ => {}
        }
        (printed, false)
    }

    /// python, perl and the like.
    fn interpreter(&mut self, a: &[Arg], line: usize, input: &Io) {
        let name = base(&a[0].text);
        // the options after which the program itself stands, and those that take a value
        let (code, valued) = match name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
            "python" | "pypy" => (&['c'][..], &['W', 'X'][..]),
            "perl" => (&['e', 'E'][..], &['M', 'm', 'I'][..]),
            "ruby" => (&['e'][..], &['r', 'I'][..]),
            "php" => (&['r'][..], &['d', 'c'][..]),
            "node" | "nodejs" => (&['e', 'p'][..], &['r'][..]),
            _ => (&['e'][..], &['l'][..]),
        };
        let mut i = 1;
        while let Some(x) = a.get(i) {
            let t = x.text.as_str();
            if t == "-" {
                break;
            }
            let Some(o) = t.strip_prefix('-') else { return self.run_file(x, line, false) };
            if name.starts_with("py") && o.starts_with('m') {
                // python -m venv /tmp/x
                for f in &a[i..] {
                    let p = self.path(&f.text);
                    self.make(&p);
                }
                return;
            }
            let first = o.find(|c| code.contains(&c) || valued.contains(&c));
            match first.filter(|_| !o.starts_with('-')).and_then(|n| Some((n, o[n..].chars().next()?))) {
                Some((n, c)) if code.contains(&c) => {
                    let glued = o.len() > n + 1;
                    self.ran(if glued { x.flow } else { a.get(i + 1).and_then(|x| x.leads) }, line);
                    let all = a[1..].iter().map(|x| x.text.as_str()).collect::<Vec<_>>().join(" ");
                    if let Some(w) = inline_code(&all) {
                        self.sign(true, line, w);
                    }
                    return;
                }
                Some((n, _)) if o.len() == n + 1 => i += 2,
                _ => i += 1,
            }
        }
        if input.net {
            self.sign(true, line, REVERSE);
        }
        self.ran(input.flow, line);
        if let Some(w) = input.text.as_deref().and_then(inline_code) {
            self.sign(true, line, w);
        }
    }
}

/// The line the first command of these is on.
fn first_line(v: &[Pipeline]) -> usize {
    v.iter().flatten().find_map(|n| match n {
        Node::Simple(c) => Some(c.line),
        Node::Group { body, .. } => Some(first_line(body)).filter(|l| *l > 0),
    }).unwrap_or(0)
}

/// Whether a loop runs the lines it reads: `while read l; do eval "$l"; done`, `do $l; done`,
/// `do sh -c "$l"; done`.
fn runs_what_it_reads(body: &[Pipeline]) -> bool {
    fn simple<'n>(v: &'n [Pipeline], out: &mut Vec<&'n Simple>) {
        for n in v.iter().flatten() {
            match n {
                Node::Simple(c) => out.push(c),
                Node::Group { body, .. } => simple(body, out),
            }
        }
    }
    let mut all = Vec::new();
    simple(body, &mut all);
    let names: HashSet<&str> = all.iter().filter(|c| c.words.first().and_then(Word::plain) == Some("read")).flat_map(|c| c.words[1..].iter().filter_map(Word::plain)).filter(|n| !n.starts_with('-')).collect();
    let holds = |w: &Word| w.parts.iter().any(|p| matches!(p, Part::Var(n, _) if names.contains(n.as_str()) || (names.is_empty() && n == "REPLY")));
    all.iter().any(|c| {
        let Some(first) = c.words.first() else { return false };
        let runs = first.plain().is_some_and(|p| p == "eval" || SHELLS[..6].contains(&base(p)));
        holds(first) || (runs && c.words[1..].iter().any(holds))
    })
}

/// The commands a command line comes down to: what sudo, env, nohup, timeout and the others that
/// start another program start, and what find runs. The options of each that take a value are
/// known ([`STARTERS`]).
fn unwrapped(a: &[Arg], depth: usize) -> Vec<Vec<Arg>> {
    let mut at = 0;
    while let Some(first) = a.get(at) {
        let name = base(&first.text);
        if name == "find" && depth < 4 {
            let mut out = vec![a[at..].to_vec()];
            let mut i = at + 1;
            while i < a.len() {
                if matches!(a[i].text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                    let n = a[i + 1..].iter().position(|x| matches!(x.text.as_str(), ";" | "+")).unwrap_or(a.len() - i - 1);
                    out.extend(unwrapped(&a[i + 1..i + 1 + n], depth + 1));
                    i += n;
                }
                i += 1;
            }
            return out;
        }
        // eval's words are put together first; su's command is a string
        let Some((n, valued)) = STARTERS.iter().find(|(n, _)| *n == name && !matches!(*n, "eval" | "su" | "watch" | "run-parts")) else { break };
        if *n == "runuser" && a[at..].iter().any(|x| matches!(x.text.as_str(), "-c" | "--command")) {
            // a command in a string: judged as su's is
            break;
        }
        let mut i = at + 1;
        let mut wait = usize::from(matches!(*n, "timeout" | "chrt" | "taskset" | "flock" | "chroot"));
        while let Some(x) = a.get(i) {
            let t = x.text.as_str();
            if matches!(t, "-c" | "--command") && *n == "flock" {
                return vec![a[at..].to_vec()];
            }
            if *n == "command" && matches!(t, "-v" | "-V") {
                return Vec::new();
            }
            let own = t.len() == 2 && t.starts_with('-') && valued.contains(&t[1..]);
            if own || VALUED.contains(&t) {
                i += 2;
            } else if (t.starts_with('-') && t.len() > 1) || (*n != "exec" && !t.starts_with('/') && t.contains('=') && !t.starts_with('=')) {
                i += 1;
            } else if wait > 0 {
                // timeout 10s CMD, flock FILE CMD, chroot DIR CMD
                wait -= 1;
                i += 1;
            } else {
                break;
            }
        }
        if i >= a.len() {
            // nothing started: exec with redirections, nice alone; busybox's own
            return Vec::new();
        }
        at = i;
    }
    if at < a.len() { vec![a[at..].to_vec()] } else { Vec::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (line, sure) of each sign in a script.
    fn found(t: &str) -> Vec<(usize, bool)> {
        judge(t, true).iter().map(|s| (s.line, s.sure)).collect()
    }

    /// Only a word a shell would run is judged: a case's patterns, an array's elements, the text of
    /// a here-document, a loop's list, a test and a comment are data, wherever they stand on the
    /// line, and what comes after them is read on.
    #[test]
    fn data_is_not_run() {
        for t in [
            "case $1 in\n  /tmp/a) echo a ;;\n  (/tmp/b|/tmp/c) echo b ;;\n  *) echo c\nesac",
            "A=(\n  /tmp/a\n  # and\n  /tmp/b\n)\nB+=(/tmp/c)\nlocal C=(/tmp/d)",
            "cat <<E > /srv/list\n/tmp/a\nE\ncat <<-'E' | sort\n\t/tmp/b\n\tE",
            "for f in /tmp/a \\\n  /tmp/b; do rm -f $f; done",
            "if [ -x /tmp/a ] || [[ -e /tmp/b && $x == @(/tmp/c|/tmp/d) ]]; then echo; fi",
            "# /tmp/a\necho # /tmp/b\nx=/tmp/c",
            "echo \"\n/tmp/a\n\" '\n/tmp/b\n'",
            "(( a < b )) && echo $(( a / b )) ${x:-/tmp/a} ${#y}",
            "flock -n /tmp/a /usr/bin/true; timeout 5 command -v /tmp/b",
        ] {
            assert_eq!(found(t), [], "{t}");
            // and none of it hides what follows
            assert_eq!(found(&format!("{t}\n/tmp/z")).last(), Some(&(t.lines().count() + 1, true)), "{t}");
        }
    }

    /// Where a file runs from a temporary directory: an alarm for one that is just there, a review
    /// for one the script put there or only reads in. The line is the script's own.
    #[test]
    fn what_runs_and_on_which_line() {
        for (t, want) in [
            ("echo\nif true; then\n  /tmp/a &\nfi", vec![(3, true)]),
            ("cd /tmp\n./a", vec![(2, true)]),
            ("cd /tmp || cd /run\n./a", vec![(2, true)]),
            ("X=/tmp/a\n\"$X\"", vec![(2, true)]),
            ("nohup sh /tmp/a", vec![(1, true)]),
            ("find /srv -type d -exec /tmp/a {} \\;", vec![(1, true)]),
            ("echo $(echo; /tmp/a) `/tmp/b`", vec![(1, true)]),
            ("cp /srv/a /tmp/a\n/tmp/a", vec![(2, false)]),
            ("tar -xf /srv/a.tar -C /tmp/b\n/tmp/b/install", vec![(2, false)]),
            (". /tmp/a", vec![(1, false)]),
            ("((/tmp/a); echo)", vec![(1, true)]),
            // in a function: a review only where it is called
            ("f() {\n  . /tmp/a\n}", vec![]),
            ("f() {\n  . /tmp/a\n}\nf", vec![(2, false)]),
            ("function f {\n  /tmp/a\n}", vec![(2, true)]),
            // a hidden directory, but not a toolchain's
            ("/opt/.x/a\n/root/.cargo/bin/a", vec![(1, false)]),
        ] {
            assert_eq!(found(t), want, "{t}");
        }
        assert_eq!(judge("/root/.cargo/bin/a", false).len(), 1, "of a command line it is one to look at");
    }

    /// Which umask everybody gets who reads a start-up file (*), and which only some: a root's own one was taken for
    /// everybody's, and one in parentheses, which nobody has afterwards.
    #[test]
    fn a_umask_counts_for_everybody_only_where_everybody_gets_it() {
        for (t, want) in [
            ("umask 022 # yes\n", "1:022*"),
            ("PATH=/x; umask 27; export PATH", "1:027*"),
            ("umask -S \"0077\" >/dev/null", "1:0077*"),
            ("if [ $UID -gt 199 ] && [ \"`id -gn`\" = \"`id -un`\" ]; then\n    umask 002\nelse\n    umask 022\nfi\n", "2:002* 4:022"),
            ("if a; then umask 027; elif b; then umask 077; else echo; umask 022; fi", "1:027* 1:077 1:022"),
            // not in each branch, or after a condition of its own
            ("if a; then umask 027; elif b; then :; else umask 022; fi", "1:027 1:022"),
            ("x && if a; then umask 027; else umask 022; fi\numask 077", "1:027 1:022 2:077*"),
            ("if a; then\n  if b; then umask 027; else umask 077; fi\nfi", "2:027 2:077"),
            ("if [ \"$(id -u)\" = 0 ]; then\numask 077\nfi", "2:077"),
            ("[ -n \"$PS1\" ] && umask 077\n[ x ] || umask 002", "1:077 2:002"),
            ("[[ a ]] &&\n  umask 077\nb && [[ c ]]\numask 022", "2:077 4:022*"),
            ("f() {\n  umask 077\n  return 0\n}\nf\numask 022", "2:077 6:022*"),
            ("for i in 1; do umask 077; done; { umask 002; }", "1:077 1:002"),
            ("case $- in\n*i*) umask 077 ;;\nesac", "2:077"),
            // what comes after a return is for those who get there
            ("[ \"$(id -u)\" = 0 ] || return\numask 077", "2:077"),
            ("if a; then return 0; fi\numask 077", "2:077"),
            ("(return); umask 077", "1:077*"),
            // gone with the shell it was in, no command, or no digits
            ("(umask 077; mkdir -p ~/.x)\nx=$(umask 077; mktemp)\numask 077 | cat\n( if a; then umask 022; fi )", ""),
            ("umask 077 &\numask 022 && echo\numask 027 &", "2:022*"),
            ("cat <<E\numask 077\nE\necho 'if\numask 077'\n# umask 077\numask\numask $X\numask u=rwx\numask 088\numask 00777", ""),
            // a file that isn't whole
            ("{ a\nelse umask 077", "2:077"),
            ("if a; then umask 077; else", "1:077"),
        ] {
            let found: Vec<String> = umasks(t).iter().map(|u| format!("{}:{}{}", u.line, u.value, if u.all { "*" } else { "" })).collect();
            assert_eq!(found.join(" "), want, "{t}");
        }
        // cut in the middle of its last line, which is left out: `umask 02` is another one than `umask 027`
        let long = format!("umask 022\n{}umask 027\n", " ".repeat(crate::sys::suspect::JUDGED - 18));
        assert_eq!(umasks(&long).iter().map(|u| u.value.as_str()).collect::<Vec<_>>(), ["022"]);
    }

    /// However a script is made, reading it ends soon and doesn't overflow the stack; one nested
    /// deeper than is read says so.
    #[test]
    fn no_script_takes_long() {
        for unit in ["$(", "`", "\\`", "((", "$((", "(", "( ", "{ ", "if ", "${a:-", "\"$(", "<(", "<<E\n", "case x in a) ", "f() { ", "$'\\x", "a=(", "a=$a;", "$a ", "[[ ", "cd /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;./x;", "find -exec ", "env ", "sh -c '", "\u{e9}", "\\", "\"", "'", "a|", "a\n"] {
            // on the small stack a thread has; by the processor's time of that
            let text = unit.repeat(JUDGED / unit.len());
            let (v, took) = std::thread::spawn(move || ((judge(&text, true), umasks(&text)).0, crate::sys::conns::worked())).join().unwrap();
            assert!(took.as_secs() < 10, "{unit:?}: {took:?}");
            if ["$(", "( ", "{ ", "if ", "f() { "].contains(&unit) {
                assert!(v.iter().any(|s| s.what == TOO_DEEP && !s.sure), "{unit:?}: {v:?}");
            }
        }
    }

    /// Everything found in a folder of scripts and units, a line each: to look at what a
    /// distribution ships, or a machine's own. `CTRLPANEL_SCRIPTS=DIR cargo test -- --ignored
    /// --nocapture a_folder_of_scripts`
    #[test]
    #[ignore = "reads the folder CTRLPANEL_SCRIPTS names"]
    fn a_folder_of_scripts() {
        let Some(dir) = std::env::var_os("CTRLPANEL_SCRIPTS") else { return };
        let mut todo = vec![std::path::PathBuf::from(dir)];
        let (mut scripts, mut units, mut alarms, mut reviews) = (0, 0, 0, 0);
        while let Some(p) = todo.pop() {
            if p.is_dir() && !p.is_symlink() {
                todo.extend(std::fs::read_dir(&p).unwrap().flatten().map(|e| e.path()));
                continue;
            }
            let text = String::from_utf8_lossy(&crate::fsys::read_file(&p).unwrap_or_default()).into_owned();
            let name = p.display().to_string();
            let mut say = |sure: bool, at: &str, what: &str| {
                if sure { alarms += 1 } else { reviews += 1 }
                println!("{} {name}{at} {what}", if sure { "ALARM " } else { "review" });
            };
            if name.contains("/systemd/") && !text.starts_with("#!") {
                units += 1;
                for (_, _, cmd) in crate::security::persist::unit_execs(&text) {
                    let (strong, weak) = crate::security::persist::exec_signs(&cmd);
                    strong.iter().for_each(|w| say(true, "", &format!("{w}: {cmd}")));
                    weak.iter().for_each(|w| say(false, "", &format!("{w}: {cmd}")));
                }
            } else {
                scripts += 1;
                for s in judge(&text, true) {
                    say(s.sure, &format!(":{}", s.line), &format!("{}: {}", s.what, text.lines().nth(s.line - 1).unwrap_or("").trim()));
                }
            }
        }
        println!("{scripts} scripts, {units} units: {alarms} alarms, {reviews} for review");
    }
}
