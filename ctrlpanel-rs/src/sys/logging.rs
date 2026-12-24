// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Where this host's logs go and what goes into them: the journal and its settings, the syslog
//! daemon's routing rules, auditd and its rules, logrotate, every log file under /var/log (and
//! any other `.log` file a process has open), and which programs write to the journal. Nothing
//! here reads log contents beyond the journal's metadata fields.
//!
//! | Source | What it says | Reference |
//! |---|---|---|
//! | journald.conf, journald.conf.d | Storage=, Compress=, ForwardToSyslog=, MaxLevelStore=, size limits; their defaults | journald.conf(5) |
//! | /var/log/journal, /run/log/journal | where the journal really is: persistent, or in memory until reboot | journald.conf(5), Storage= |
//! | rsyslog.conf, rsyslog.d | selectors (facility.priority), property filters, `if` filters, actions | rsyslog docs: Filter Conditions, Actions |
//! | syslog-ng.conf | destination, filter and log statements | syslog-ng(8) |
//! | auditd.conf, `auditctl -l` (or audit.rules) | the audit log file, its rotation, the loaded rules | auditd.conf(5), auditctl(8) |
//! | logrotate.conf, logrotate.d | how each file is rotated | logrotate(8) |
//! | /proc/PID/fd | which process has a log file open right now | proc(5) |
//! | `journalctl -b -o json` metadata | which programs log, how much, how severe | journalctl(1), systemd.journal-fields(7) |

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Serialize;
use serde_json::Value;

use crate::security::checks::systemd_conf_value;
use crate::security::{glob_match, Ctx};
use crate::util::sanitize;

// ------------------------------------------------------------------------------- syslog vocabulary

/// Syslog facilities by name, with their codes (RFC 5424 6.2.1) and what uses them.
/// `security` is rsyslog's deprecated alias for `auth`.
pub const FACILITIES: [(&str, u8, &str); 21] = [
    ("kern", 0, "the kernel"),
    ("user", 1, "user programs"),
    ("mail", 2, "the mail system"),
    ("daemon", 3, "system daemons"),
    ("auth", 4, "logins and authentication"),
    ("security", 4, "logins and authentication"),
    ("syslog", 5, "the syslog daemon itself"),
    ("lpr", 6, "printing"),
    ("news", 7, "network news"),
    ("uucp", 8, "UUCP"),
    ("cron", 9, "scheduled jobs (cron, at)"),
    ("authpriv", 10, "private authentication (sudo, su, sshd)"),
    ("ftp", 11, "FTP servers"),
    ("local0", 16, "site-defined (local0)"),
    ("local1", 17, "site-defined (local1)"),
    ("local2", 18, "site-defined (local2)"),
    ("local3", 19, "site-defined (local3)"),
    ("local4", 20, "site-defined (local4)"),
    ("local5", 21, "site-defined (local5)"),
    ("local6", 22, "site-defined (local6)"),
    ("local7", 23, "site-defined (local7)"),
];

/// Priorities by name, most severe first; `warn`, `error` and `panic` are rsyslog's deprecated
/// aliases for warning, err and emerg.
pub const PRIORITIES: [(&str, u8); 11] = [("emerg", 0), ("panic", 0), ("alert", 1), ("crit", 2), ("err", 3), ("error", 3), ("warning", 4), ("warn", 4), ("notice", 5), ("info", 6), ("debug", 7)];

/// A facility's code.
pub fn facility_code(name: &str) -> Option<u8> {
    let n = name.trim().to_ascii_lowercase();
    FACILITIES.iter().find(|(f, _, _)| *f == n).map(|(_, c, _)| *c).or_else(|| n.parse().ok().filter(|c| *c <= 23))
}

/// A facility's name, from its code.
pub fn facility_name(code: u8) -> String {
    FACILITIES.iter().find(|(f, c, _)| *c == code && *f != "security").map_or_else(|| code.to_string(), |(f, _, _)| f.to_string())
}

/// A priority's code.
pub fn priority_code(name: &str) -> Option<u8> {
    let n = name.trim().to_ascii_lowercase();
    PRIORITIES.iter().find(|(p, _)| *p == n).map(|(_, c)| *c).or_else(|| n.parse().ok().filter(|c| *c <= 7))
}

/// A priority's name, from its code.
pub fn priority_name(code: u8) -> &'static str {
    ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"].get(code as usize).copied().unwrap_or("debug")
}

// ------------------------------------------------------------------------------- selectors

/// How one selector term compares a message's priority (rsyslog, Filter Conditions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Cmp {
    /// `fac.prio`: this priority and every more severe one.
    AtLeast(u8),
    /// `fac.=prio`: this priority only.
    Exactly(u8),
    /// `fac.*`: every priority.
    All,
    /// `fac.none`: none of this facility.
    Nothing,
    /// `fac.!prio`: not this priority or a more severe one.
    NotAtLeast(u8),
    /// `fac.!=prio`: not exactly this priority.
    NotExactly(u8),
}

/// One `facilities.priority` term of a selector; `facs` is None for `*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Term {
    /// The facility codes it names, or None for every facility.
    pub facs: Option<Vec<u8>>,
    /// The priority comparison.
    pub cmp: Cmp,
}

/// Parse a traditional selector (`*.*;auth,authpriv.none`, `kern.=warning`, `mail.!err`).
/// None when it isn't one, so other statements aren't taken for selectors.
pub fn parse_selector(sel: &str) -> Option<Vec<Term>> {
    let mut terms = Vec::new();
    for part in sel.split(';').map(str::trim).filter(|p| !p.is_empty()) {
        let (facs, prio) = part.rsplit_once('.')?;
        let facs = if facs.trim() == "*" {
            None
        } else {
            Some(facs.split(',').map(facility_code).collect::<Option<Vec<u8>>>()?)
        };
        let p = prio.trim().to_ascii_lowercase();
        let cmp = if p == "*" {
            Cmp::All
        } else if p == "none" {
            Cmp::Nothing
        } else if let Some(x) = p.strip_prefix("!=") {
            Cmp::NotExactly(priority_code(x)?)
        } else if let Some(x) = p.strip_prefix('!') {
            if x == "*" { Cmp::Nothing } else { Cmp::NotAtLeast(priority_code(x)?) }
        } else if let Some(x) = p.strip_prefix('=') {
            Cmp::Exactly(priority_code(x)?)
        } else {
            Cmp::AtLeast(priority_code(&p)?)
        };
        terms.push(Term { facs, cmp });
    }
    (!terms.is_empty()).then_some(terms)
}

/// Whether a message of this facility and priority passes a selector. Terms apply left to
/// right: a positive term lets matching messages in (it never takes any out, so
/// `*.debug;local6.err` still passes local6.info, as rsyslog documents), `none` and the `!`
/// forms take matching messages back out.
pub fn selector_matches(terms: &[Term], fac: u8, prio: u8) -> bool {
    let mut pass = false;
    for t in terms {
        if t.facs.as_ref().is_some_and(|f| !f.contains(&fac)) {
            continue;
        }
        match t.cmp {
            Cmp::All => pass = true,
            Cmp::AtLeast(p) if prio <= p => pass = true,
            Cmp::Exactly(p) if prio == p => pass = true,
            Cmp::Nothing => pass = false,
            Cmp::NotAtLeast(p) if prio <= p => pass = false,
            Cmp::NotExactly(p) if prio == p => pass = false,
            _ => {}
        }
    }
    pass
}

/// A selector in words: "everything from auth, authpriv", "every facility at err or worse,
/// except mail".
pub fn describe_selector(terms: &[Term]) -> String {
    let facs = |t: &Term| match &t.facs {
        None => "every facility".to_string(),
        Some(v) => v.iter().map(|c| facility_name(*c)).collect::<Vec<_>>().join(", "),
    };
    let (mut yes, mut no) = (Vec::new(), Vec::new());
    for t in terms {
        let f = facs(t);
        match t.cmp {
            Cmp::All | Cmp::AtLeast(7) if t.facs.is_none() => yes.push("everything".to_string()),
            Cmp::All | Cmp::AtLeast(7) => yes.push(format!("everything from {f}")),
            Cmp::AtLeast(0) => yes.push(format!("{f}: emergencies only")),
            Cmp::AtLeast(p) => yes.push(format!("{f} at {} or worse", priority_name(p))),
            Cmp::Exactly(p) => yes.push(format!("{f} at exactly {}", priority_name(p))),
            Cmp::Nothing => no.push(f),
            Cmp::NotAtLeast(p) => no.push(format!("{f} at {} or worse", priority_name(p))),
            Cmp::NotExactly(p) => no.push(format!("{f} at exactly {}", priority_name(p))),
        }
    }
    let mut s = if yes.is_empty() { "nothing".to_string() } else { yes.join("; ") };
    if !no.is_empty() {
        s.push_str(&format!(", except {}", no.join("; ")));
    }
    s
}

// ------------------------------------------------------------------------------- actions

/// What kind of place a rule sends messages to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A file on this host.
    File,
    /// Another host, over the network.
    Remote,
    /// A named pipe.
    Pipe,
    /// The terminals of logged-in users.
    Users,
    /// Nowhere: the message stops here.
    Discard,
    /// The systemd journal.
    Journal,
    /// A program's standard input.
    Program,
    /// Something else (a database, a message queue...).
    Other,
}

/// Where a rule sends messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dest {
    /// The kind of place.
    pub kind: Kind,
    /// The file, host, pipe, users or module.
    pub target: String,
    /// A detail: the protocol, "no sync after each write", a file name built from a template.
    pub note: String,
}

impl Dest {
    /// The destination in one short phrase.
    pub fn label(&self) -> String {
        let t = match self.kind {
            Kind::File => self.target.clone(),
            Kind::Remote => format!("remote {}", self.target),
            Kind::Pipe => format!("pipe {}", self.target),
            Kind::Users => format!("terminals of {}", self.target),
            Kind::Discard => "discarded (stop)".to_string(),
            Kind::Journal => "the journal".to_string(),
            Kind::Program => format!("program {}", self.target),
            Kind::Other => self.target.clone(),
        };
        if self.note.is_empty() { t } else { format!("{t} ({})", self.note) }
    }
}

/// The `name="value"` parameters of a RainerScript object such as `action(...)`.
fn params(body: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let mut rest = body;
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq].trim().trim_start_matches([',', '(']).trim().to_ascii_lowercase();
        let after = rest[eq + 1..].trim_start();
        let (val, next) = if let Some(q) = after.strip_prefix('"') {
            match q.find('"') {
                Some(e) => (&q[..e], &q[e + 1..]),
                None => (q, ""),
            }
        } else {
            let e = after.find([' ', ')', ',']).unwrap_or(after.len());
            (&after[..e], &after[e..])
        };
        if let Some(k) = key.split_whitespace().last() {
            m.insert(k.to_string(), val.to_string());
        }
        rest = next;
    }
    m
}

/// An rsyslog action in either syntax: `/var/log/x`, `-/var/log/x`, `@host`, `@@host:514`,
/// `|/pipe`, `:omusrmsg:root`, `*`, `~`, `stop`, `action(type="omfile" file="...")`.
pub fn parse_action(a: &str) -> Dest {
    let a = a.trim();
    let d = |kind, target: &str, note: &str| Dest { kind, target: target.to_string(), note: note.to_string() };
    // a legacy file or forward action can end in ;TemplateName
    let strip_tpl = |s: &str| s.split(';').next().unwrap_or(s).trim().to_string();
    if a == "~" || a == "stop" {
        return d(Kind::Discard, "", "");
    }
    if a == "*" {
        return d(Kind::Users, "every logged-in user", "");
    }
    if let Some(u) = a.strip_prefix(":omusrmsg:") {
        return d(Kind::Users, &strip_tpl(u), "");
    }
    if let Some(f) = a.strip_prefix('-')
        && f.starts_with('/')
    {
        return d(Kind::File, &strip_tpl(f), "no sync after each write");
    }
    if a.starts_with('/') {
        return d(Kind::File, &strip_tpl(a), "");
    }
    if let Some(t) = a.strip_prefix('?') {
        return d(Kind::File, &format!("template {}", strip_tpl(t)), "file name built per message");
    }
    if let Some(p) = a.strip_prefix('|') {
        return d(Kind::Pipe, &strip_tpl(p), "");
    }
    if let Some(h) = a.strip_prefix("@@") {
        return d(Kind::Remote, &strip_tpl(h.trim_start_matches(|c| c != ')' && h.starts_with('(')).trim_start_matches(')')), "TCP");
    }
    if let Some(h) = a.strip_prefix('@') {
        return d(Kind::Remote, &strip_tpl(h.trim_start_matches(|c| c != ')' && h.starts_with('(')).trim_start_matches(')')), "UDP");
    }
    if let Some(body) = a.strip_prefix("action(").or_else(|| a.strip_prefix("action (")) {
        let p = params(body.trim_end_matches(')'));
        let ty = p.get("type").map(|t| t.to_ascii_lowercase()).unwrap_or_default();
        return match ty.as_str() {
            "omfile" => match (p.get("file"), p.get("dynafile")) {
                (Some(f), _) => d(Kind::File, f, ""),
                (None, Some(t)) => d(Kind::File, &format!("template {t}"), "file name built per message"),
                _ => d(Kind::File, "?", ""),
            },
            "omfwd" => {
                let port = p.get("port").map(|x| format!(":{x}")).unwrap_or_default();
                let mut proto = p.get("protocol").map(|x| x.to_ascii_uppercase()).unwrap_or_else(|| "UDP".into());
                // a TLS stream driver in mode 1 (the mode that turns TLS on)
                let driver = p.get("streamdriver").or_else(|| p.get("streamdriver.name")).map(|x| x.to_ascii_lowercase());
                let mode = p.get("streamdrivermode").or_else(|| p.get("streamdriver.mode"));
                if proto == "TCP" && driver.is_some_and(|x| x == "gtls" || x == "ossl") && mode.is_some_and(|m| m == "1") {
                    proto = "TLS".into();
                }
                d(Kind::Remote, &format!("{}{port}", p.get("target").map(String::as_str).unwrap_or("?")), &proto)
            }
            "omrelp" => d(Kind::Remote, &format!("{}{}", p.get("target").map(String::as_str).unwrap_or("?"), p.get("port").map(|x| format!(":{x}")).unwrap_or_default()), "RELP"),
            "omjournal" => d(Kind::Journal, "", ""),
            "omprog" => d(Kind::Program, p.get("binary").map(String::as_str).unwrap_or("?"), ""),
            "omusrmsg" => d(Kind::Users, p.get("users").map(String::as_str).unwrap_or("?"), ""),
            "ompipe" => d(Kind::Pipe, p.get("pipe").map(String::as_str).unwrap_or("?"), ""),
            "" => d(Kind::Other, "action", ""),
            t => d(Kind::Other, t, ""),
        };
    }
    d(Kind::Other, a, "")
}

// ------------------------------------------------------------------------------- rules

/// One routing rule: which messages, and where they go.
#[derive(Clone, Debug, Serialize)]
pub struct Rule {
    /// The program the rule belongs to: rsyslog, syslog-ng, journald, auditd.
    pub source: String,
    /// The filter as written: a selector, a property filter, an `if`, a syslog-ng filter.
    pub filter: String,
    /// The filter in words.
    pub meaning: String,
    /// Where the messages go.
    pub dest: Dest,
    /// Where the rule is: file and line.
    pub place: String,
    /// The file to edit to change it.
    pub file: String,
    /// The parsed selector, when the filter is a traditional one (for working out which
    /// messages reach which file).
    #[serde(skip)]
    pub terms: Option<Vec<Term>>,
}

/// Remove a `#` comment, unless the `#` is inside quotes.
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, c) in line.char_indices() {
        match (c, quote) {
            ('"' | '\'', None) => quote = Some(c),
            (q, Some(open)) if q == open => quote = None,
            ('#', None) => return &line[..i],
            _ => {}
        }
    }
    line
}

/// How far a statement is from closing its parentheses (outside quotes).
fn paren_depth(s: &str) -> i32 {
    let (mut depth, mut quote) = (0, None);
    for c in s.chars() {
        match (c, quote) {
            ('"' | '\'', None) => quote = Some(c),
            (q, Some(open)) if q == open => quote = None,
            ('(', None) => depth += 1,
            (')', None) => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// What rsyslog's configuration says, beyond its rules.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RsyslogConf {
    /// The rules, in file order.
    pub rules: Vec<Rule>,
    /// The files read, main file first.
    pub files: Vec<String>,
    /// It loads imjournal: it reads the journal itself.
    pub imjournal: bool,
    /// It loads imuxsock: it reads the syslog socket, where journald forwards with
    /// ForwardToSyslog=yes.
    pub imuxsock: bool,
    /// It listens for messages from the network (imudp, imtcp, imrelp).
    pub receives_remote: Vec<String>,
}

/// Read rsyslog's configuration: /etc/rsyslog.conf and what it includes.
pub fn rsyslog(ctx: &Ctx) -> RsyslogConf {
    let mut conf = RsyslogConf::default();
    let mut seen = BTreeSet::new();
    rsyslog_file(ctx, "/etc/rsyslog.conf", &mut conf, &mut seen, 0);
    conf
}

/// Read one rsyslog file into `conf`, following its includes (at most 4 deep).
fn rsyslog_file(ctx: &Ctx, path: &str, conf: &mut RsyslogConf, seen: &mut BTreeSet<String>, depth: usize) {
    if depth > 4 || !seen.insert(path.to_string()) {
        return;
    }
    let Some(text) = ctx.file(path) else { return };
    conf.files.push(path.to_string());
    // Statements: comments removed, \-continued lines and unclosed parentheses joined.
    let mut stmts: Vec<(usize, String)> = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let (start, mut s) = cur.take().unwrap_or((n + 1, String::new()));
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(line.trim_end_matches('\\').trim_end());
        if line.ends_with('\\') || paren_depth(&s) > 0 {
            cur = Some((start, s));
        } else {
            stmts.push((start, s));
        }
    }
    if let Some(c) = cur {
        stmts.push(c);
    }
    // Blocks ({ ... }) carry their condition or ruleset to the rules inside them.
    let mut blocks: Vec<String> = Vec::new();
    let mut last_filter: Option<(String, Option<Vec<Term>>)> = None;
    for (line, stmt) in stmts {
        let place = format!("{path}:{line}");
        let mut s = stmt.trim().to_string();
        // a closing brace, possibly with more after it (} else {)
        while let Some(rest) = s.strip_prefix('}') {
            blocks.pop();
            s = rest.trim().to_string();
        }
        if s.is_empty() {
            continue;
        }
        let lower = s.to_ascii_lowercase();
        // includes
        if let Some(p) = s.strip_prefix("$IncludeConfig") {
            for f in include_paths(ctx, p.trim()) {
                rsyslog_file(ctx, &f, conf, seen, depth + 1);
            }
            continue;
        }
        if lower.starts_with("include(") || lower.starts_with("include (") {
            let p = params(&s[s.find('(').unwrap_or(0) + 1..]);
            if let Some(f) = p.get("file") {
                for f in include_paths(ctx, f) {
                    rsyslog_file(ctx, &f, conf, seen, depth + 1);
                }
            }
            continue;
        }
        // modules
        let load = if let Some(m) = lower.strip_prefix("$modload") {
            Some(m.trim().to_string())
        } else if lower.starts_with("module(") || lower.starts_with("module (") {
            params(&s[s.find('(').unwrap_or(0) + 1..]).get("load").map(|m| m.to_ascii_lowercase())
        } else {
            None
        };
        if let Some(m) = load {
            match m.as_str() {
                "imjournal" => conf.imjournal = true,
                "imuxsock" => conf.imuxsock = true,
                "imudp" | "imtcp" | "imrelp" | "imptcp" => conf.receives_remote.push(m),
                _ => {}
            }
            continue;
        }
        // legacy remote inputs
        for (d, m) in [("$udpserverrun", "imudp"), ("$inputtcpserverrun", "imtcp")] {
            if lower.starts_with(d) {
                conf.receives_remote.push(m.to_string());
            }
        }
        if s.starts_with('$') {
            continue;
        }
        // other objects that route nothing
        let word = lower.split(|c: char| c == '(' || c.is_whitespace()).next().unwrap_or("");
        if matches!(word, "input" | "global" | "template" | "main_queue" | "parser" | "lookup_table" | "timezone" | "set" | "unset" | "reset" | "call" | "dyn_stats" | "percentile_stats") {
            if word == "input"
                && let Some(t) = params(&s[s.find('(').unwrap_or(0) + 1..]).get("type")
                && matches!(t.as_str(), "imudp" | "imtcp" | "imrelp" | "imptcp")
            {
                conf.receives_remote.push(format!("{t} input"));
            }
            continue;
        }
        if word == "ruleset" {
            let name = params(&s[s.find('(').unwrap_or(0) + 1..]).get("name").cloned().unwrap_or_default();
            if s.ends_with('{') {
                blocks.push(format!("ruleset {name}"));
            }
            continue;
        }
        let ctxt = |own: &str| {
            let mut v = blocks.clone();
            if !own.is_empty() {
                v.push(own.to_string());
            }
            v.join(" → ")
        };
        let push = |conf: &mut RsyslogConf, filter: String, meaning: String, action: &str, terms: Option<Vec<Term>>| {
            let a = action.trim();
            if a.is_empty() || a == "{" {
                return;
            }
            conf.rules.push(Rule { source: "rsyslog".into(), filter, meaning, dest: parse_action(a), place: place.clone(), file: path.to_string(), terms });
        };
        // if EXPR then ACTION | {
        if lower.starts_with("if ") || lower.starts_with("if(") {
            let Some(t) = lower.find(" then") else { continue };
            let cond = s[2..t].trim().to_string();
            let action = s[t + 5..].trim();
            let filter = ctxt(&format!("if {cond}"));
            if action.ends_with('{') {
                blocks.push(format!("if {cond}"));
                let a = action.trim_end_matches('{').trim();
                push(conf, filter.clone(), "messages matching the condition".into(), a, None);
            } else {
                push(conf, filter, "messages matching the condition".into(), action, None);
            }
            last_filter = None;
            continue;
        }
        if s == "{" {
            blocks.push(String::new());
            continue;
        }
        // :property, [!]compare, "value" ACTION
        if s.starts_with(':') && !s.starts_with(":omusrmsg:") {
            if let Some(q1) = s.find('"')
                && let Some(q2) = s[q1 + 1..].find('"')
            {
                let end = q1 + 1 + q2 + 1;
                let filter = s[..end].trim().to_string();
                let action = &s[end..];
                let f = ctxt(&filter);
                last_filter = Some((f.clone(), None));
                push(conf, f, describe_property_filter(&filter), action, None);
            }
            continue;
        }
        // & ACTION: one more action for the filter before it
        if let Some(action) = s.strip_prefix('&') {
            if let Some((f, terms)) = last_filter.clone() {
                let meaning = terms.as_ref().map_or_else(|| "same messages as the rule above".to_string(), |t| describe_selector(t));
                push(conf, f, meaning, action, terms);
            }
            continue;
        }
        // an action on its own inside a block
        if lower.starts_with("action(") || lower.starts_with("action (") || lower == "stop" {
            if !blocks.is_empty() {
                push(conf, ctxt(""), "messages reaching this block".into(), &s, None);
            }
            continue;
        }
        // SELECTOR ACTION
        let mut it = s.splitn(2, char::is_whitespace);
        let (sel, action) = (it.next().unwrap_or(""), it.next().unwrap_or("").trim());
        if let Some(terms) = parse_selector(sel) {
            let f = ctxt(sel);
            last_filter = Some((f.clone(), Some(terms.clone())));
            let meaning = describe_selector(&terms);
            push(conf, f, meaning, action, Some(terms));
        }
    }
}

/// A property-based filter in words: `:programname, isequal, "sshd"` reads "programname
/// is sshd".
fn describe_property_filter(f: &str) -> String {
    let parts: Vec<&str> = f.trim_start_matches(':').splitn(3, ',').map(str::trim).collect();
    if parts.len() < 3 {
        return f.to_string();
    }
    let (neg, op) = match parts[1].strip_prefix('!') {
        Some(o) => (true, o),
        None => (false, parts[1]),
    };
    let op = match op.to_ascii_lowercase().as_str() {
        "isequal" => "is",
        "contains" => "contains",
        "startswith" => "starts with",
        "regex" | "ereregex" => "matches",
        "isempty" => "is empty",
        o => return format!("{} {o} {}", parts[0], parts[2]),
    };
    format!("{} {}{op} {}", parts[0], if neg { "not " } else { "" }, parts[2])
}

/// The files an include names: a path, or a pattern with * or ? in its last part.
fn include_paths(ctx: &Ctx, p: &str) -> Vec<String> {
    let p = p.trim().trim_matches('"');
    if p.ends_with('/') {
        return ctx.list(p.trim_end_matches('/')).into_iter().map(|n| format!("{}/{n}", p.trim_end_matches('/'))).collect();
    }
    ctx.glob(p)
}

/// Read syslog-ng's configuration: destinations, filters and the log statements that join them.
pub fn syslog_ng(ctx: &Ctx) -> (Vec<Rule>, Vec<String>) {
    let mut files = Vec::new();
    let mut text = String::new();
    let mut seen = BTreeSet::new();
    syslog_ng_read(ctx, "/etc/syslog-ng/syslog-ng.conf", &mut text, &mut files, &mut seen, 0);
    // object NAME { body }; with nested braces
    let objects = |kind: &str| -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut rest = text.as_str();
        while let Some(i) = find_word(rest, kind) {
            let after = &rest[i + kind.len()..];
            let Some(open) = after.find('{') else { break };
            let name = after[..open].trim().to_string();
            let (body, next) = braced(&after[open..]);
            out.push((name, body.to_string()));
            rest = next;
        }
        out
    };
    let dests: HashMap<String, Vec<Dest>> = objects("destination").into_iter().map(|(n, b)| (n, ng_dests(&b))).collect();
    let filters: HashMap<String, String> = objects("filter").into_iter().map(|(n, b)| (n, b.trim().trim_end_matches(';').trim().to_string())).collect();
    let mut rules = Vec::new();
    for (_, body) in objects("log") {
        let refs = |kind: &str| -> Vec<String> {
            let mut v = Vec::new();
            let mut r = body.as_str();
            while let Some(i) = find_word_call(r, kind) {
                let a = &r[i + kind.len()..];
                let Some(o) = a.find('(') else { break };
                let Some(c) = a[o..].find(')') else { break };
                v.push(a[o + 1..o + c].trim().to_string());
                r = &a[o + c..];
            }
            v
        };
        let fs: Vec<String> = refs("filter").iter().map(|f| filters.get(f).map_or_else(|| f.clone(), |b| format!("{f}: {b}"))).collect();
        let filter = if fs.is_empty() { "every message".to_string() } else { fs.join(" and ") };
        for d in refs("destination") {
            for dest in dests.get(&d).cloned().unwrap_or_else(|| vec![Dest { kind: Kind::Other, target: d.clone(), note: String::new() }]) {
                // the file that defines the destination, to edit
                let file = files.iter().find(|f| ctx.file(f).is_some_and(|t| t.contains(&format!("destination {d}")))).or(files.first()).cloned().unwrap_or_default();
                rules.push(Rule { source: "syslog-ng".into(), filter: filter.clone(), meaning: filter.clone(), dest, place: format!("log → destination {d}"), file, terms: None });
            }
        }
    }
    (rules, files)
}

/// Read a syslog-ng file into `text`, following `@include` (at most 4 deep; the SCL is
/// skipped: it defines objects, it routes nothing).
fn syslog_ng_read(ctx: &Ctx, path: &str, text: &mut String, files: &mut Vec<String>, seen: &mut BTreeSet<String>, depth: usize) {
    if depth > 4 || !seen.insert(path.to_string()) {
        return;
    }
    let Some(t) = ctx.file(path) else { return };
    files.push(path.to_string());
    for line in t.lines() {
        let l = strip_comment(line).trim();
        if let Some(inc) = l.strip_prefix("@include") {
            let p = inc.trim().trim_end_matches(';').trim().trim_matches('"');
            if p.contains("scl") && !p.starts_with('/') {
                continue;
            }
            let full = if p.starts_with('/') { p.to_string() } else { format!("/etc/syslog-ng/{p}") };
            for f in include_paths(ctx, &full) {
                syslog_ng_read(ctx, &f, text, files, seen, depth + 1);
            }
            continue;
        }
        text.push_str(l);
        text.push('\n');
    }
}

/// The position of `word` as a whole word in `s`.
fn find_word(s: &str, word: &str) -> Option<usize> {
    s.match_indices(word).map(|(i, _)| i).find(|&i| {
        let before = s[..i].chars().next_back();
        let after = s[i + word.len()..].chars().next();
        before.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) && after.is_some_and(|c| c.is_whitespace() || c == '{')
    })
}

/// The inside of a braced block that `s` starts with, and what follows it.
fn braced(s: &str) -> (&str, &str) {
    let mut depth = 0;
    for (i, c) in s.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return (&s[1..i], &s[i + 1..]);
                }
            }
            _ => {}
        }
    }
    (s.get(1..).unwrap_or(""), "")
}

/// The places a syslog-ng destination writes to.
fn ng_dests(body: &str) -> Vec<Dest> {
    let mut v = Vec::new();
    for (drv, kind, note) in [("file", Kind::File, ""), ("pipe", Kind::Pipe, ""), ("network", Kind::Remote, ""), ("syslog", Kind::Remote, "RFC 5424"), ("tcp", Kind::Remote, "TCP"), ("udp", Kind::Remote, "UDP"), ("program", Kind::Program, ""), ("usertty", Kind::Users, "")] {
        let mut r = body;
        while let Some(i) = find_word_call(r, drv) {
            let a = &r[i + drv.len()..];
            let arg = a.trim_start().trim_start_matches('(').trim_start();
            let target = arg.strip_prefix('"').and_then(|q| q.split('"').next()).unwrap_or_else(|| arg.split([')', ' ']).next().unwrap_or(""));
            let mut note = note.to_string();
            if drv == "network" {
                note = if a.contains("transport(\"tcp\")") || a.contains("transport(tcp)") { "TCP".into() } else if a.contains("tls") { "TLS".into() } else { "UDP".into() };
            }
            v.push(Dest { kind, target: target.to_string(), note });
            r = &a[a.chars().next().map_or(0, char::len_utf8)..];
        }
    }
    v
}

/// The position of `name(` as a call in `s`.
fn find_word_call(s: &str, name: &str) -> Option<usize> {
    s.match_indices(name).map(|(i, _)| i).find(|&i| {
        let before = s[..i].chars().next_back();
        before.is_none_or(|c| !(c.is_alphanumeric() || c == '_')) && s[i + name.len()..].trim_start().starts_with('(')
    })
}

// ------------------------------------------------------------------------------- journald

/// One setting with its value and where the value comes from.
#[derive(Clone, Debug, Serialize)]
pub struct Setting {
    /// The setting's name.
    pub key: String,
    /// Its value.
    pub value: String,
    /// The file that sets it, or where the default comes from.
    pub from: String,
    /// What it controls.
    pub meaning: String,
}

/// The journald settings shown, what each does, and the default journald.conf(5) documents
/// (systemd 262), used when the system's own journald.conf doesn't show its compiled-in
/// default as a commented line.
pub const JOURNALD_KEYS: [(&str, &str, &str); 15] = [
    ("Storage", "persistent (/var/log/journal), volatile (/run, lost at reboot), auto, none", "persistent (systemd 262; auto before)"),
    ("Compress", "compress entries larger than 512 bytes", "yes"),
    ("Seal", "Forward Secure Sealing, once journalctl --setup-keys made a key", "yes"),
    ("SystemMaxUse", "most disk space the persistent journal may use", "10% of disk, max 4G"),
    ("SystemKeepFree", "disk space always left free", "15% of disk, max 4G"),
    ("SystemMaxFileSize", "largest single journal file before a new one starts", "1/8 of MaxUse, max 128M"),
    ("MaxRetentionSec", "entries older than this are deleted", "0 (off)"),
    ("MaxFileSec", "start a new journal file after this long", "1month"),
    ("MaxLevelStore", "least severe level stored", "debug (everything)"),
    ("ForwardToSyslog", "pass entries on to a syslog daemon", "no"),
    ("MaxLevelSyslog", "least severe level passed to syslog", "debug"),
    ("ForwardToWall", "emergency messages to every logged-in terminal", "yes"),
    ("ForwardToConsole", "copy entries to the console", "no"),
    ("ReadKMsg", "collect kernel messages", "yes"),
    ("Audit", "turn kernel auditing on (audit records reach the journal)", "yes (systemd 246+)"),
];

/// The journal: where it really is, how big, and its settings.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Journal {
    /// journald is running (None: no way to tell).
    pub running: Option<bool>,
    /// Where entries are, judged from the files: persistent, volatile or none.
    pub storage: String,
    /// The directories holding journal files.
    pub dirs: Vec<String>,
    /// Their total size.
    pub size: u64,
    /// How many journal files.
    pub files: usize,
    /// The settings in [`JOURNALD_KEYS`].
    pub settings: Vec<Setting>,
    /// systemd-journal-upload's URL, when it is set: entries are sent to another host.
    pub upload: Option<String>,
}

impl Journal {
    /// A setting's value.
    pub fn get(&self, key: &str) -> &str {
        self.settings.iter().find(|s| s.key == key).map_or("", |s| s.value.as_str())
    }
}

/// A journald setting: set in a config file; else the commented default in the main
/// journald.conf the system ships (systemd lists its compiled-in defaults there as
/// `#Key=value`); else the documented default.
fn journald_setting(ctx: &Ctx, key: &str, meaning: &str, doc: &str) -> Setting {
    let s = |value: String, from: String| Setting { key: key.to_string(), value, from, meaning: meaning.to_string() };
    if let Some((v, f)) = systemd_conf_value(ctx, "systemd/journald.conf", "Journal", key) {
        return s(v, f);
    }
    for main in ["/etc/systemd/journald.conf", "/usr/lib/systemd/journald.conf"] {
        if let Some(text) = ctx.file(main)
            && let Some(v) = text.lines().map(str::trim).find_map(|l| l.strip_prefix('#').and_then(|l| l.trim().strip_prefix(key)).and_then(|r| r.trim_start().strip_prefix('=')))
            // an empty one (#SystemMaxUse=) means the default is computed, not a fixed value
            && !v.trim().is_empty()
        {
            return s(v.trim().to_string(), format!("default (shown in {main})"));
        }
    }
    s(doc.to_string(), "default (journald.conf(5))".to_string())
}

/// Read the journal's settings and find its files.
pub fn journal(ctx: &Ctx, running: Option<bool>) -> Journal {
    let mut j = Journal { running, ..Default::default() };
    j.settings = JOURNALD_KEYS.iter().map(|(k, m, d)| journald_setting(ctx, k, m, d)).collect();
    let (mut persistent, mut volatile) = (0usize, 0usize);
    for (base, is_persistent) in [("/var/log/journal", true), ("/run/log/journal", false)] {
        for id in ctx.list(base) {
            let dir = format!("{base}/{id}");
            let mut n = 0;
            for f in ctx.list(&dir).into_iter().filter(|f| f.contains(".journal")) {
                n += 1;
                j.size += ctx.root.stat(&format!("{dir}/{f}")).map_or(0, |m| m.len);
            }
            if n > 0 {
                j.files += n;
                j.dirs.push(dir);
                if is_persistent { persistent += n } else { volatile += n }
            }
        }
    }
    j.storage = match (persistent, volatile, j.get("Storage")) {
        (_, _, "none") => "none: nothing is stored (forwarding still works)".to_string(),
        (p, _, _) if p > 0 => "persistent: kept across reboots in /var/log/journal".to_string(),
        (0, v, _) if v > 0 => "volatile: in memory under /run/log/journal, lost at reboot".to_string(),
        _ => "no journal files found".to_string(),
    };
    j.upload = systemd_conf_value(ctx, "systemd/journal-upload.conf", "Upload", "URL").map(|(v, _)| v);
    j
}

// ------------------------------------------------------------------------------- auditd

/// auditd: its log, its rotation and the rules that decide what is recorded.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Audit {
    /// auditd.conf exists.
    pub installed: bool,
    /// auditd is running (None: no way to tell).
    pub running: Option<bool>,
    /// Settings from auditd.conf.
    pub settings: Vec<Setting>,
    /// The audit log.
    pub log_file: String,
    /// Each rule and what it records.
    pub rules: Vec<(String, String)>,
    /// Where the rules were read: the kernel (auditctl -l) or a file.
    pub rules_from: String,
}

/// auditd.conf settings shown, what each means, and the default auditd.conf(5) gives (empty
/// where it gives none).
const AUDITD_KEYS: [(&str, &str, &str); 6] = [
    ("log_file", "the audit log", "/var/log/audit/audit.log"),
    ("write_logs", "whether auditd writes the log at all", "yes"),
    ("log_format", "RAW, or ENRICHED (ids and names resolved)", ""),
    ("max_log_file", "size in MiB that triggers max_log_file_action", ""),
    ("max_log_file_action", "what happens at max_log_file: rotate, keep_logs, syslog, suspend, ignore, exec", ""),
    ("num_logs", "logs kept when the action is rotate (below 2: no rotation)", "0"),
];

/// Read auditd's configuration and rules.
pub fn audit(ctx: &Ctx, running: Option<bool>) -> Audit {
    let mut a = Audit { running, ..Default::default() };
    let conf = ctx.file("/etc/audit/auditd.conf");
    a.installed = conf.is_some() || ctx.have("auditctl");
    let kv: HashMap<String, String> = conf
        .unwrap_or_default()
        .lines()
        .map(|l| strip_comment(l).trim())
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    for (k, m, d) in AUDITD_KEYS {
        let (value, from) = match kv.get(k) {
            Some(v) => (v.clone(), "/etc/audit/auditd.conf".to_string()),
            None if d.is_empty() => ("not set".to_string(), String::new()),
            None => (d.to_string(), "default (auditd.conf(5))".to_string()),
        };
        a.settings.push(Setting { key: k.into(), value, from, meaning: m.into() });
    }
    a.log_file = kv.get("log_file").cloned().unwrap_or_else(|| "/var/log/audit/audit.log".into());
    if !a.installed {
        return a;
    }
    // The loaded rules need root; without it, the rules file augenrules builds.
    let o = ctx.cmd(&["auditctl", "-l"]);
    let lines: Vec<String> = if ctx.is_root && o.ok() {
        a.rules_from = "loaded in the kernel (auditctl -l)".into();
        o.out.lines().map(str::trim).filter(|l| !l.is_empty() && *l != "No rules").map(String::from).collect()
    } else if let Some(t) = ctx.file("/etc/audit/audit.rules") {
        a.rules_from = "/etc/audit/audit.rules (needs root to read what is loaded)".into();
        t.lines().map(|l| strip_comment(l).trim()).filter(|l| !l.is_empty()).map(String::from).collect()
    } else {
        Vec::new()
    };
    a.rules = lines.into_iter().map(|r| (describe_audit_rule(&r), r)).map(|(d, r)| (r, d)).collect();
    a
}

/// An audit rule in words: a watch, a system call rule, or a control setting.
pub fn describe_audit_rule(rule: &str) -> String {
    let t: Vec<&str> = rule.split_whitespace().collect();
    let arg = |flag: &str| t.iter().position(|x| *x == flag).and_then(|i| t.get(i + 1)).copied();
    let fields: Vec<&str> = t.windows(2).filter(|w| w[0] == "-F").map(|w| w[1]).collect();
    let field = |name: &str| fields.iter().find_map(|f| f.strip_prefix(name).and_then(|r| r.strip_prefix('='))).map(str::to_string);
    let key = arg("-k").map(str::to_string).or_else(|| field("key"));
    let perms = |p: &str| {
        p.chars()
            .filter_map(|c| match c {
                'r' => Some("reads"),
                'w' => Some("writes"),
                'x' => Some("runs"),
                'a' => Some("attribute changes"),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let with_key = |s: String| match &key {
        Some(k) => format!("{s} (key {k})"),
        None => s,
    };
    match t.first().copied() {
        Some("-w") => with_key(format!("{} of {}", arg("-p").map_or_else(|| "any access".to_string(), perms), arg("-w").unwrap_or("?"))),
        // "-a task,never" (auditctl -l prints "-a never,task"): no audit context for new processes
        Some("-a" | "-A") if t.len() == 2 && matches!(t[1], "never,task" | "task,never") => "nothing, for every process started after it: system-call recording off".into(),
        Some("-a" | "-A") => {
            let calls: Vec<&str> = t.windows(2).filter(|w| w[0] == "-S").flat_map(|w| w[1].split(',')).collect();
            let mut s = match calls.len() {
                0 => "events".to_string(),
                _ if calls.contains(&"all") => "every system call".to_string(),
                n if n > 8 => format!("system calls {}, +{} more", calls[..6].join(", "), n - 6),
                _ => format!("system calls {}", calls.join(", ")),
            };
            if let Some(p) = field("path").or_else(|| field("dir")) {
                s.push_str(&format!(" on {p}"));
                if let Some(pm) = field("perm") {
                    s = format!("{} of {p}", perms(&pm));
                }
            }
            let errs: Vec<&str> = fields.iter().filter_map(|f| f.strip_prefix("exit=-")).collect();
            if !errs.is_empty() {
                s.push_str(&format!(" refused ({})", errs.join(", ")));
            }
            match field("success").as_deref() {
                Some("0") => s.push_str(" that failed"),
                Some("1") => s.push_str(" that worked"),
                _ => {}
            }
            if let Some(u) = fields.iter().find_map(|f| f.strip_prefix("auid>=")) {
                s.push_str(&format!(" by people who logged in (login uid {u} and up)"));
            } else if fields.iter().any(|f| matches!(*f, "auid!=unset" | "auid!=-1" | "auid!=4294967295")) {
                s.push_str(" from a login session");
            }
            if fields.iter().any(|f| f.starts_with("euid=0")) {
                s.push_str(" run as root");
            }
            if t.windows(2).any(|w| w[0] == "-C" && matches!(w[1], "euid!=uid" | "uid!=euid")) {
                s.push_str(" as another user than the caller");
            }
            if arg("-a").or(arg("-A")).is_some_and(|x| x.starts_with("never")) {
                s = format!("never record: {s}");
            }
            with_key(s)
        }
        Some("-e") => match arg("-e") {
            Some("2") => "rules locked until reboot (-e 2)".into(),
            Some("1") => "auditing on".into(),
            Some("0") => "auditing off".into(),
            _ => rule.into(),
        },
        Some("-D") => "delete every rule first".into(),
        Some("-b") => format!("kernel buffer of {} records", arg("-b").unwrap_or("?")),
        Some("-f") => match arg("-f") {
            Some("2") => "on failure: halt the system".into(),
            Some("1") => "on failure: log to the kernel log".into(),
            _ => "on failure: say nothing".into(),
        },
        _ => rule.into(),
    }
}

// ------------------------------------------------------------------------------- logrotate

/// How logrotate rotates some files.
#[derive(Clone, Debug, Serialize)]
pub struct Rotation {
    /// The patterns of the block.
    pub patterns: Vec<String>,
    /// daily, weekly, monthly, yearly, hourly (or by size only).
    pub freq: String,
    /// How many old files are kept.
    pub keep: Option<u32>,
    /// Old files are compressed.
    pub compress: bool,
    /// The size that triggers a rotation.
    pub size: Option<String>,
    /// File and line of the block.
    pub place: String,
}

impl Rotation {
    /// "weekly, keep 4, compressed".
    pub fn label(&self) -> String {
        let mut v = vec![self.freq.clone()];
        if let Some(s) = &self.size {
            v.push(format!("at {s}"));
        }
        if let Some(k) = self.keep {
            v.push(format!("keep {k}"));
        }
        if self.compress {
            v.push("compressed".into());
        }
        v.join(", ")
    }

    /// Whether this block rotates `path`.
    pub fn covers(&self, path: &str) -> bool {
        self.patterns.iter().any(|p| glob_match(p, path))
    }
}

/// logrotate's blocks, and how logrotate itself is run.
pub fn logrotate(ctx: &Ctx) -> (Vec<Rotation>, String) {
    let mut blocks = Vec::new();
    let mut defaults = Rotation { patterns: vec![], freq: "weekly".into(), keep: None, compress: false, size: None, place: String::new() };
    let mut seen = BTreeSet::new();
    logrotate_file(ctx, "/etc/logrotate.conf", &mut defaults, &mut blocks, &mut seen, 0);
    let how = if ["/usr/lib/systemd/system/logrotate.timer", "/lib/systemd/system/logrotate.timer", "/etc/systemd/system/logrotate.timer"].iter().any(|p| ctx.exists(p)) {
        "logrotate.timer runs it (daily unless the timer says otherwise)".to_string()
    } else if ctx.exists("/etc/cron.daily/logrotate") {
        "cron runs it daily (/etc/cron.daily/logrotate)".to_string()
    } else if ctx.exists("/etc/logrotate.conf") {
        "nothing found that runs it".to_string()
    } else {
        "logrotate isn't installed".to_string()
    };
    (blocks, how)
}

/// Apply one logrotate directive to `r`.
fn rotate_directive(r: &mut Rotation, l: &str) {
    let mut w = l.split_whitespace();
    match (w.next().unwrap_or(""), w.next()) {
        (f @ ("daily" | "weekly" | "monthly" | "yearly" | "hourly"), _) => r.freq = f.to_string(),
        ("rotate", Some(n)) => r.keep = n.parse().ok(),
        ("compress", _) => r.compress = true,
        ("nocompress", _) => r.compress = false,
        ("size" | "maxsize", Some(s)) => r.size = Some(s.to_string()),
        _ => {}
    }
}

/// Read one logrotate file: global directives change `defaults`, blocks start from them.
fn logrotate_file(ctx: &Ctx, path: &str, defaults: &mut Rotation, blocks: &mut Vec<Rotation>, seen: &mut BTreeSet<String>, depth: usize) {
    if depth > 3 || !seen.insert(path.to_string()) {
        return;
    }
    let Some(text) = ctx.file(path) else { return };
    let mut cur: Option<Rotation> = None;
    let mut script = false;
    // paths on lines of their own before a lone { (Debian's logrotate.d/rsyslog)
    let mut pending: Vec<String> = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        // scripts run at rotation hold shell lines, not directives
        if script {
            script = l != "endscript";
            continue;
        }
        if matches!(l, "postrotate" | "prerotate" | "firstaction" | "lastaction" | "preremove") {
            script = true;
            continue;
        }
        if let Some(r) = cur.as_mut() {
            if l.starts_with('}') {
                blocks.push(cur.take().unwrap());
            } else {
                rotate_directive(r, l);
            }
            continue;
        }
        if let Some(p) = l.strip_suffix('{') {
            let mut r = defaults.clone();
            r.patterns = std::mem::take(&mut pending);
            r.patterns.extend(p.split_whitespace().map(|s| s.trim_matches('"').to_string()));
            r.place = format!("{path}:{}", n + 1);
            cur = Some(r);
            continue;
        }
        if l.starts_with(['/', '"', '~']) {
            pending.extend(l.split_whitespace().map(|s| s.trim_matches('"').to_string()));
            continue;
        }
        if let Some(inc) = l.strip_prefix("include") {
            for f in include_paths(ctx, &format!("{}/", inc.trim())).into_iter().chain(include_paths(ctx, inc.trim())) {
                if !f.ends_with(".dpkg-old") && !f.ends_with(".rpmsave") && !f.ends_with('~') {
                    logrotate_file(ctx, &f, defaults, blocks, seen, depth + 1);
                }
            }
            continue;
        }
        rotate_directive(defaults, l);
    }
}

// ------------------------------------------------------------------------------- files

/// A log file: its size and age, what writes it and what goes into it, and its rotation.
#[derive(Clone, Debug, Default, Serialize)]
pub struct LogFile {
    /// The path.
    pub path: String,
    /// Its size in bytes (for the journal: every journal file).
    pub size: u64,
    /// When it was last written, in seconds since the epoch (0: unknown).
    pub modified: u64,
    /// Rotated copies next to it (name.1, name.2.gz, name-20261201).
    pub rotated: usize,
    /// Their total size.
    pub rotated_size: u64,
    /// What writes it: the rules that send messages there, the daemon whose log it is.
    pub writers: Vec<String>,
    /// The processes that have it open right now.
    pub open_by: Vec<String>,
    /// What goes into it, in words.
    pub what: String,
    /// How it is rotated.
    pub rotation: String,
}

/// Log files that well-known programs write themselves, without syslog: the path (or a
/// directory, ending in /), the writer, and what goes in.
const KNOWN: [(&str, &str, &str); 24] = [
    ("/var/log/wtmp", "login, sshd, systemd (utmp records)", "logins, logouts and reboots (read with last)"),
    ("/var/log/btmp", "login, sshd (utmp records)", "failed logins (read with lastb)"),
    ("/var/log/lastlog", "login (pam_lastlog)", "each account's last login (read with lastlog)"),
    ("/var/log/faillog", "pam_tally / faillog", "failed login counters"),
    ("/var/log/dpkg.log", "dpkg", "package installs, upgrades and removals"),
    ("/var/log/apt/history.log", "apt", "apt commands and the packages they changed"),
    ("/var/log/apt/term.log", "apt", "apt's terminal output"),
    ("/var/log/apt/", "apt", "apt's logs"),
    ("/var/log/alternatives.log", "update-alternatives", "changes to /etc/alternatives"),
    ("/var/log/dnf.log", "dnf", "package transactions"),
    ("/var/log/dnf.rpm.log", "dnf", "packages installed and removed"),
    ("/var/log/dnf.librepo.log", "dnf", "repository downloads"),
    ("/var/log/hawkey.log", "dnf", "dependency solver"),
    ("/var/log/pacman.log", "pacman", "package transactions"),
    ("/var/log/cloud-init.log", "cloud-init", "first-boot provisioning"),
    ("/var/log/cloud-init-output.log", "cloud-init", "output of the provisioning scripts"),
    ("/var/log/unattended-upgrades/", "unattended-upgrades", "automatic upgrades"),
    ("/var/log/installer/", "the OS installer", "the installation"),
    ("/var/log/bootstrap.log", "debootstrap", "how the base system was built"),
    ("/var/log/sysstat/", "sysstat (sar)", "performance history"),
    ("/var/log/private/", "systemd (DynamicUser services)", "logs of services that run as dynamic users"),
    ("/var/log/Xorg.0.log", "the X server", "display server start-up"),
    ("/var/log/README", "systemd", "a note on where the logs went"),
    ("/var/log/ctrlpanel", "ctrlpanel", "ctrlpanel's own records"),
];

/// The name a rotated copy was made from: `syslog.2.gz` → `syslog`, `auth.log.1` →
/// `auth.log`, `messages-20261201` → `messages`; None when the name isn't a rotated copy.
pub fn rotated_base(name: &str) -> Option<String> {
    let mut n = name;
    let mut changed = false;
    for ext in [".gz", ".xz", ".bz2", ".zst", ".lz4", ".Z"] {
        if let Some(b) = n.strip_suffix(ext) {
            n = b;
            changed = true;
            break;
        }
    }
    // name.N, but not a version number (ctrlpanel-rs-0.6.0)
    if let Some((b, num)) = n.rsplit_once('.')
        && !num.is_empty()
        && num.len() <= 4
        && num.chars().all(|c| c.is_ascii_digit())
        && !b.ends_with(|c: char| c.is_ascii_digit())
    {
        return Some(b.to_string());
    }
    // name-YYYYMMDD or name-YYYYMMDDHH (dateext)
    if let Some((b, date)) = n.rsplit_once('-')
        && (date.len() == 8 || date.len() == 10)
        && date.chars().all(|c| c.is_ascii_digit())
        && date.starts_with("20")
    {
        return Some(b.to_string());
    }
    changed.then(|| n.to_string())
}

/// Every open file of every process that looks like a log: under /var/log, or named *.log.
/// Path → "comm (pid)" list. Without root only this user's processes can be read.
pub fn open_logs(ctx: &Ctx) -> BTreeMap<String, BTreeSet<String>> {
    let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pid in ctx.list("/proc").into_iter().filter(|p| p.chars().all(|c| c.is_ascii_digit())) {
        let comm = ctx.file(&format!("/proc/{pid}/comm")).map(|c| c.trim().to_string()).unwrap_or_default();
        let dir = format!("/proc/{pid}/fd");
        for fd in ctx.list(&dir) {
            let Ok(t) = std::fs::read_link(ctx.root.p(&format!("{dir}/{fd}"))) else { continue };
            let t = t.to_string_lossy().trim_end_matches(" (deleted)").to_string();
            if (t.starts_with("/var/log/") || t.ends_with(".log")) && !t.contains("/journal/") {
                m.entry(t).or_default().insert(format!("{} ({pid})", sanitize(&comm)));
            }
        }
    }
    m
}

/// Whether a program runs, by its command name in /proc (works without systemd and without root).
pub fn running(ctx: &Ctx, comms: &[&str]) -> bool {
    ctx.list("/proc").into_iter().filter(|p| p.chars().all(|c| c.is_ascii_digit())).any(|pid| ctx.file(&format!("/proc/{pid}/comm")).is_some_and(|c| comms.contains(&c.trim())))
}

/// The files under /var/log (three levels deep, at most 3000 entries), rotated copies counted
/// with the file they came from, plus open `.log` files elsewhere; each with what writes it,
/// what goes in, and its rotation.
pub fn files(ctx: &Ctx, rules: &[Rule], audit: &Audit, journal: &Journal, rotations: &[Rotation], open: &BTreeMap<String, BTreeSet<String>>) -> Vec<LogFile> {
    let mut found: Vec<(String, u64, u64)> = Vec::new();
    let mut budget = 3000usize;
    let mut stack = vec![("/var/log".to_string(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        for n in ctx.list(&dir) {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let p = format!("{dir}/{n}");
            if p == "/var/log/journal" {
                continue;
            }
            let Ok(md) = std::fs::symlink_metadata(ctx.root.p(&p)) else { continue };
            if md.is_dir() {
                if depth < 2 {
                    stack.push((p, depth + 1));
                }
            } else if md.is_file() {
                let mtime = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
                found.push((p, md.len(), mtime));
            }
        }
    }
    // open .log files outside /var/log
    for p in open.keys().filter(|p| !p.starts_with("/var/log/")) {
        if let Ok(md) = std::fs::metadata(ctx.root.p(p)) {
            let mtime = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
            found.push((p.clone(), md.len(), mtime));
        }
    }
    // files named by rules that don't exist yet
    for r in rules.iter().filter(|r| r.dest.kind == Kind::File && r.dest.target.starts_with('/')) {
        if !found.iter().any(|(p, _, _)| *p == r.dest.target) {
            found.push((r.dest.target.clone(), 0, 0));
        }
    }
    let paths: BTreeSet<String> = found.iter().map(|(p, _, _)| p.clone()).collect();
    let mut by: BTreeMap<String, LogFile> = BTreeMap::new();
    let mut rotated: Vec<(String, u64)> = Vec::new();
    for (p, size, mtime) in found {
        let (dir, name) = p.rsplit_once('/').unwrap_or(("", &p));
        if let Some(b) = rotated_base(name) {
            let base = format!("{dir}/{b}");
            if paths.contains(&base) || rules.iter().any(|r| r.dest.target == base) {
                rotated.push((base, size));
                continue;
            }
        }
        by.insert(p.clone(), LogFile { path: p, size, modified: mtime, ..Default::default() });
    }
    for (base, size) in rotated {
        let f = by.entry(base.clone()).or_insert_with(|| LogFile { path: base, ..Default::default() });
        f.rotated += 1;
        f.rotated_size += size;
    }
    let mut out: Vec<LogFile> = by.into_values().collect();
    // the journal, as one entry
    if journal.files > 0 {
        out.push(LogFile {
            path: journal.dirs.first().map_or_else(|| "/var/log/journal".into(), |d| d.rsplit_once('/').map_or(d.clone(), |(b, _)| b.to_string())),
            size: journal.size,
            writers: vec!["systemd-journald".into()],
            what: "the journal: what services, the kernel and programs log".into(),
            rotation: "journald itself (SystemMaxUse, MaxRetentionSec, MaxFileSec)".into(),
            ..Default::default()
        });
    }
    for f in &mut out {
        if let Some(o) = open.get(&f.path) {
            f.open_by = o.iter().cloned().collect();
        }
        let mut what: Vec<String> = Vec::new();
        for r in rules.iter().filter(|r| r.dest.kind == Kind::File && r.dest.target == f.path) {
            f.writers.push(format!("{}: {}", r.source, r.filter));
            what.push(r.meaning.clone());
        }
        if f.path == audit.log_file && audit.installed {
            f.writers.push("auditd".into());
            what.push(format!("audit records: {} rule(s) decide what is recorded", audit.rules.len()));
        }
        if f.writers.is_empty()
            && let Some((_, w, d)) = KNOWN.iter().find(|(k, _, _)| if k.ends_with('/') { f.path.starts_with(k) } else { f.path == *k })
        {
            f.writers.push(w.to_string());
            what.push(d.to_string());
        }
        if f.writers.is_empty()
            && let Some(rest) = f.path.strip_prefix("/var/log/")
            && let Some((app, _)) = rest.split_once('/')
        {
            f.writers.push(format!("{app} (by its directory)"));
            what.push(format!("{app}'s own log"));
        }
        if f.what.is_empty() {
            f.what = what.join("; ");
        }
        if f.rotation.is_empty() {
            f.rotation = if f.path == audit.log_file && audit.installed {
                let get = |k: &str| audit.settings.iter().find(|s| s.key == k).map(|s| s.value.clone()).unwrap_or_default();
                format!("auditd: {} at {} MiB, keep {}", get("max_log_file_action"), get("max_log_file"), get("num_logs"))
            } else {
                rotations.iter().find(|r| r.covers(&f.path)).map(Rotation::label).unwrap_or_default()
            };
        }
    }
    out
}

// ------------------------------------------------------------------------------- sources

/// A program that writes to the journal, in this boot.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Source {
    /// The syslog identifier, or the command name.
    pub ident: String,
    /// The systemd unit it ran in.
    pub unit: String,
    /// How it logs: journal (native API), syslog, stdout, kernel, audit.
    pub transport: String,
    /// Entries in the sample.
    pub count: usize,
    /// Its most severe priority.
    pub worst: u8,
    /// Its newest entry, in microseconds since the epoch.
    pub last: u64,
    /// The facilities and priorities seen.
    #[serde(skip)]
    pub seen: BTreeSet<(u8, u8)>,
    /// Where its entries end up besides the journal.
    pub dests: Vec<String>,
}

/// How many of the newest entries of this boot the Sources tab counts.
pub const SAMPLE: usize = 20000;

/// Which programs logged in this boot (the newest [`SAMPLE`] entries), how much and how
/// severe, and the files their entries reach through the syslog rules.
pub fn sources(ctx: &Ctx, rules: &[Rule], syslog_gets_journal: bool) -> Result<Vec<Source>, String> {
    let n = format!("--lines={SAMPLE}");
    let fields = "--output-fields=SYSLOG_IDENTIFIER,_COMM,PRIORITY,_SYSTEMD_UNIT,_TRANSPORT,SYSLOG_FACILITY";
    let mut o = ctx.cmd(&["journalctl", "--no-pager", "-b", "-o", "json", fields, &n]);
    if !o.ok() && o.err.contains("output-fields") {
        o = ctx.cmd(&["journalctl", "--no-pager", "-b", "-o", "json", &n]);
    }
    if !o.ok() && o.out.trim().is_empty() {
        return Err(if o.code == 127 { "journalctl isn't available (no systemd journal here)".into() } else { crate::sys::systemd::journal_error(&o) });
    }
    let mut by: HashMap<String, Source> = HashMap::new();
    for line in o.out.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(sanitize).unwrap_or_default();
        let ident = Some(s("SYSLOG_IDENTIFIER")).filter(|x| !x.is_empty()).unwrap_or_else(|| s("_COMM"));
        let ident = if ident.is_empty() { "(unknown)".to_string() } else { ident };
        let prio: u8 = s("PRIORITY").parse().unwrap_or(6);
        let transport = s("_TRANSPORT");
        // kernel messages are facility kern; the journal's own default for others is user
        let fac: u8 = s("SYSLOG_FACILITY").parse().unwrap_or(if transport == "kernel" { 0 } else { 1 });
        let usec: u64 = s("__REALTIME_TIMESTAMP").parse().unwrap_or(0);
        let e = by.entry(ident.clone()).or_insert_with(|| Source { ident, worst: 7, ..Default::default() });
        e.count += 1;
        e.worst = e.worst.min(prio);
        e.last = e.last.max(usec);
        e.seen.insert((fac, prio));
        if e.unit.is_empty() {
            e.unit = s("_SYSTEMD_UNIT");
        }
        if e.transport.is_empty() {
            e.transport = transport;
        }
    }
    let mut v: Vec<Source> = by.into_values().collect();
    for src in &mut v {
        let mut d = BTreeSet::new();
        if syslog_gets_journal {
            for r in rules.iter().filter(|r| r.dest.kind != Kind::Discard) {
                let hit = match &r.terms {
                    Some(t) => src.seen.iter().any(|(f, p)| selector_matches(t, *f, *p)),
                    // a property or if filter on the program name
                    None => r.filter.contains("programname") && (r.filter.contains(&format!("\"{}\"", src.ident)) || r.filter.contains(&format!("'{}'", src.ident))),
                };
                if hit {
                    d.insert(r.dest.label());
                }
            }
        }
        src.dests = d.into_iter().collect();
    }
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.ident.cmp(&b.ident)));
    Ok(v)
}

// ------------------------------------------------------------------------------- report

/// Everything the Logs section shows.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    /// The journal.
    pub journal: Journal,
    /// The syslog daemon: rsyslog, syslog-ng, or none.
    pub syslog: String,
    /// It is running.
    pub syslog_running: bool,
    /// Its configuration files.
    pub syslog_files: Vec<String>,
    /// Whether, and how, the syslog daemon receives what the journal collects.
    pub syslog_input: String,
    /// It does receive it, so its rules apply to journal entries.
    pub syslog_gets_journal: bool,
    /// It listens for other hosts' messages.
    pub receives_remote: Vec<String>,
    /// auditd.
    pub audit: Audit,
    /// logrotate's blocks.
    pub rotations: Vec<Rotation>,
    /// How logrotate is run.
    pub rotate_how: String,
    /// The routing rules of the syslog daemon, journald's forwarding, and the audit rules.
    pub rules: Vec<Rule>,
    /// The log files.
    pub files: Vec<LogFile>,
    /// Whether other users' open files could be seen.
    pub saw_all_processes: bool,
}

/// Read everything but the sources (which run journalctl over many entries: the view loads
/// them separately).
pub fn collect(ctx: &Ctx) -> Report {
    let mut r = Report { saw_all_processes: ctx.is_root, ..Default::default() };
    r.journal = journal(ctx, Some(running(ctx, &["systemd-journal", "systemd-journald"])));
    let (rules, conf_files, input) = if ctx.exists("/etc/rsyslog.conf") {
        r.syslog = "rsyslog".into();
        r.syslog_running = running(ctx, &["rsyslogd"]);
        let c = rsyslog(ctx);
        let fwd = r.journal.get("ForwardToSyslog") == "yes";
        r.receives_remote = c.receives_remote.clone();
        let input = if c.imjournal {
            (true, "reads the journal itself (imjournal)".to_string())
        } else if c.imuxsock && fwd {
            (true, "journald forwards to it (ForwardToSyslog=yes, imuxsock)".to_string())
        } else if c.imuxsock {
            (false, "listens on the syslog socket, but journald doesn't forward (ForwardToSyslog isn't yes): it only gets what programs send it directly".to_string())
        } else {
            (false, "loads neither imjournal nor imuxsock: it gets no local messages".to_string())
        };
        (c.rules, c.files, input)
    } else if ctx.exists("/etc/syslog-ng/syslog-ng.conf") {
        r.syslog = "syslog-ng".into();
        r.syslog_running = running(ctx, &["syslog-ng"]);
        let (rules, files) = syslog_ng(ctx);
        let text: String = files.iter().filter_map(|f| ctx.file(f)).collect();
        let input = if text.contains("systemd-journal(") || text.contains("system()") {
            (true, "reads the journal (system() or systemd-journal() source)".to_string())
        } else {
            (r.journal.get("ForwardToSyslog") == "yes", "reads the syslog socket".to_string())
        };
        (rules, files, input)
    } else {
        r.syslog = "none".into();
        (Vec::new(), Vec::new(), (false, "no syslog daemon: the journal is the only system log".to_string()))
    };
    r.syslog_files = conf_files;
    (r.syslog_gets_journal, r.syslog_input) = input;
    r.rules = rules;
    // journald's own outputs, as rules
    let j = &r.journal;
    let jr = |what: &str, dest: Dest| Rule { source: "journald".into(), filter: what.into(), meaning: what.into(), dest, place: "journald.conf".into(), file: "/etc/systemd/journald.conf".into(), terms: None };
    let upto = |l: &str| match l.split_whitespace().next().unwrap_or("debug") {
        "debug" | "7" => "everything".to_string(),
        l => format!("{l} or worse"),
    };
    r.rules.push(jr(&upto(j.get("MaxLevelStore")), Dest { kind: Kind::Journal, target: String::new(), note: j.storage.split(':').next().unwrap_or("").to_string() }));
    if j.get("ForwardToSyslog") == "yes" {
        r.rules.push(jr(&upto(j.get("MaxLevelSyslog")), Dest { kind: Kind::Other, target: "the syslog socket".into(), note: "ForwardToSyslog".into() }));
    }
    if j.get("ForwardToWall") == "yes" {
        r.rules.push(jr("emergencies", Dest { kind: Kind::Users, target: "every logged-in user".into(), note: "ForwardToWall".into() }));
    }
    if let Some(u) = &j.upload {
        r.rules.push(jr("everything stored", Dest { kind: Kind::Remote, target: u.clone(), note: "systemd-journal-upload".into() }));
    }
    r.audit = audit(ctx, Some(running(ctx, &["auditd"])));
    // audit rules are edited in rules.d (augenrules builds audit.rules from it): the file that
    // holds the rule's key or watched path, else the first one there
    let rules_d: Vec<String> = ctx.list("/etc/audit/rules.d").into_iter().filter(|n| n.ends_with(".rules")).map(|n| format!("/etc/audit/rules.d/{n}")).collect();
    for (rule, words) in &r.audit.rules {
        let marks: Vec<&str> = rule.split_whitespace().collect::<Vec<_>>().windows(2).filter(|w| matches!(w[0], "-k" | "-w")).map(|w| w[1]).chain(rule.split_whitespace().filter_map(|t| t.strip_prefix("key="))).collect();
        let file = rules_d.iter().find(|f| ctx.file(f).is_some_and(|t| marks.iter().any(|m| t.contains(m)))).or(rules_d.first()).cloned().unwrap_or_else(|| "/etc/audit/rules.d/audit.rules".into());
        r.rules.push(Rule { source: "auditd".into(), filter: rule.clone(), meaning: words.clone(), dest: Dest { kind: Kind::File, target: r.audit.log_file.clone(), note: String::new() }, place: r.audit.rules_from.clone(), file, terms: None });
    }
    (r.rotations, r.rotate_how) = logrotate(ctx);
    let open = open_logs(ctx);
    r.files = files(ctx, &r.rules, &r.audit, &r.journal, &r.rotations, &open);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A no-break space, which text copied from a web page brings, between a driver and its parenthesis:
    /// read like any other space (it ended the program).
    #[test]
    fn a_no_break_space_in_syslog_ng() {
        let d = ng_dests("file\u{a0}(\"/var/log/x\"); udp\u{2003}(\"10.0.0.1\");");
        assert_eq!(d.iter().map(|d| d.target.as_str()).collect::<Vec<_>>(), ["/var/log/x", "10.0.0.1"]);
    }
    use crate::distro::Family;
    use crate::sys::startup::testutil::tree;

    /// Selectors parse as the rsyslog docs describe and match the way they say: later
    /// positive terms add, none and ! take away.
    #[test]
    fn selectors_parse_match_and_read_in_words() {
        let auth = facility_code("auth").unwrap();
        let mail = facility_code("mail").unwrap();
        let t = parse_selector("*.*;auth,authpriv.none").unwrap();
        assert!(selector_matches(&t, mail, 6));
        assert!(!selector_matches(&t, auth, 0));
        assert_eq!(describe_selector(&t), "everything, except auth, authpriv");
        let t = parse_selector("mail.err").unwrap();
        assert!(selector_matches(&t, mail, 3) && selector_matches(&t, mail, 0) && !selector_matches(&t, mail, 4));
        assert_eq!(describe_selector(&t), "mail at err or worse");
        let t = parse_selector("kern.=warning").unwrap();
        assert!(selector_matches(&t, 0, 4) && !selector_matches(&t, 0, 3));
        // the documented limitation: a later positive term doesn't exclude lower levels
        let t = parse_selector("*.debug;local6.err").unwrap();
        assert!(selector_matches(&t, 22, 6));
        let t = parse_selector("*.info;mail.!err").unwrap();
        assert!(selector_matches(&t, mail, 4) && !selector_matches(&t, mail, 3));
        assert_eq!(describe_selector(&parse_selector("*.emerg").unwrap()), "every facility: emergencies only");
        assert_eq!(parse_selector("security.warn").unwrap()[0], Term { facs: Some(vec![4]), cmp: Cmp::AtLeast(4) });
        // not selectors
        assert!(parse_selector("/var/log/x").is_none());
        assert!(parse_selector("module(load=\"imuxsock\")").is_none());
        assert!(parse_selector("bogus.info").is_none());
    }

    /// Both action syntaxes.
    #[test]
    fn actions_in_both_syntaxes() {
        assert_eq!(parse_action("-/var/log/mail.log").label(), "/var/log/mail.log (no sync after each write)");
        assert_eq!(parse_action("/var/log/x;RSYSLOG_TraditionalFileFormat").target, "/var/log/x");
        assert_eq!(parse_action("@@logs.example.net:6514").label(), "remote logs.example.net:6514 (TCP)");
        assert_eq!(parse_action("@10.0.0.5").label(), "remote 10.0.0.5 (UDP)");
        assert_eq!(parse_action(":omusrmsg:*").kind, Kind::Users);
        assert_eq!(parse_action("stop").kind, Kind::Discard);
        assert_eq!(parse_action("action(type=\"omfile\" file=\"/var/log/fw.log\")").target, "/var/log/fw.log");
        assert_eq!(parse_action("action(type=\"omfwd\" target=\"siem.example\" port=\"514\" protocol=\"tcp\")").label(), "remote siem.example:514 (TCP)");
        assert_eq!(parse_action("action(type=\"omfile\" dynaFile=\"PerHost\")").label(), "template PerHost (file name built per message)");
    }

    /// A Debian-style rsyslog.conf with an include, a RainerScript forward, a property filter,
    /// an if block and a multi-line action.
    fn debian_root(tag: &str) -> Ctx {
        let root = tree(
            tag,
            &[
                (
                    "/etc/rsyslog.conf",
                    "module(load=\"imuxsock\")\nmodule(load=\"imklog\" permitnonkernelfacility=\"on\")\n$IncludeConfig /etc/rsyslog.d/*.conf\n\
                     *.*;auth,authpriv.none\t\t-/var/log/syslog\nauth,authpriv.*\t\t\t/var/log/auth.log\nkern.*\t\t\t\t-/var/log/kern.log\n\
                     mail.*\t\t\t\t-/var/log/mail.log\nmail.err\t\t\t/var/log/mail.err\n*.emerg\t\t\t\t:omusrmsg:*\n",
                ),
                (
                    "/etc/rsyslog.d/50-siem.conf",
                    "# forward everything\n*.* action(type=\"omfwd\"\n  target=\"siem.example\" port=\"6514\"\n  protocol=\"tcp\")\n\
                     :programname, isequal, \"sshd\" /var/log/sshd.log\n& stop\n\
                     if $programname == 'nginx' then {\n  action(type=\"omfile\" file=\"/var/log/nginx-syslog.log\")\n  stop\n}\n",
                ),
                ("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n#ForwardToSyslog=yes\nSystemMaxUse=500M\n"),
                ("/var/log/journal/abc123/system.journal", "xxxxxxxxxx"),
                ("/var/log/syslog", "a"),
                ("/var/log/syslog.1", "bb"),
                ("/var/log/syslog.2.gz", "ccc"),
                ("/var/log/auth.log", "a"),
                ("/var/log/wtmp", ""),
                ("/var/log/nginx/access.log", "x"),
                ("/var/log/nginx/access.log-20261201.gz", "xx"),
                ("/var/log/audit/audit.log", "x"),
                ("/etc/audit/auditd.conf", "log_file = /var/log/audit/audit.log\nmax_log_file = 8\nnum_logs = 5\nmax_log_file_action = ROTATE\n"),
                ("/etc/logrotate.conf", "weekly\nrotate 4\ninclude /etc/logrotate.d\n"),
                ("/etc/logrotate.d/rsyslog", "/var/log/syslog\n/var/log/auth.log\n{\n\trotate 7\n\tdaily\n\tcompress\n\tpostrotate\n\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n"),
                ("/etc/logrotate.d/nginx", "/var/log/nginx/*.log {\n  daily\n  rotate 14\n  compress\n}\n"),
                ("/usr/lib/systemd/system/logrotate.timer", "[Timer]\nOnCalendar=daily\n"),
                ("/proc/812/comm", "rsyslogd\n"),
            ],
        );
        // rsyslogd has /var/log/syslog open
        std::fs::create_dir_all(root.p("/proc/812/fd")).unwrap();
        std::os::unix::fs::symlink("/var/log/syslog", root.p("/proc/812/fd/7")).unwrap();
        Ctx::fake(
            root,
            Family::Debian,
            &[
                ("auditctl -l", 0, "-w /etc/passwd -p wa -k identity\n-a always,exit -F arch=b64 -S execve -F euid=0 -F key=rootcmd\n-e 2\n"),
                (
                    "journalctl --no-pager -b -o json --output-fields=SYSLOG_IDENTIFIER,_COMM,PRIORITY,_SYSTEMD_UNIT,_TRANSPORT,SYSLOG_FACILITY --lines=20000",
                    0,
                    "{\"SYSLOG_IDENTIFIER\":\"sshd\",\"PRIORITY\":\"6\",\"SYSLOG_FACILITY\":\"4\",\"_SYSTEMD_UNIT\":\"ssh.service\",\"_TRANSPORT\":\"syslog\",\"__REALTIME_TIMESTAMP\":\"1700000000000000\"}\n\
                     {\"SYSLOG_IDENTIFIER\":\"sshd\",\"PRIORITY\":\"3\",\"SYSLOG_FACILITY\":\"10\",\"_SYSTEMD_UNIT\":\"ssh.service\",\"_TRANSPORT\":\"syslog\",\"__REALTIME_TIMESTAMP\":\"1700000001000000\"}\n\
                     {\"SYSLOG_IDENTIFIER\":\"kernel\",\"PRIORITY\":\"4\",\"_TRANSPORT\":\"kernel\",\"__REALTIME_TIMESTAMP\":\"1700000002000000\"}\n\
                     {\"_COMM\":\"cron\",\"PRIORITY\":\"6\",\"SYSLOG_FACILITY\":\"9\",\"_TRANSPORT\":\"syslog\",\"__REALTIME_TIMESTAMP\":\"1700000003000000\"}\n",
                ),
            ],
        )
    }

    /// The whole picture on a Debian-like host: rules from both files, journald settings with
    /// their sources, the files with writers, rotation and the process holding them open, and
    /// where each program's entries go.
    #[test]
    fn a_debian_host_end_to_end() {
        let ctx = debian_root("debian");
        let r = collect(&ctx);
        assert_eq!(r.syslog, "rsyslog");
        assert!(r.syslog_running);
        assert!(r.syslog_gets_journal, "{}", r.syslog_input);
        assert_eq!(r.syslog_files, ["/etc/rsyslog.conf", "/etc/rsyslog.d/50-siem.conf"]);
        let rs: Vec<(String, String)> = r.rules.iter().filter(|x| x.source == "rsyslog").map(|x| (x.filter.clone(), x.dest.label())).collect();
        for want in [
            ("*.*;auth,authpriv.none", "/var/log/syslog (no sync after each write)"),
            ("auth,authpriv.*", "/var/log/auth.log"),
            ("*.emerg", "terminals of *"),
            ("*.*", "remote siem.example:6514 (TCP)"),
            (":programname, isequal, \"sshd\"", "/var/log/sshd.log"),
            (":programname, isequal, \"sshd\"", "discarded (stop)"),
            ("if $programname == 'nginx'", "/var/log/nginx-syslog.log"),
            ("if $programname == 'nginx'", "discarded (stop)"),
        ] {
            assert!(rs.iter().any(|(f, d)| f == want.0 && d == want.1), "missing {want:?} in {rs:#?}");
        }
        assert!(r.rules.iter().any(|x| x.place == "/etc/rsyslog.d/50-siem.conf:2" && x.file == "/etc/rsyslog.d/50-siem.conf"), "the multi-line action keeps its first line, and its file");
        // journald: set in a file, shown as a commented default, or documented
        let s = |k: &str| r.journal.settings.iter().find(|s| s.key == k).unwrap().clone();
        assert_eq!((s("SystemMaxUse").value, s("SystemMaxUse").from), ("500M".into(), "/etc/systemd/journald.conf".into()));
        assert_eq!(s("ForwardToSyslog").value, "yes");
        assert!(s("ForwardToSyslog").from.starts_with("default (shown in"));
        assert_eq!(s("MaxRetentionSec").from, "default (journald.conf(5))");
        assert!(r.journal.storage.starts_with("persistent"), "{}", r.journal.storage);
        assert_eq!(r.journal.size, 10);
        // audit
        assert_eq!(r.audit.rules.len(), 3);
        assert_eq!(r.audit.rules[0].1, "writes, attribute changes of /etc/passwd (key identity)");
        assert_eq!(r.audit.rules[1].1, "system calls execve run as root (key rootcmd)");
        assert_eq!(r.audit.rules[2].1, "rules locked until reboot (-e 2)");
        // files
        let f = |p: &str| r.files.iter().find(|f| f.path == p).unwrap_or_else(|| panic!("{p} missing: {:#?}", r.files)).clone();
        let syslog = f("/var/log/syslog");
        assert_eq!((syslog.rotated, syslog.rotated_size), (2, 5));
        assert_eq!(syslog.open_by, ["rsyslogd (812)"]);
        assert_eq!(syslog.rotation, "daily, keep 7, compressed");
        assert!(syslog.what.contains("everything, except auth, authpriv"), "{}", syslog.what);
        assert_eq!(f("/var/log/wtmp").writers, ["login, sshd, systemd (utmp records)"]);
        assert_eq!(f("/var/log/nginx/access.log").rotated, 1);
        assert_eq!(f("/var/log/nginx/access.log").rotation, "daily, keep 14, compressed");
        assert_eq!(f("/var/log/audit/audit.log").rotation, "auditd: ROTATE at 8 MiB, keep 5");
        assert!(f("/var/log/kern.log").size == 0, "named by a rule though not there yet");
        assert!(r.files.iter().any(|f| f.path == "/var/log/journal" && f.size == 10));
        assert!(!r.files.iter().any(|f| f.path.ends_with(".gz") || f.path.ends_with(".1")), "rotated copies are counted, not listed");
        assert_eq!(r.rotate_how, "logrotate.timer runs it (daily unless the timer says otherwise)");
        // sources
        let src = sources(&ctx, &r.rules, r.syslog_gets_journal).unwrap();
        let sshd = src.iter().find(|s| s.ident == "sshd").unwrap();
        assert_eq!((sshd.count, sshd.worst, sshd.unit.as_str()), (2, 3, "ssh.service"));
        assert!(sshd.dests.contains(&"/var/log/auth.log".to_string()), "{:?}", sshd.dests);
        assert!(sshd.dests.contains(&"/var/log/sshd.log".to_string()), "the property filter: {:?}", sshd.dests);
        assert!(!sshd.dests.iter().any(|d| d.starts_with("/var/log/syslog")), "auth is excluded from syslog: {:?}", sshd.dests);
        let kernel = src.iter().find(|s| s.ident == "kernel").unwrap();
        assert!(kernel.dests.iter().any(|d| d.starts_with("/var/log/kern.log")), "{:?}", kernel.dests);
        assert!(src.iter().any(|s| s.ident == "cron"), "the command name stands in for a missing identifier");
    }

    /// syslog-ng: destinations, filters and log statements.
    #[test]
    fn syslog_ng_rules() {
        let root = tree(
            "ng",
            &[(
                "/etc/syslog-ng/syslog-ng.conf",
                "@version: 4.3\n@include \"scl.conf\"\nsource s_src { system(); internal(); };\n\
                 destination d_auth { file(\"/var/log/auth.log\"); };\ndestination d_net { network(\"10.1.1.1\" transport(\"tcp\") port(514)); };\n\
                 filter f_auth { facility(auth, authpriv); };\n\
                 log { source(s_src); filter(f_auth); destination(d_auth); };\nlog { source(s_src); destination(d_net); };\n",
            )],
        );
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        let (rules, files) = syslog_ng(&ctx);
        assert_eq!(files, ["/etc/syslog-ng/syslog-ng.conf"]);
        let got: Vec<(String, String)> = rules.iter().map(|r| (r.filter.clone(), r.dest.label())).collect();
        assert_eq!(got, [("f_auth: facility(auth, authpriv)".to_string(), "/var/log/auth.log".to_string()), ("every message".to_string(), "remote 10.1.1.1 (TCP)".to_string())]);
    }

    /// Rotated names.
    #[test]
    fn rotated_names() {
        assert_eq!(rotated_base("syslog.2.gz").as_deref(), Some("syslog"));
        assert_eq!(rotated_base("auth.log.1").as_deref(), Some("auth.log"));
        assert_eq!(rotated_base("messages-20261201").as_deref(), Some("messages"));
        assert_eq!(rotated_base("dnf.log").as_deref(), None);
        assert_eq!(rotated_base("eipp.log.xz").as_deref(), Some("eipp.log"));
        assert_eq!(rotated_base("ctrlpanel-rs-0.6.0"), None);
    }
}
