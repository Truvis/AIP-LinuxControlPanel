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

/// `value` with any user:password@ in a URL taken out (proxy variables carry them, with or without
/// the http:// before it).
fn without_userinfo(value: &str) -> String {
    let (scheme, rest) = value.split_once("://").map_or(("", value), |(s, r)| (&value[..s.len() + 3], r));
    match rest.split_once('@').filter(|(u, _)| !u.contains(['/', ' ']) && (!scheme.is_empty() || u.contains(':'))) {
        Some((_, host)) => format!("{scheme}(credentials removed)@{host}"),
        None => value.to_string(),
    }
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
    let says = |p: &&str| matches!(*p, "pass" | "pwd" | "credentials") || ["password", "passwd", "passphrase", "secret", "token", "apikey"].iter().any(|s| p.ends_with(s));
    parts.iter().any(says) || parts.windows(2).any(|w| matches!(w, ["api" | "access" | "account", "key"]))
}

/// Options that take a secret under a name that doesn't say so: the program's name starts with the
/// first, the option is the second; whether its value may be the next word (mysql's -p asks for the
/// password then).
const SECRET_OPTIONS: [(&str, &str, bool); 10] = [("mysql", "-p", false), ("mariadb", "-p", false), ("sshpass", "-p", true), ("curl", "-u", true), ("curl", "--user", true), ("curl", "-U", true), ("curl", "--proxy-user", true), ("redis-cli", "-a", true), ("ldapsearch", "-w", true), ("ldapmodify", "-w", true)];

/// A walk over the words of a command line that leaves its secrets out.
#[derive(Default)]
struct Mask {
    /// The options the program named last takes a secret with, until each is met.
    options: Vec<(&'static str, bool)>,
    /// What the next word is.
    next: Next,
}

/// See [`Mask::next`].
#[derive(Default)]
enum Next {
    #[default]
    Plain,
    /// A password or a token.
    Secret,
    /// USER:PASSWORD.
    Login,
    /// The value of an Authorization header: a scheme and what goes with it.
    Header,
}

impl Mask {
    /// One argument, or a command line in one string, word by word.
    fn line(&mut self, a: &str) -> String {
        a.split(' ').filter_map(|w| self.word(w)).collect::<Vec<_>>().join(" ")
    }

    /// One argument. A secret in it goes on to its end, whatever is in it, but in a `command` for a shell
    /// (after -c) it ends with its word.
    fn arg(&mut self, a: &str, command: bool) -> String {
        if !a.starts_with('-') && matches!(self.next, Next::Secret | Next::Login) {
            return self.word(a).unwrap_or_default();
        }
        // NAME=value, after --env= too
        let mut at = 0;
        while !command && let Some((name, value)) = a[at..].split_once('=').filter(|(n, _)| n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))) {
            at += name.len() + 1;
            if holds_secret(name, value) {
                return format!("{}{LEFT_OUT}", &a[..at]);
            }
        }
        self.line(a)
    }

    /// One word; None for one that goes with the one left out after it.
    fn word(&mut self, w: &str) -> Option<String> {
        if w.is_empty() {
            return Some(String::new());
        }
        match std::mem::take(&mut self.next) {
            // (an option after --password: the program asks for it)
            Next::Secret if !w.starts_with('-') => return Some(LEFT_OUT.into()),
            Next::Login if !w.starts_with('-') => return Some(login(w)),
            Next::Header if matches!(w.to_ascii_lowercase().as_str(), "bearer" | "basic" | "digest" | "token") => {
                self.next = Next::Header;
                return None;
            }
            Next::Header => return Some(LEFT_OUT.into()),
            _ => {}
        }
        let program = w.rsplit('/').next().unwrap_or(w);
        let its: Vec<(&str, bool)> = SECRET_OPTIONS.iter().filter(|(p, _, _)| program.starts_with(p)).map(|(_, o, apart)| (*o, *apart)).collect();
        if !its.is_empty() {
            self.options = its;
        }
        // (-pPASSWORD, but --user-agent isn't --user)
        if let Some(i) = self.options.iter().position(|(o, _)| w.strip_prefix(o).is_some_and(|v| v.is_empty() || !o.starts_with("--"))) {
            let (o, apart) = self.options.remove(i);
            let user = matches!(o, "-u" | "-U" | "--user" | "--proxy-user");
            return Some(match &w[o.len()..] {
                "" if !apart => w.into(),
                "" => {
                    self.next = if user { Next::Login } else { Next::Secret };
                    w.into()
                }
                v if user => format!("{o}{}", login(v)),
                _ => format!("{o}{LEFT_OUT}"),
            });
        }
        // a header's name, and an option whose value comes next
        if w.eq_ignore_ascii_case("authorization:") {
            self.next = Next::Header;
        } else if (w.ends_with(':') || w.starts_with("--")) && !w.contains('=') && secret_name(w) {
            self.next = Next::Secret;
        }
        if w.starts_with("pass:") {
            return Some(format!("pass:{LEFT_OUT}")); // openssl's -passin
        }
        // NAME=value and --name=value, in an address (?a=1&token=x) or a list (user=u,password=x) too
        Some(without_userinfo(w).split_inclusive(['?', '&', ';', ',']).map(assignment).collect())
    }
}

/// USER:PASSWORD without the password.
fn login(w: &str) -> String {
    w.split_once(':').map_or_else(|| w.to_string(), |(u, _)| format!("{u}:{LEFT_OUT}"))
}

/// Whether NAME=value has a secret for its value; PWD=/srv is a directory.
fn holds_secret(name: &str, value: &str) -> bool {
    secret_name(name) && !value.is_empty() && !(name.eq_ignore_ascii_case("pwd") && value.starts_with('/'))
}

/// NAME=value without the value when the name says it is a secret; the value can be another one
/// (--env=DB_PASSWORD=x).
fn assignment(w: &str) -> String {
    let Some((name, v)) = w.split_once('=') else { return w.to_string() };
    let (value, end) = v.strip_suffix(['?', '&', ';', ',']).map_or((v, ""), |x| (x, &v[x.len()..]));
    if !holds_secret(name, value) {
        return format!("{name}={}", assignment(v));
    }
    format!("{name}={LEFT_OUT}{end}")
}

/// A process's arguments with the passwords and tokens in them left out, where an option, a name or
/// the program says that is what they are. Command lines are evidence, so the rest stays as it ran.
fn without_secrets(args: &[String]) -> Vec<String> {
    let mut m = Mask::default();
    let mut command = false;
    let shown = |a: &String| {
        let s = m.arg(a, command);
        command = a.starts_with('-') && !a.starts_with("--") && a.ends_with('c');
        s
    };
    args.iter().map(shown).collect()
}

/// [`without_secrets`] for a command line in one string, where a secret ends isn't known: at a space.
pub(crate) fn line_without_secrets(line: &str) -> String {
    Mask::default().line(line)
}

/// A process's command line without its secrets: by its arguments, as long as they are those of `line`.
fn shown_command(pid: i32, line: &str) -> String {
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
        assert_eq!(without_userinfo("http://proxy:3128/a@b"), "http://proxy:3128/a@b", "an @ in the path is not userinfo");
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
