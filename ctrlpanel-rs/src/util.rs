// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Shared helpers: sanitizing untrusted text, running commands, formatting, time.
//!
//! Every command runs from an argument list (never a shell), with stdin closed, a
//! timeout, and a fixed locale so the output parses the same everywhere.
//!
//! Why these rules:
//! - An argument list instead of `sh -c` means a unit name, file name or user name that
//!   contains spaces, quotes or `;` is passed as one argument and can never become shell syntax.
//! - Closed stdin means a tool that would prompt (a pager, `apt` asking "Do you want to
//!   continue?", `systemctl` asking for a password) gets end-of-file and fails fast instead of
//!   hanging the panel while it waits for input nobody can type.
//! - The timeout ([`CMD_TIMEOUT`]) bounds every call, so one stuck tool (a hung NFS mount
//!   under `df`, an unreachable D-Bus) can't freeze a view.
//! - `LC_ALL=C.UTF-8` keeps number formats, dates and messages in one language, because
//!   callers parse the output (a German `systemctl` says "aktiv", not "active").
//! - Anything that came from the system and will be drawn on screen goes through
//!   [`sanitize`] first: file names, unit descriptions and log lines are attacker-controlled
//!   text on a shared machine, and a terminal executes escape sequences inside them.

use std::io::Read;
use std::path::Path;
use std::process::{ChildStdout, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long any one external command may run before it is killed. 30 seconds is long enough
/// for slow but healthy tools (`apt-get -s` on a big system, `journalctl` over weeks of logs)
/// and short enough that a hung one is noticed. [`run_timeout`] takes a different limit when
/// a caller needs one.
pub const CMD_TIMEOUT: Duration = Duration::from_secs(30);

/// Replace control characters (Unicode Cc: C0, DEL, C1) and bidi controls with U+FFFD, so
/// an escape sequence hidden in a unit description, log line or file name is drawn as
/// inert text instead of being interpreted by the terminal. Tabs become spaces.
pub fn sanitize(s: &str) -> String {
    // Character by character, so multi-byte UTF-8 (accents, CJK, emoji) passes through intact;
    // only the dangerous code points are replaced.
    s.chars()
        .map(|c| match c {
            // A tab would move the cursor to the next tab stop and misalign table columns.
            '\t' => ' ',
            // is_control() covers C0 (0x00-0x1F, which includes ESC 0x1B, the start of every escape
            // sequence), DEL (0x7F) and C1 (0x80-0x9F, which includes the single-byte CSI 0x9B that
            // some terminals accept). The ranges are the bidi embedding/override (U+202A-U+202E) and
            // isolate (U+2066-U+2069) controls, which reorder how text is displayed and can make a
            // file name read as something else ("Trojan Source", CVE-2021-42574).
            c if c.is_control() || matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069) => '\u{FFFD}',
            c => c,
        })
        .collect()
}

/// Split command output into lines, drop the blank ones, and sanitize each, ready to show in a
/// text pane.
pub fn sanitize_lines(s: &str) -> Vec<String> {
    s.lines().filter(|l| !l.trim().is_empty()).map(sanitize).collect()
}

/// The result of one external command: its exit code and everything it printed.
/// Output is decoded lossily, so a tool printing invalid UTF-8 (a file name in Latin-1, say)
/// can't make the panel fail; bad bytes become U+FFFD.
#[derive(Debug, Clone, Default)]
pub struct Output {
    /// Exit code, with the conventions shells use for the cases where there is none:
    /// 127 the command wasn't found, 126 it couldn't be started, 124 it timed out (as
    /// `timeout(1)` reports), 128+N it was killed by signal N, and 1 when waiting for it failed.
    pub code: i32,
    /// Everything written to stdout.
    pub out: String,
    /// Everything written to stderr, or a message ctrlpanel wrote in its place (timed out,
    /// stopped by a signal, not found).
    pub err: String,
}

impl Output {
    /// Did the command succeed (exit code 0)?
    pub fn ok(&self) -> bool {
        self.code == 0
    }

    /// First non-empty line of stderr (or stdout), sanitized, for status messages. systemctl's
    /// progress notes (the links it created or removed, SysV syncing) come before its error and
    /// are skipped.
    pub fn reason(&self) -> String {
        // stderr first: that's where tools explain a failure. stdout second, for tools that print
        // their errors there (`ufw`, some `firewall-cmd` messages).
        // progress and housekeeping lines, not the failure: systemctl's, and yum's on a system
        // without the C.UTF-8 locale (CentOS 7)
        let note = |l: &str| ["Created symlink ", "Removed \"", "Removed '", "Removed /", "Synchronizing state of ", "Executing: ", "Failed to set locale", "Loaded plugins:", "Determining fastest mirrors"].iter().any(|p| l.starts_with(p));
        let mut lines = self.err.lines().chain(self.out.lines()).map(str::trim).filter(|l| !l.is_empty() && !note(l));
        match lines.next() {
            // a heading alone ("Error:", dnf's): the reason is the line after it
            Some(l) if l.ends_with(':') && !l.contains(' ') => match lines.next() {
                Some(n) => sanitize(&format!("{l} {n}")),
                None => sanitize(l),
            },
            Some(l) => sanitize(l),
            // Nothing printed at all: the exit code is the only clue.
            None => format!("exit {}", self.code),
        }
    }
}

/// A message with Rust's " (os error N)" taken off the I/O errors in it: "No such file or
/// directory (os error 2)" reads "No such file or directory".
pub fn plain_io(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(" (os error ") {
        out.push_str(&rest[..i]);
        let after = &rest[i + " (os error ".len()..];
        match after.find(')') {
            Some(j) if j > 0 && after[..j].chars().all(|c| c.is_ascii_digit() || c == '-') => rest = &after[j + 1..],
            _ => {
                out.push_str(" (os error ");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Run a command with the standard timeout. `argv[0]` is the program (looked up on PATH),
/// the rest are its arguments, passed as-is with no shell in between.
pub fn run(argv: &[&str]) -> Output {
    run_timeout(argv, CMD_TIMEOUT)
}

/// [`run`] for an argument list made of owned strings (plans store their commands that way,
/// because they are serialized into the change record).
pub fn run_owned(argv: &[String]) -> Output {
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    run_timeout(&refs, CMD_TIMEOUT)
}

/// How long a pipe may stay silent, once the program has ended, before what it has printed counts
/// as complete. A pipe ends when every process holding it has closed it, and one the program left
/// running (a daemon a SysV script started, a wrapper's own child) can hold it for ever.
const QUIET: Duration = Duration::from_secs(2);

/// The most of one pipe that is kept, as much as [`crate::fsys::read_file`] reads: some of what
/// programs print comes from the network or from other accounts, who choose how much.
pub(crate) const OUTPUT_MAX: usize = 256 << 20;

/// One of a program's output pipes, read on a thread of its own.
struct Pipe {
    /// What it has printed so far.
    text: Arc<Mutex<Vec<u8>>>,
    /// Closed once the pipe has ended.
    open: Receiver<()>,
}

impl Pipe {
    /// Start reading `from`.
    fn read(mut from: impl Read + Send + 'static) -> Pipe {
        let text = Arc::new(Mutex::new(Vec::new()));
        let to = Arc::downgrade(&text);
        let read = Pipe::read_by(move || {
            let mut b = [0u8; 16384];
            loop {
                match from.read(&mut b) {
                    Ok(0) => break,
                    // Read to the end even once nobody waits for it any more (the text is gone then): a
                    // pipe closed on a daemon that still writes to it would end it with SIGPIPE.
                    Ok(n) => {
                        if let Some(t) = to.upgrade() {
                            let mut t = t.lock().unwrap_or_else(|e| e.into_inner());
                            let room = OUTPUT_MAX - t.len();
                            t.extend_from_slice(&b[..n.min(room)]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        Pipe { text, ..read }
    }

    /// One that `reader` reads, on a thread of its own, and of which nothing is kept here.
    fn read_by(reader: impl FnOnce() + Send + 'static) -> Pipe {
        let (keep, open) = channel::<()>();
        thread::spawn(move || {
            let _keep = keep;
            reader();
        });
        Pipe { text: Arc::default(), open }
    }

    /// How much it has printed.
    fn len(&self) -> usize {
        self.text.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Everything printed to both pipes, once the program has ended: up to their end, or to
    /// [`QUIET`] with nothing new, or to `until` where something it left running goes on printing.
    fn finish(pipes: [Pipe; 2], until: Instant) -> [String; 2] {
        // Counted in short waits rather than one long one: after the whole machine stood still (a
        // suspend, heavy swapping) one long wait is over before the readers get their turn.
        let step = Duration::from_millis(100);
        let (mut had, mut quiet) = (0, Duration::ZERO);
        while let Some(p) = pipes.iter().find(|p| p.open.try_recv() == Err(TryRecvError::Empty)) {
            if p.open.recv_timeout(step) != Err(RecvTimeoutError::Timeout) {
                continue;
            }
            let now = pipes.iter().map(Pipe::len).sum();
            quiet = if now == had { quiet + step } else { Duration::ZERO };
            had = now;
            if quiet >= QUIET || Instant::now() >= until {
                break;
            }
        }
        pipes.map(|p| String::from_utf8_lossy(&std::mem::take(&mut *p.text.lock().unwrap_or_else(|e| e.into_inner()))).into_owned())
    }
}

/// Kill `child`, not waited for yet, and everything it started that is still under it. A step that
/// ran out of time is undone next, and what `sh -c`, dracut or fsadm had running went on with the
/// change beside that. What has let go of its parent (a daemon) isn't found, and goes on.
///
/// Not by a process group of its own: Ctrl-C reaches the commands only in the terminal's.
fn kill_tree(child: u32) {
    // (its parent, when it started), from /proc/PID/stat
    let stat = |pid: i32| std::fs::read_to_string(format!("/proc/{pid}/stat")).ok().and_then(|t| crate::sys::proc::parse_stat(&t)).map(|s| (s.2, s.6));
    // SAFETY: kill(2) with a PID and a signal number; one that is gone is no matter.
    let send = |pid: i32, sig: i32| unsafe { libc::kill(pid, sig) };
    // Stopped first, parents before children: a stopped process starts nothing more, and doesn't
    // take the exit of its children, so that no PID found here can become another process's before
    // the kill.
    let mut tree: Vec<(i32, (i32, u64))> = vec![(child as i32, (0, 0))];
    send(child as i32, libc::SIGSTOP);
    // again until nothing new turns up: one may have started another just before it stopped
    for _ in 0..16 {
        let all: Vec<(i32, (i32, u64))> = crate::sys::proc::pids().into_iter().filter_map(|p| Some((p, stat(p)?))).collect();
        let known = tree.len();
        // a parent's children are looked at after it, whatever the order of the PIDs
        let mut i = 0;
        while i < tree.len() {
            for (p, s) in all.iter().filter(|(_, s)| s.0 == tree[i].0).copied().collect::<Vec<_>>() {
                if !tree.iter().any(|t| t.0 == p) && stat(p) == Some(s) {
                    send(p, libc::SIGSTOP);
                    tree.push((p, s));
                }
            }
            i += 1;
        }
        if tree.len() == known {
            break;
        }
    }
    // Children before parents, so no parent is left to take a PID back while its children are gone
    // through. The start time says it is still the process stopped above; its parent needn't be the
    // same any more (something else may have ended that), and it can't be left standing still.
    for (p, s) in tree[1..].iter().rev() {
        if stat(*p).is_some_and(|now| now.1 == s.1) {
            send(*p, libc::SIGKILL);
        }
    }
    send(child as i32, libc::SIGKILL);
}

/// Run argv with a timeout, capturing stdout and stderr (lossy UTF-8).
///
/// stdout and stderr are each read on their own thread while the main thread waits: a
/// program that fills one pipe's buffer (64 KiB on Linux) blocks until someone reads it, so
/// reading them one after the other could deadlock with a chatty program. When the timeout
/// passes the child is killed, with what it started, and reaped, so no zombie is left behind.
///
/// The output is complete when the program and everything it started have ended. Something it
/// leaves running that keeps the pipes open is waited for only while it prints ([`QUIET`]), and
/// for no longer than the timeout or [`CMD_TIMEOUT`], whichever is shorter.
pub fn run_timeout(argv: &[&str], timeout: Duration) -> Output {
    run_env_timeout(argv, &[], timeout)
}

/// [`run_timeout`] with extra environment variables (`PGPASSFILE` naming a private file, say);
/// never a secret itself in a variable another process could read.
pub fn run_env_timeout(argv: &[&str], env: &[(&str, &str)], timeout: Duration) -> Output {
    run_piped(argv, env, timeout, Pipe::read)
}

/// [`run_timeout`] for an answer that can be longer than memory: `read` gets it as it comes, up to where the
/// program ended or was stopped, and what it makes of it is given back, with an [`Output`] that has no text.
/// None if it didn't come to its end.
pub fn run_reading<T: Send + 'static>(argv: &[&str], timeout: Duration, read: impl FnOnce(&mut dyn Read) -> T + Send + 'static) -> (Option<T>, Output) {
    let (give, made) = channel();
    let o = run_piped(argv, &[], timeout, |mut out| {
        Pipe::read_by(move || {
            let _ = give.send(read(&mut out));
        })
    });
    // The program is over, so there is little left to read. This waits longer only where a failing disk holds
    // it, or something it left running has the pipe.
    (made.recv_timeout(CMD_TIMEOUT).ok(), o)
}

/// [`run_env_timeout`], with stdout read by what `out` makes of it.
fn run_piped(argv: &[&str], env: &[(&str, &str)], timeout: Duration, out: impl FnOnce(ChildStdout) -> Pipe) -> Output {
    // Nothing to run: report failure rather than panicking on argv[0].
    if argv.is_empty() {
        return Output { code: 1, ..Default::default() };
    }
    // The environment is the caller's, plus overrides that make output stable and
    // non-interactive:
    // - LC_ALL=C.UTF-8: one language and number format, but still UTF-8 so non-ASCII file names
    //   and descriptions survive (plain "C" would turn them into escapes or question marks).
    // - SYSTEMD_COLORS=0, NO_COLOR=1: no ANSI colour codes in output that gets parsed or drawn.
    // - SYSTEMD_PAGER="" and PAGER=cat: systemctl, journalctl and git would otherwise start
    //   `less` when they think a human is reading.
    // - DEBIAN_FRONTEND=noninteractive: apt and dpkg never open a debconf dialog; they take the
    //   default answers instead of waiting on a closed stdin.
    // - UCF_FORCE_CONFFOLD=1: a configuration file ucf manages (not a dpkg conffile) that was
    //   changed here is kept without asking (ucf(1)); ucf before 3.0047 (Debian 12, Ubuntu 24.04)
    //   doesn't follow dpkg's --force-confold.
    // found the way `which` finds it (PATH, then the sbin and bin directories), so a program
    // `which` reports is one that runs, under a reduced PATH (sudo's secure_path) too
    let spawned = Command::new(bin_path(argv[0]))
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C.UTF-8")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "")
        .env("PAGER", "cat")
        .env("NO_COLOR", "1")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("UCF_FORCE_CONFFOLD", "1")
        .envs(env.iter().copied())
        .spawn();
    // Spawning fails before anything runs. Map the two common cases to the exit codes a shell
    // would give, so callers can tell "not installed" (127) from "couldn't run" (126).
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Output { code: 127, out: String::new(), err: format!("{}: command not found", argv[0]) };
        }
        Err(e) => return Output { code: 126, out: String::new(), err: format!("{}: {e}", argv[0]) },
    };
    // Take ownership of the pipe ends so each reader thread can own one. The expect can't fire:
    // both were set to Stdio::piped() above.
    let stdout = out(child.stdout.take().expect("piped stdout"));
    let stderr = Pipe::read(child.stderr.take().expect("piped stderr"));
    // Poll every 10 ms instead of blocking in wait(): a blocking wait couldn't be interrupted
    // when the deadline passes. 10 ms adds no noticeable delay to commands that finish quickly.
    let deadline = Instant::now() + timeout;
    let mut killed = false;
    let code = loop {
        match child.try_wait() {
            // Ended by a signal: 128 + its number, as shells report it.
            Ok(Some(status)) => break status.code().unwrap_or_else(|| 128 + std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(0)),
            // Too slow: kill it (SIGKILL), then reap it so it doesn't stay a zombie.
            // 124 is what timeout(1) exits with, a convention scripts and people recognise.
            Ok(None) if Instant::now() >= deadline => {
                kill_tree(child.id());
                killed = true;
                break 124;
            }
            // Still running and still within the deadline.
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            // waitpid itself failed (should not happen for our own child): report a plain failure.
            Err(_) => break 1,
        }
    };
    if killed {
        // Dead in a moment, except in an uninterruptible wait (a failing disk), which holds even
        // SIGKILL off until it ends: that one is reaped on a thread of its own.
        let until = Instant::now() + QUIET;
        while matches!(child.try_wait(), Ok(None)) {
            if Instant::now() >= until {
                thread::spawn(move || child.wait());
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    // Both pipes end when the last process holding them closes them, which is at once for nearly
    // every command. A killed one's output is cut short anyway: what is there by now is enough.
    let until = Instant::now() + if killed { QUIET } else { timeout.clamp(QUIET, CMD_TIMEOUT) };
    let [out, mut err] = Pipe::finish([stdout, stderr], until);
    // Replace whatever the killed program had written with a clear reason; for a signal, add
    // one only when the program said nothing itself.
    if killed {
        err = format!("{}: timed out after {}s", argv[0], timeout.as_secs());
    } else if code == 124 && argv[0].rsplit('/').next() == Some("timeout") && err.trim().is_empty() {
        // timeout(1)'s own limit (`timeout 60 umount -f DIR`), not this one: say that one
        err = timeout_says(argv);
    } else if code > 128 && err.trim().is_empty() {
        err = format!("{}: stopped by signal {}", argv[0], code - 128);
    }
    Output { code, out, err }
}

/// What `timeout [-k T] [-s SIG] DURATION CMD...` ran out of: "umount: timed out after 60s".
fn timeout_says(argv: &[&str]) -> String {
    let mut i = 1;
    while argv.get(i).is_some_and(|a| a.starts_with('-')) {
        // -k and -s take a value in the next word (unless written -k5 or --kill-after=5)
        i += if matches!(argv[i], "-k" | "-s" | "--kill-after" | "--signal") { 2 } else { 1 };
    }
    let limit = argv.get(i).map_or(String::new(), |d| if d.bytes().all(|c| c.is_ascii_digit()) { format!(" after {d}s") } else { format!(" after {d}") });
    format!("{}: timed out{limit}", argv.get(i + 1).copied().unwrap_or("timeout"))
}

/// Is `cmd` an executable on PATH (or in the sbin directories a non-root PATH may lack)?
///
/// Used to decide which tools a host has (ufw or firewalld, apt or dnf, netplan) before
/// offering anything that needs them. The extra directories matter because `sudo` and
/// non-root shells on Debian don't put /usr/sbin and /sbin on PATH, where most
/// administration tools live.
pub fn which(cmd: &str) -> bool {
    // the same search run() uses, so what is reported installed is what runs
    let p = bin_path(cmd);
    p.contains('/') && is_executable(Path::new(&p))
}

/// Absolute path of `cmd` from PATH or the sbin directories, or `cmd` unchanged if not found.
/// Used for commands that must not depend on the caller's PATH (sshd under sudo, systemd-run).
///
/// Only absolute PATH entries count: a relative entry (".", "bin") would make the result
/// depend on the current directory, which an attacker can choose when sudo keeps PATH.
pub fn bin_path(cmd: &str) -> String {
    // Already a path (absolute or relative): the caller chose it on purpose.
    if cmd.contains('/') {
        return cmd.to_string();
    }
    let path = std::env::var("PATH").unwrap_or_default();
    path.split(':')
        .filter(|d| d.starts_with('/'))
        .chain(["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"])
        .map(|d| Path::new(d).join(cmd))
        .find(|p| is_executable(p))
        .map(|p| p.to_string_lossy().into_owned())
        // Not found anywhere: return the bare name, so running it fails with a normal
        // "command not found" instead of a confusing empty path.
        .unwrap_or_else(|| cmd.to_string())
}

/// A regular file with at least one execute bit set. Directories and broken symlinks don't
/// count; metadata() follows symlinks, so a link to an executable does.
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// Set by --dry-run, for what is written without a plan and so doesn't meet the engine's own check:
/// the network tests' history, the lookups' cache, the panel's settings, a saved capture.
static DRY_RUN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// This run changes nothing (--dry-run).
pub fn set_dry_run() {
    DRY_RUN.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether this run changes nothing (--dry-run).
pub fn dry_run() -> bool {
    DRY_RUN.load(std::sync::atomic::Ordering::Relaxed)
}

/// The whole file as text, or "" when it is missing or unreadable. For /proc and /sys
/// files and optional configuration, where "not there" simply means "nothing to show".
/// Bytes that aren't UTF-8 read as "", as with `read_to_string`; a FIFO or a file too large to
/// hold too ([`crate::fsys::read_file`]), since some of these are in people's home directories.
pub fn read(path: &str) -> String {
    read_text(path).unwrap_or_default()
}

/// [`read`] that says why not: for a file in somebody's home, where `std::fs::read_to_string`
/// would wait for ever on a FIFO put in its place.
pub fn read_text(path: &str) -> std::io::Result<String> {
    String::from_utf8(crate::fsys::read_file(Path::new(path))?).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text"))
}

/// Why `path` can't be read, for people: that it takes root where that is why.
pub fn unreadable(path: &str, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied { format!("{path} can't be read: root needed") } else { format!("{path} can't be read: {e}") }
}

/// [`read`] without the leading and trailing whitespace (most /proc and /sys values end with
/// a newline).
pub fn read_trim(path: &str) -> String {
    read(path).trim().to_string()
}

/// The container this runs in, if any. systemd-detect-virt answers when it is installed;
/// otherwise the same markers it reads (systemd's src/basic/virt.c): the `container`
/// variable that nspawn, Podman and LXC pass to the payload (also in PID 1's environment,
/// which sudo can't strip), /run/host/container-manager and /run/systemd/container, the
/// WSL kernel release, OpenVZ's /proc/vz, and the files Docker and Podman leave in the image.
pub fn container_kind() -> Option<String> {
    // asked once: it can't change while the panel runs, and Ctx::system() (built by many
    // periodic loaders) asks every time
    static KIND: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    KIND.get_or_init(container_kind_now).clone()
}

fn container_kind_now() -> Option<String> {
    // Exit code 127 means systemd-detect-virt isn't installed (minimal images, Alpine), in which
    // case its answer is ignored and the markers are read directly.
    let c = run(&["systemd-detect-virt", "--container"]);
    let read = |p: &str| std::fs::read(p).ok();
    let exists = |p: &str| Path::new(p).exists();
    container_from((c.code != 127).then(|| (c.code, c.out.trim())), std::env::var("container").ok().as_deref(), &read, &exists)
}

/// [`container_kind`] without the system: `detect` is systemd-detect-virt --container's
/// (exit code, output) when it ran.
///
/// Split out so the unit test can feed it any combination of answers, variables and files
/// without touching the real system. The order matches how much each source is trusted:
/// systemd-detect-virt, then the `container` variable, then the files.
fn container_from(detect: Option<(i32, &str)>, var: Option<&str>, read: &dyn Fn(&str) -> Option<Vec<u8>>, exists: &dyn Fn(&str) -> bool) -> Option<String> {
    // A usable answer: trimmed, sanitized (it ends up on screen), and neither empty nor "none".
    let clean = |k: &str| Some(sanitize(k.trim())).filter(|k| !k.is_empty() && k != "none");
    // Older systemd (before the image-file checks) misses Docker and Podman images.
    let image = || exists("/.dockerenv").then(|| "docker".to_string()).or_else(|| exists("/run/.containerenv").then(|| "podman".to_string()));
    // systemd-detect-virt exits 0 with the container kind on stdout, or prints "none" and
    // exits non-zero on bare metal and in VMs. Any other result (timed out, crashed) falls
    // through to the markers.
    match detect {
        Some((0, kind)) if clean(kind).is_some() => return clean(kind),
        Some((_, "none")) => return image(),
        _ => {}
    }
    // A file's content as text, for the marker files below.
    let text = |p: &str| read(p).map(|b| String::from_utf8_lossy(&b).into_owned());
    // PID 1's environment: NUL-separated KEY=VALUE pairs. Container managers set container=...
    // for the payload's init, and unlike our own environment it can't have been cleaned by sudo.
    let pid1 = read("/proc/1/environ").and_then(|b| b.split(|c| *c == 0).find_map(|kv| kv.strip_prefix(b"container=")).map(|v| String::from_utf8_lossy(v).into_owned()));
    var.and_then(clean)
        .or_else(|| text("/run/host/container-manager").as_deref().and_then(clean))
        .or_else(|| text("/run/systemd/container").as_deref().and_then(clean))
        .or_else(|| pid1.as_deref().and_then(clean))
        // WSL kernels carry "microsoft-standard-WSL2" (or "Microsoft" on WSL1) in their release.
        .or_else(|| text("/proc/sys/kernel/osrelease").filter(|r| r.contains("Microsoft") || r.contains("WSL")).map(|_| "wsl".to_string()))
        // /proc/vz exists both inside OpenVZ containers and on the OpenVZ host; only the host has
        // /proc/bc, so "vz without bc" means a container.
        .or_else(|| (exists("/proc/vz") && !exists("/proc/bc")).then(|| "openvz".to_string()))
        .or_else(image)
}

/// systemd-detect-virt's answer ("none" on bare metal), the container kind when it isn't
/// installed, or "" when nothing tells.
///
/// Shown on the dashboard, and used by checks that don't apply in containers (kernel
/// parameters a container can't change, boot settings it doesn't have).
pub fn virt() -> String {
    static VIRT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VIRT.get_or_init(virt_now).clone()
}

fn virt_now() -> String {
    let v = run(&["systemd-detect-virt"]);
    if v.code == 127 {
        return container_kind().unwrap_or_default();
    }
    sanitize(v.out.trim())
}

/// Is the effective user root? Changes need root; the panel still runs read-only without it.
/// The effective UID is what the kernel checks for permissions, so it is the right one even
/// when the binary is started through sudo.
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Whether a keep timer can run here: systemd-run is installed and systemd is the running init
/// (/run/systemd/system exists only then, as sd_booted(3) checks). In a container or on a system
/// booted without systemd the tool may be there but can't start a timer.
pub fn systemd_timer() -> bool {
    which("systemd-run") && std::path::Path::new("/run/systemd/system").is_dir()
}

/// The PATH the panel uses as root: sudo's usual secure_path, every directory owned by root.
pub const SECURE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Variables that make a program load or run code from somewhere else: the dynamic loader's,
/// the interpreters' (dnf, firewall-cmd and many other tools are Python), and the shell's.
pub const LOADER_VARS: [&str; 20] = [
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT", "PERL5LIB", "PERLLIB", "PERL5OPT",
    "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV", "IFS", "CDPATH", "GCONV_PATH", "LOCPATH",
];

/// As root, before anything runs: PATH set to [`SECURE_PATH`], [`LOADER_VARS`] removed, and a
/// umask of 022. Every program the panel starts is found by name in PATH, so a PATH kept from a
/// user (su without -, sudo -E, or a sudoers env_keep) could put a planted systemctl or apt-get
/// first, and PYTHONPATH could hand root's Python tools a planted module (CWE-426, CWE-427). A
/// user's umask of 000 would make files the tools create world-writable. Returns what it took
/// out, for the journal.
///
/// # Safety
/// Changes the process environment: call it before any other thread starts.
pub unsafe fn harden_root_env() -> Vec<String> {
    let mut removed = Vec::new();
    if std::env::var("PATH").as_deref() != Ok(SECURE_PATH) {
        removed.push(format!("PATH={}", sanitize(&std::env::var("PATH").unwrap_or_default())));
        // SAFETY: the caller guarantees no other thread runs yet
        unsafe { std::env::set_var("PATH", SECURE_PATH) };
    }
    for v in LOADER_VARS {
        if std::env::var_os(v).is_some() {
            removed.push(v.to_string());
            // SAFETY: as above
            unsafe { std::env::remove_var(v) };
        }
    }
    // SAFETY: umask has no preconditions
    unsafe { libc::umask(0o022) };
    removed
}

/// The effective user ID this process runs as.
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// The human behind sudo, for audit records.
pub fn actor() -> String {
    // sudo sets SUDO_USER to the invoking user. It is only a hint (a root shell can set it to
    // anything), which is fine for a log line that says who asked for a change; it is never
    // used for an access decision.
    let user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty());
    // SAFETY: getuid has no preconditions and can't fail. The real UID, not the effective one:
    // for a setuid binary it is the caller's.
    let uid = unsafe { libc::getuid() };
    match user {
        Some(u) => format!("{} (via sudo)", sanitize(&u)),
        None => format!("uid {uid}"),
    }
}

/// A byte count for people: "512 B", "1.5 KiB", "3.2 GiB". Binary units (1024), as `df -h`
/// and `du -h` use, so the numbers match what an administrator sees elsewhere.
pub fn fmt_bytes(n: u64) -> String {
    let mut f = n as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if f < 1024.0 || unit == "TiB" {
            return if unit == "B" { format!("{n} B") } else { format!("{f:.1} {unit}") };
        }
        f /= 1024.0;
    }
    // The loop always returns on its last unit ("TiB"), so this line is never reached.
    unreachable!()
}

/// A rate in bytes a second for a table cell: "" when nothing moved, else B/s, KiB/s, MiB/s.
pub fn fmt_rate(r: f64) -> String {
    if r < 1.0 { String::new() } else { format!("{}/s", fmt_bytes(r as u64)) }
}

/// A number of bytes in at most five characters, for a narrow column that says what it holds: "0", "998",
/// "2.1K", "98K", "84.1M". Units of 1024, as [`fmt_bytes`].
pub fn fmt_short(n: f64) -> String {
    let (mut f, mut unit) = (n.max(0.0), "");
    for u in ["K", "M", "G", "T", "P"] {
        // what would be written as 1000 is the next unit's
        if f < 999.5 {
            break;
        }
        (f, unit) = (f / 1024.0, u);
    }
    let s = if unit.is_empty() || f >= 99.95 { format!("{f:.0}") } else { format!("{f:.1}") };
    format!("{}{unit}", s.strip_suffix(".0").unwrap_or(&s))
}

/// A duration for people, with the two most significant units: "5m", "3h 12m", "4d",
/// "4d 6h". Used for uptime and for how long ago something happened.
pub fn fmt_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    match (d, h) {
        (0, 0) if m == 0 => format!("{secs}s"),
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        (_, 0) => format!("{d}d"),
        _ => format!("{d}d {h}h"),
    }
}

/// Seconds since 1970-01-01 UTC. A clock set before 1970 yields 0 rather than a panic.
pub fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A time (seconds since 1970) as local "YYYY-MM-DD HH:MM"; empty for 0 or a time the C
/// library can't convert.
pub fn fmt_local(epoch: i64) -> String {
    if epoch <= 0 {
        return String::new();
    }
    let t = epoch as libc::time_t;
    // SAFETY: localtime_r writes into the provided tm; both pointers are valid.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return String::new();
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
}

/// A local time with seconds, its offset from UTC and the zone's abbreviation
/// ("2026-12-11 18:29:41 +0100 CET"), for records that must say which clock they used
/// (RFC 3227 section 2.1: "indicate whether UTC or local time is used").
pub fn fmt_stamp(epoch: i64) -> String {
    let t = epoch as libc::time_t;
    // SAFETY: localtime_r writes into the provided tm; both pointers are valid.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return String::new();
    }
    let off = tm.tm_gmtoff;
    let zone = if tm.tm_zone.is_null() {
        String::new()
    } else {
        // SAFETY: tm_zone points at a NUL-terminated abbreviation owned by the C library.
        unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) }.to_string_lossy().into_owned()
    };
    let sign = if off < 0 { '-' } else { '+' };
    let a = off.abs();
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} {sign}{:02}{:02} {}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, a / 3600, a % 3600 / 60, sanitize(&zone)).trim_end().to_string()
}

/// Civil date from a Unix timestamp (UTC), Howard Hinnant's algorithm.
/// Returns (year, month 1-12, day 1-31, hour, minute, second).
///
/// Done here instead of pulling in a date crate: the panel only needs UTC timestamps for
/// change records and file names, and this algorithm (days-from-civil, inverted) is exact
/// for every date in the proleptic Gregorian calendar. Reference:
/// <https://howardhinnant.github.io/date_algorithms.html#civil_from_days>
pub fn civil(epoch: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (epoch / 86400) as i64;
    let rem = epoch % 86400;
    // Shift the epoch to 0000-03-01, so leap days fall at the end of the (March-based) year.
    let z = days + 719_468;
    // 400-year eras of 146097 days each, the length of the Gregorian cycle.
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    // Year of era (0-399), correcting for the leap years skipped every 100 years and kept every 400.
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    // Month index counted from March (0 = March ... 11 = February); 153 days span five months.
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    // January and February belong to the next calendar year in the March-based count.
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, (rem / 3600) as u32, (rem % 3600 / 60) as u32, (rem % 60) as u32)
}

/// Seconds since 1970 of a UTC date and time (the inverse of [`civil`], days-from-civil from
/// the same reference); None before 1970.
pub fn epoch_of(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> Option<u64> {
    let (yy, mm2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86400 + hh * 3600 + mm * 60 + ss).ok()
}

/// ISO 8601 UTC timestamp, like 2026-11-24T18:00:00Z, for change records and JSON output.
pub fn iso_utc(epoch: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(epoch);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// The same timestamp without separators (20261124T180000Z), safe in file and directory names.
pub fn compact_utc(epoch: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(epoch);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

/// An address and port of an IPv6 connection in `w` columns: whole groups off its middle, as
/// "[2606:…:8b2c]:443". An IPv4 one always fits.
pub fn short_addr(s: &str, w: usize) -> String {
    let whole = || ellipsize(s, w);
    if s.chars().count() <= w {
        return s.to_string();
    }
    let (open, rest) = s.strip_prefix('[').map_or(("", s), |r| ("[", r));
    let (host, end) = rest.split_once(']').map_or((rest, String::new()), |(h, p)| (h, format!("]{p}")));
    let g: Vec<&str> = host.split(':').collect();
    let Some(last) = g.last().filter(|_| g.len() > 2) else { return whole() };
    let make = |n: usize| format!("{open}{}:…:{last}{end}", g[..n].join(":"));
    // an empty group is a "::" of its own: nothing after it
    let most = g.iter().position(|x| x.is_empty()).unwrap_or(g.len() - 1).min(g.len() - 1);
    (1..=most).rev().map(make).find(|t| t.chars().count() <= w).unwrap_or_else(whole)
}

/// Keep at most `max` chars, ending with an ellipsis when cut.
///
/// Counts characters, not bytes, so it never cuts a multi-byte character in half. The
/// ellipsis takes one of the `max` places.
pub fn ellipsize(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Recursive size of a path in bytes, staying on one filesystem; bounded by `budget` entries.
///
/// The disk-usage browser uses it to size each entry of a directory. Sizes are allocated
/// blocks (st_blocks × 512, as `du` reports), not apparent sizes, so sparse files count for
/// what they really occupy. Filesystems mounted below `path` are skipped (as `du -x` does);
/// `path` may be a mount point itself. The budget caps how many entries are
/// examined, so one huge tree can't keep the background thread busy for minutes; it is
/// shared and decremented across calls, which bounds a whole listing.
pub fn du(path: &Path, budget: &mut usize) -> u64 {
    du_without(path, budget, &Default::default())
}

/// [`du`] that doesn't even ask about some entries: `without` has their names (sanitized), by the
/// directory they are in. Skipping a mount needs its device number, and a share whose server is
/// down doesn't give that: the question waits for ever (see storage::scan).
pub fn du_without(path: &Path, budget: &mut usize, without: &std::collections::HashMap<std::path::PathBuf, Vec<String>>) -> u64 {
    use std::os::unix::fs::MetadataExt;
    // symlink_metadata: a symlink counts as itself (a few bytes) and is never followed, so a
    // link to / can't make the walk loop or leave the starting filesystem.
    let Ok(meta) = std::fs::symlink_metadata(path) else { return 0 };
    if !meta.is_dir() {
        return meta.blocks() * 512;
    }
    let dev = meta.dev();
    let mut total = meta.blocks() * 512;
    // An explicit stack instead of recursion: deep trees (node_modules) can't overflow the
    // thread's stack.
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let out = without.get(&dir);
        for e in entries.flatten() {
            if out.is_some_and(|names| names.contains(&sanitize(&e.file_name().to_string_lossy()))) {
                continue;
            }
            // Out of budget: return the partial total; the caller shows it as a lower bound.
            if *budget == 0 {
                return total;
            }
            *budget -= 1;
            let Ok(m) = e.metadata() else { continue };
            // A mount point: another filesystem, not counted.
            if m.dev() != dev {
                continue;
            }
            total += m.blocks() * 512;
            // DirEntry::metadata doesn't follow symlinks, so the is_symlink check is belt and braces.
            if m.is_dir() && !m.file_type().is_symlink() {
                stack.push(e.path());
            }
        }
    }
    total
}

#[cfg(test)]
mod run_tests {
    use super::{run_reading, run_timeout, CMD_TIMEOUT};
    use std::time::{Duration, Instant};

    /// `sh -c script` within `limit`, and how long it took.
    fn sh(script: &str, limit: Duration) -> (super::Output, Duration) {
        let t = Instant::now();
        let o = run_timeout(&["sh", "-c", script], limit);
        (o, t.elapsed())
    }

    /// A program that ends but leaves one running that holds its output (as a script that starts a
    /// daemon does): what it printed comes back, without waiting for the other to end.
    #[test]
    fn a_program_left_running_doesnt_hold_the_answer() {
        let (o, took) = sh("sleep 25 & echo done; echo oops >&2; exit 3", CMD_TIMEOUT);
        assert_eq!((o.code, o.out.as_str(), o.err.as_str()), (3, "done\n", "oops\n"));
        assert!(took < Duration::from_secs(12), "{took:?}");
    }

    /// What a program prints is kept up to OUTPUT_MAX, and read to its end all the same.
    #[test]
    fn endless_output_is_cut() {
        use std::io::Read;
        let p = super::Pipe::read(std::io::repeat(b'x').take(super::OUTPUT_MAX as u64 + (20 << 20)));
        assert!(p.open.recv_timeout(Duration::from_secs(60)).is_err());
        assert_eq!(p.len(), super::OUTPUT_MAX);
    }

    /// An answer longer than a pipe or the most that is kept is read as it comes, and what was made of it by the time the
    /// program was stopped isn't lost.
    #[test]
    fn a_long_answer_is_read_as_it_comes() {
        let count = |r: &mut dyn std::io::Read| std::io::copy(r, &mut std::io::sink()).unwrap();
        let (n, o) = run_reading(&["head", "-c", "300000000", "/dev/zero"], CMD_TIMEOUT, count);
        assert_eq!((n, o.code, o.out.as_str()), (Some(300_000_000), 0, ""));
        let began = Instant::now();
        let (n, o) = run_reading(&["sh", "-c", "echo first; echo oops >&2; exec sleep 25"], Duration::from_millis(500), count);
        assert_eq!((n, o.code, o.err.as_str()), (Some(6), 124, "sh: timed out after 0s"));
        assert!(began.elapsed() < Duration::from_secs(12), "{:?}", began.elapsed());
        assert_eq!(run_reading(&["/nonexistent"], CMD_TIMEOUT, count).1.code, 127);
    }

    /// The timeout holds too when the program it kills started another: 124, and its reason.
    #[test]
    fn the_timeout_holds_with_a_child_of_the_killed_program() {
        let (o, took) = sh("echo first; sleep 25; echo never", Duration::from_secs(1));
        assert_eq!((o.code, o.out.as_str(), o.err.as_str()), (124, "first\n", "sh: timed out after 1s"));
        assert!(took < Duration::from_secs(12), "{took:?}");
    }

    /// The timeout ends what the program started too, however deep: a step that ran out of time is
    /// undone next, and its children worked on beside that. One that let go of it (a daemon) lives.
    #[test]
    fn the_timeout_ends_the_whole_tree() {
        let f = std::env::temp_dir().join(format!("ctrlpanel-tree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&f);
        std::fs::create_dir_all(&f).unwrap();
        let d = f.display();
        let (o, took) = sh(&format!("(sleep 3; echo x > '{d}/background') >/dev/null 2>&1 & sh -c \"(sleep 3; echo x > '{d}/deep'); echo x > '{d}/next'\"; echo x > '{d}/last'"), Duration::from_secs(1));
        assert_eq!(o.code, 124);
        // nobody holds the pipes any more
        assert!(took < Duration::from_secs(3), "{took:?}");
        let (o, _) = sh(&format!("(setsid sh -c \"sleep 3; echo x > '{d}/daemon'\" >/dev/null 2>&1 &); sleep 25"), Duration::from_secs(1));
        assert_eq!(o.code, 124);
        std::thread::sleep(Duration::from_secs(4));
        let mut left: Vec<String> = std::fs::read_dir(&f).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        let _ = std::fs::remove_dir_all(&f);
        assert_eq!(left, ["daemon"]);
    }

    /// Output that comes after the program itself has ended still counts, and so does more than a
    /// pipe holds.
    #[test]
    fn late_and_long_output_is_complete() {
        let (o, _) = sh("(sleep 1; echo late; sleep 1; echo later) & echo first", CMD_TIMEOUT);
        assert_eq!((o.code, o.out.as_str()), (0, "first\nlate\nlater\n"));
        let (o, took) = sh("head -c 3000000 /dev/zero | tr '\\0' x; echo end >&2", CMD_TIMEOUT);
        assert_eq!((o.code, o.out.len(), o.err.as_str()), (0, 3_000_000, "end\n"));
        // nothing holds the pipes: no wait for quiet
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    /// One left running that writes to the pipe later isn't ended by it (SIGPIPE).
    #[test]
    fn a_program_left_running_can_go_on_writing() {
        let f = std::env::temp_dir().join(format!("ctrlpanel-pipe-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        let (o, _) = sh(&format!("(sleep 4; echo a; sleep 1; echo b; echo alive > '{}') & echo done", f.display()), CMD_TIMEOUT);
        assert_eq!(o.out, "done\n");
        let until = Instant::now() + Duration::from_secs(15);
        while Instant::now() < until && !std::fs::read_to_string(&f).is_ok_and(|t| t == "alive\n") {
            std::thread::sleep(Duration::from_millis(100));
        }
        let t = std::fs::read_to_string(&f);
        let _ = std::fs::remove_file(&f);
        assert_eq!(t.ok().as_deref(), Some("alive\n"));
    }
}

#[cfg(test)]
mod reason_tests {
    use super::Output;
    /// dnf's "Error:" alone on a line takes the line after it; other first lines stand alone.
    #[test]
    fn reason_joins_a_bare_heading() {
        let dnf = Output { code: 1, out: String::new(), err: "Error: \n Problem: The operation would result in broken dependencies for the following protected packages: systemd\n  - package x requires y\n".into() };
        assert_eq!(dnf.reason(), "Error: Problem: The operation would result in broken dependencies for the following protected packages: systemd");
        let apt = Output { code: 100, out: String::new(), err: "E: Unable to locate package nope\n".into() };
        assert_eq!(apt.reason(), "E: Unable to locate package nope");
        assert_eq!(Output { code: 3, out: String::new(), err: String::new() }.reason(), "exit 3");
        assert_eq!(Output { code: 1, out: String::new(), err: "Error:\n".into() }.reason(), "Error:");
    }
}

#[cfg(test)]
mod plain_io_tests {
    /// Rust's error numbers come off; other parentheses stay.
    #[test]
    fn plain_io_drops_error_numbers() {
        assert_eq!(super::plain_io("/etc/x: No such file or directory (os error 2)"), "/etc/x: No such file or directory");
        assert_eq!(super::plain_io("a (os error 13); b (os error 2) left"), "a; b left");
        assert_eq!(super::plain_io("kept (os error x) and (other)"), "kept (os error x) and (other)");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn timeout_names_its_own_limit() {
        assert_eq!(super::timeout_says(&["timeout", "60", "umount", "-f", "/mnt/x"]), "umount: timed out after 60s");
        assert_eq!(super::timeout_says(&["/usr/bin/timeout", "-k", "5", "2m", "mount", "/mnt/x"]), "mount: timed out after 2m");
        assert_eq!(super::timeout_says(&["timeout", "--preserve-status", "15", "stat", "-f", "--", "/x"]), "stat: timed out after 15s");
    }

    /// Every way container_from can learn the container kind, and the precedence between them.
    #[test]
    fn containers_are_found_without_systemd_detect_virt() {
        use std::collections::HashMap;
        let check = |detect: Option<(i32, &str)>, var: Option<&str>, files: &[(&str, &str)]| {
            let f: HashMap<String, Vec<u8>> = files.iter().map(|(p, c)| (p.to_string(), c.as_bytes().to_vec())).collect();
            container_from(detect, var, &|p| f.get(p).cloned(), &|p| f.contains_key(p))
        };
        // systemd-detect-virt answers when installed; "none" still yields to image files.
        assert_eq!(check(Some((0, "lxc\n")), None, &[]).as_deref(), Some("lxc"));
        assert_eq!(check(Some((1, "none")), Some("lxc"), &[]), None);
        assert_eq!(check(Some((1, "none")), None, &[("/.dockerenv", "")]).as_deref(), Some("docker"));
        // Not installed (or failing): the markers it reads.
        assert_eq!(check(None, None, &[]), None);
        assert_eq!(check(None, Some("systemd-nspawn"), &[]).as_deref(), Some("systemd-nspawn"));
        assert_eq!(check(None, Some(""), &[("/run/host/container-manager", "systemd-nspawn\n")]).as_deref(), Some("systemd-nspawn"));
        assert_eq!(check(Some((124, "")), None, &[("/run/systemd/container", "lxc\n")]).as_deref(), Some("lxc"));
        assert_eq!(check(None, None, &[("/proc/1/environ", "PATH=/bin\0container=podman\0HOME=/")]).as_deref(), Some("podman"));
        assert_eq!(check(None, None, &[("/proc/1/environ", "PATH=/bin\0HOME=/")]), None);
        assert_eq!(check(None, None, &[("/proc/sys/kernel/osrelease", "5.15.167.4-microsoft-standard-WSL2\n")]).as_deref(), Some("wsl"));
        assert_eq!(check(None, None, &[("/proc/sys/kernel/osrelease", "6.12.0-arch1\n")]), None);
        assert_eq!(check(None, None, &[("/proc/vz", "")]).as_deref(), Some("openvz"));
        assert_eq!(check(None, None, &[("/proc/vz", ""), ("/proc/bc", "")]), None);
        assert_eq!(check(None, None, &[("/run/.containerenv", "")]).as_deref(), Some("podman"));
        // Escape sequences in a marker are drawn inert.
        assert_eq!(check(None, Some("x\u{1b}[2J"), &[]).as_deref(), Some("x\u{FFFD}[2J"));
    }

    use super::*;

    /// An OSC title-setting sequence, a tab, a right-to-left override and a C1 CSI are all made
    /// inert, while ordinary non-ASCII text is kept.
    #[test]
    fn sanitize_neutralizes_escapes_and_bidi() {
        assert_eq!(
            sanitize("a\x1b]0;PWNED\x07b\tc\u{202e}d\u{9b}e"),
            "a\u{fffd}]0;PWNED\u{fffd}b c\u{fffd}d\u{fffd}e"
        );
        assert_eq!(sanitize("café → ok"), "café → ok");
    }

    /// The epoch, an arbitrary timestamp, and a leap day in a year divisible by 400.
    #[test]
    fn civil_dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    /// Byte and duration formatting at unit boundaries, and cutting with an ellipsis.
    #[test]
    fn formatting() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_duration(3 * 86400 + 7200), "3d 2h");
        assert_eq!(ellipsize("abcdef", 4), "abc…");
        assert_eq!((fmt_rate(0.2), fmt_rate(1536.0)), (String::new(), "1.5 KiB/s".to_string()));
        for (n, want) in [(0.0, "0"), (0.4, "0"), (120.0, "120"), (999.4, "999"), (999.6, "1K"), (1258.0, "1.2K"), (2150.0, "2.1K"), (100_352.0, "98K"), (102_300.0, "99.9K"), (102_390.0, "100K"), (1_021_952.0, "998K"), (88_187_310.0, "84.1M"), (1.5e9, "1.4G"), (f64::MAX, ""), (-3.0, "0"), (f64::NAN, "0")] {
            let s = fmt_short(n);
            assert!(want.is_empty() || s == want, "{n}: {s}, not {want}");
            assert!(n > 1e18 || s.len() <= 5, "{n}: {s}");
        }
    }
}
