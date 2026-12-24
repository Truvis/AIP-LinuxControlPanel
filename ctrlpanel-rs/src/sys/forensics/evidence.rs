// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! A copy of the evidence, taken in the order in which it disappears: first the processes, the network
//! and the kernel's state, then temporary files, then logs and configuration (RFC 3227, 2.1). One tar
//! archive holds it all, with
//!
//! - `case.txt`: which machine, whose case, who collected it, with which program, and what its clock
//!   said against UTC;
//! - `collection.log`: every step with its start and end in UTC, its result, its size;
//! - `manifest.sha256`: the SHA-256 of every member, in the format `sha256sum -c` reads.
//!
//! The archive's own SHA-256 is written beside it, and shown: note it down elsewhere, since whoever can
//! change the archive can change the file beside it too (NIST SP 800-86, 3.1.2: message digests; RFC 3227, 4.1:
//! chain of custody).
//!
//! It changes as little as it can: files are read without touching their access time, links are
//! listed and not followed, nothing is installed and nothing written outside the archive. It does run programs of the
//! machine it examines (ss, ip, journalctl), and a rootkit can lie to those: what the kernel says through
//! /proc is collected as well, so that the two can be compared. It isn't a memory image, nor an image of
//! the disk.

use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde::Serialize;
use sha1::Digest;

use super::hash;
use crate::security::Ctx;
use crate::util::{fmt_bytes, iso_utc, now_epoch, sanitize};

/// What to collect, and for whom.
#[derive(Clone, Debug, Default)]
pub struct Order {
    /// The directory the archive goes to.
    pub dir: String,
    /// The case or ticket number.
    pub case: String,
    /// Who collects it.
    pub examiner: String,
    /// Why, in a line.
    pub note: String,
    /// Logs and configuration too, not only what would be gone after a reboot.
    pub files: bool,
    /// Password hashes, private host keys and the processes' environments too.
    pub secrets: bool,
}

/// What was collected.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Done {
    pub archive: String,
    pub sha256: String,
    /// Its size.
    pub bytes: u64,
    /// Members, without the log and the manifest.
    pub members: usize,
    /// What couldn't be taken, and why.
    pub missed: Vec<(String, String)>,
    pub seconds: u64,
}

/// Where archives go unless told otherwise.
pub const DIR: &str = "/var/lib/ctrlpanel/evidence";
/// The largest file copied, and the most in all.
const FILE_MAX: u64 = 512 << 20;
const TOTAL_MAX: u64 = 8 << 30;
/// What a collection that was given up on says.
const CANCELLED: &str = "cancelled";
/// Copying stops when the target has less room left than this.
const ROOM: u64 = 512 << 20;

// ------------------------------------------------------------------------------- tar

/// A number as a tar field of `n` bytes: octal, with a NUL at the end.
fn octal(v: u64, n: usize) -> Vec<u8> {
    let mut s = format!("{v:0w$o}", w = n - 1).into_bytes();
    s.truncate(n - 1);
    s.push(0);
    s
}

/// A ustar header (POSIX.1-1988) for one member.
fn header(name: &[u8], size: u64, mode: u32, (uid, gid): (u32, u32), mtime: i64, kind: u8) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let mut put = |at: usize, b: &[u8]| h[at..at + b.len()].copy_from_slice(b);
    put(0, &name[..name.len().min(100)]);
    put(100, &octal(u64::from(mode & 0o7777), 8));
    // ids beyond the field's seven digits stand in the extended header
    put(108, &octal(u64::from(uid).min(0o777_7777), 8));
    put(116, &octal(u64::from(gid).min(0o777_7777), 8));
    put(124, &octal(size.min(0o777_7777_7777), 12));
    put(136, &octal(mtime.clamp(0, 0o777_7777_7777) as u64, 12));
    put(148, b"        ");
    put(156, &[kind]);
    put(257, b"ustar\x0000");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// One record of an extended header (pax): "LEN key=value\n", its own length counted in.
fn pax(key: &str, value: &[u8]) -> Vec<u8> {
    let rest = key.len() + value.len() + 3;
    let mut n = rest + 1;
    while rest + n.to_string().len() != n {
        n = rest + n.to_string().len();
    }
    let mut v = format!("{n} {key}=").into_bytes();
    v.extend_from_slice(value);
    v.push(b'\n');
    v
}

/// The archive being written: through gzip where the machine has it.
struct Archive {
    out: Box<dyn Write>,
    gzip: Option<Child>,
    /// "hash  name" of every member.
    manifest: String,
    /// The log of what was done.
    log: String,
    members: usize,
    total: u64,
    top: String,
    missed: Vec<(String, String)>,
    /// The symbolic links found: "path<tab>where it leads".
    links: String,
}

impl Archive {
    /// The headers of one member.
    fn head(&mut self, name: &str, size: u64, mode: u32, ids: (u32, u32), mtime: i64) -> io::Result<()> {
        let full = format!("{}/{name}", self.top);
        let mut ext = Vec::new();
        if full.len() > 100 || !full.is_ascii() {
            ext.extend(pax("path", full.as_bytes()));
        }
        for (k, v, max) in [("uid", u64::from(ids.0), 0o777_7777), ("gid", u64::from(ids.1), 0o777_7777), ("size", size, 0o777_7777_7777u64)] {
            if v > max {
                ext.extend(pax(k, v.to_string().as_bytes()));
            }
        }
        if !ext.is_empty() {
            self.out.write_all(&header(b"pax", ext.len() as u64, 0o600, (0, 0), 0, b'x'))?;
            self.out.write_all(&ext)?;
            self.pad(ext.len() as u64)?;
        }
        self.out.write_all(&header(full.as_bytes(), size, mode, ids, mtime, b'0'))
    }

    /// Fill the last block.
    fn pad(&mut self, size: u64) -> io::Result<()> {
        let n = (512 - size % 512) % 512;
        self.out.write_all(&vec![0u8; n as usize])
    }

    /// A member with this text.
    fn text(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        self.head(name, data.len() as u64, 0o600, (0, 0), now_epoch() as i64)?;
        self.out.write_all(data)?;
        self.pad(data.len() as u64)?;
        self.manifest.push_str(&format!("{}  {name}\n", hash::hex(&sha2::Sha256::digest(data))));
        self.members += 1;
        self.total += data.len() as u64;
        Ok(())
    }

    /// Note a step: when it began, when it ended, what came of it.
    fn step(&mut self, began: u64, what: &str, result: &str) {
        self.log.push_str(&format!("{}  {}  {what}: {result}\n", iso_utc(began), iso_utc(now_epoch())));
    }

    fn miss(&mut self, what: &str, why: impl AsRef<str>) {
        self.missed.push((what.to_string(), sanitize(why.as_ref())));
    }

    /// Copy one file of the machine to `name`; a link is written down. Only write errors come back: what can't be read is
    /// noted, and the collection goes on.
    fn file(&mut self, from: &Path, shown: &str, name: &str) -> io::Result<()> {
        if crate::progress::cancelled() {
            return Err(io::Error::other(CANCELLED));
        }
        let began = now_epoch();
        let m = match std::fs::symlink_metadata(from) {
            Ok(m) => m,
            Err(e) => { self.miss(shown, crate::util::unreadable(shown, &e)); return Ok(()) }
        };
        if m.file_type().is_symlink() {
            // written down, not made again: unpacked, it would lead to a file of the analyst's own machine
            let to = std::fs::read_link(from).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            self.links.push_str(&format!("{}\t{}\n", sanitize(shown), sanitize(&to)));
            return Ok(());
        }
        if !m.is_file() {
            return Ok(());
        }
        if m.len() > FILE_MAX || self.total + m.len() > TOTAL_MAX {
            self.miss(shown, if m.len() > FILE_MAX { format!("{} is more than is copied of one file ({})", fmt_bytes(m.len()), fmt_bytes(FILE_MAX)) } else { format!("the archive already holds {}", fmt_bytes(self.total)) });
            return Ok(());
        }
        let f = match hash::open_quietly(from) {
            Ok(f) => f,
            Err(e) => { self.miss(shown, crate::util::unreadable(shown, &e)); return Ok(()) }
        };
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        self.head(name, size, m.mode(), (m.uid(), m.gid()), m.mtime())?;
        // exactly as many bytes as the header says: a log grows while it is read, and one can be cut
        let (mut sum, mut left) = (sha2::Sha256::new(), size);
        let mut r = f.take(size);
        let mut buf = vec![0u8; 1 << 16];
        while left > 0 {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => { self.miss(shown, format!("reading stopped: {e}")); break }
            };
            sum.update(&buf[..n]);
            self.out.write_all(&buf[..n])?;
            left -= n as u64;
        }
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            buf[..n].fill(0);
            sum.update(&buf[..n]);
            self.out.write_all(&buf[..n])?;
            if left == n as u64 {
                self.miss(shown, "it became shorter while it was read: the rest is filled with zeroes");
            }
            left -= n as u64;
        }
        self.pad(size)?;
        self.manifest.push_str(&format!("{}  {name}\n", hash::hex(&sum.finalize())));
        self.members += 1;
        self.total += size;
        self.step(began, &format!("copied {}", sanitize(shown)), &fmt_bytes(size));
        Ok(())
    }

    /// A directory's files, `depth` levels down; `keep` says which paths are wanted.
    fn tree(&mut self, ctx: &Ctx, dir: &str, depth: usize, keep: &dyn Fn(&str) -> bool) -> io::Result<()> {
        let mut todo = vec![(dir.to_string(), depth)];
        while let Some((d, depth)) = todo.pop() {
            for n in ctx.root.list(&d) {
                let p = format!("{}/{n}", d.trim_end_matches('/'));
                let Ok(m) = std::fs::symlink_metadata(ctx.root.p(&p)) else { continue };
                if m.is_dir() {
                    if depth > 1 && keep(&p) {
                        todo.push((p, depth - 1));
                    }
                } else if keep(&p) {
                    self.file(&ctx.root.p(&p), &p, &format!("files{p}"))?;
                }
            }
        }
        Ok(())
    }

    /// Close the archive: the end marker, and gzip's own end.
    fn close(mut self) -> io::Result<()> {
        self.out.write_all(&[0u8; 1024])?;
        self.out.flush()?;
        drop(self.out);
        if let Some(mut g) = self.gzip.take() {
            let s = g.wait()?;
            if !s.success() {
                return Err(io::Error::other(format!("gzip: {s}")));
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------------- what is collected

/// The machine's own programs asked for its state: (name in the archive, command). In the order in
/// which their answers change.
const COMMANDS: &[(&str, &[&str])] = &[
    ("volatile/network/ss-all.txt", &["ss", "-tuwanpeoi"]),
    ("volatile/network/ss-unix.txt", &["ss", "-xanp"]),
    ("volatile/network/neighbours.txt", &["ip", "-s", "neigh", "show"]),
    ("volatile/network/routes.txt", &["ip", "route", "show", "table", "all"]),
    ("volatile/network/rules.txt", &["ip", "rule", "show"]),
    ("volatile/network/addresses.txt", &["ip", "-s", "-d", "address", "show"]),
    ("volatile/network/nftables.txt", &["nft", "list", "ruleset"]),
    ("volatile/network/iptables.txt", &["iptables-save", "-c"]),
    ("volatile/network/ip6tables.txt", &["ip6tables-save", "-c"]),
    ("volatile/network/resolver.txt", &["resolvectl", "status", "--no-pager"]),
    ("volatile/processes/ps.txt", &["ps", "-eo", "pid,ppid,pgid,sid,uid,user,lstart,etimes,stat,nlwp,pcpu,rss,tty,comm,args", "--forest", "-ww"]),
    ("volatile/processes/lsof.txt", &["lsof", "-nPw"]),
    ("volatile/sessions/who.txt", &["who", "-a"]),
    ("volatile/sessions/loginctl.txt", &["loginctl", "list-sessions", "--no-pager"]),
    ("volatile/kernel/dmesg.txt", &["dmesg"]),
    ("volatile/kernel/bpf-programs.txt", &["bpftool", "prog", "show"]),
    ("volatile/kernel/bpf-maps.txt", &["bpftool", "map", "show"]),
    ("volatile/kernel/sysctl.txt", &["sysctl", "-a"]),
    ("volatile/containers/docker.txt", &["docker", "ps", "-a", "--no-trunc"]),
    ("volatile/containers/podman.txt", &["podman", "ps", "-a", "--no-trunc"]),
    ("volatile/services/units.txt", &["systemctl", "list-units", "--all", "--no-pager", "--full"]),
    ("volatile/services/timers.txt", &["systemctl", "list-timers", "--all", "--no-pager", "--full"]),
    ("volatile/time/timedatectl.txt", &["timedatectl", "show"]),
    ("volatile/time/chrony.txt", &["chronyc", "-n", "tracking"]),
    ("state/unit-files.txt", &["systemctl", "list-unit-files", "--no-pager", "--full"]),
    ("state/disks.txt", &["lsblk", "-O", "-J"]),
    ("state/logins.txt", &["last", "-Fwx"]),
    ("state/refused-logins.txt", &["lastb", "-Fwx"]),
];

/// The kernel's own answers, for comparing with what the programs say: a rootkit has to lie in both.
const KERNEL_FILES: &[&str] = &[
    "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", "/proc/net/raw", "/proc/net/raw6", "/proc/net/packet", "/proc/net/unix", "/proc/net/arp", "/proc/net/route", "/proc/net/ipv6_route", "/proc/net/dev", "/proc/net/nf_conntrack", "/proc/modules",
    "/proc/mounts", "/proc/cmdline", "/proc/version", "/proc/uptime", "/proc/loadavg", "/proc/meminfo", "/proc/swaps", "/proc/partitions", "/proc/interrupts", "/proc/sys/kernel/tainted", "/proc/sys/kernel/random/boot_id", "/sys/kernel/security/lsm",
];

/// Whether a file holds secrets that a case rarely needs: password hashes and private keys.
fn secret(p: &str) -> bool {
    let n = p.rsplit('/').next().unwrap_or("");
    p.starts_with("/etc/shadow") || p.starts_with("/etc/gshadow") || n.starts_with("ssh_host_") && !n.ends_with(".pub") || n.starts_with("id_") && !n.ends_with(".pub") || p.starts_with("/etc/ssl/private/") || p.starts_with("/etc/pki/tls/private/") || n.ends_with(".key") || p.starts_with("/etc/krb5.keytab") || p.starts_with("/etc/NetworkManager/system-connections/") || p.starts_with("/etc/wireguard/") || p.starts_with("/etc/sssd/sssd.conf")
}

/// Every process as the kernel shows it: a table, then the files of each.
fn processes(a: &mut Archive, secrets: bool) -> io::Result<()> {
    let began = now_epoch();
    let names = crate::sys::proc::user_names();
    let mut t = String::from("PID\tPPID\tUSER\tSTATE\tSTARTED (UTC)\tPROGRAM\tDELETED\tSHA256\tCOMMAND\n");
    let boot = crate::util::read("/proc/stat").lines().find_map(|l| l.strip_prefix("btime ").and_then(|t| t.trim().parse::<u64>().ok())).unwrap_or(0);
    let tck = crate::sys::proc::clk_tck().max(1);
    let mut sums: std::collections::HashMap<(u64, u64), String> = Default::default();
    let mut keep: Vec<(i32, String)> = Vec::new();
    let pids = crate::sys::proc::pids();
    for pid in &pids {
        let raw = crate::util::read(&format!("/proc/{pid}/stat"));
        let Some(s) = crate::sys::proc::parse_stat(&raw) else { continue };
        let uid = std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(u32::MAX);
        let p = format!("/proc/{pid}/exe");
        let exe = std::fs::read_link(&p).map(|l| l.to_string_lossy().into_owned()).unwrap_or_default();
        let gone = exe.ends_with(" (deleted)");
        let sum = std::fs::metadata(&p).ok().map(|m| sums.entry((m.dev(), m.ino())).or_insert_with(|| std::fs::File::open(&p).ok().and_then(|mut f| hash::sums(&mut f, 1 << 30, |_| Ok(())).ok()).map(|s| s.sha256).unwrap_or_default()).clone()).unwrap_or_default();
        if gone || exe.starts_with("/memfd:") || ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| exe.starts_with(d)) {
            keep.push((*pid, exe.clone()));
        }
        let cmd = crate::sys::proc::command_line(pid);
        let cmd = if secrets { cmd } else { crate::report::process::line_without_secrets(&cmd) };
        t.push_str(&format!("{pid}\t{}\t{}\t{}\t{}\t{}\t{}\t{sum}\t{}\n", s.2, names.get(&uid).cloned().unwrap_or_else(|| uid.to_string()), s.1, iso_utc(boot + s.6 / tck), sanitize(exe.trim_end_matches(" (deleted)")), if gone { "yes" } else { "" }, sanitize(&cmd)));
    }
    a.text("volatile/processes/processes.tsv", t.as_bytes())?;
    a.step(began, "listed the processes from /proc", &format!("{} processes", pids.len()));
    // programs that exist only in memory or where they shouldn't: gone with the process
    for (pid, exe) in keep.into_iter().take(50) {
        let began = now_epoch();
        let Ok(mut f) = std::fs::File::open(format!("/proc/{pid}/exe")) else { continue };
        let mut b = Vec::new();
        if (&mut f).take(FILE_MAX >> 2).read_to_end(&mut b).is_ok() {
            a.text(&format!("volatile/programs/{pid}-{}", exe.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or("program").chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).take(60).collect::<String>()), &b)?;
            a.step(began, &format!("saved the program of process {pid}, {}", sanitize(&exe)), &fmt_bytes(b.len() as u64));
        }
    }
    let began = now_epoch();
    let mut n = 0;
    for pid in &pids {
        let mut all = String::new();
        for f in ["status", "cgroup", "maps", "mountinfo", "limits", "stack", "wchan"] {
            let s = crate::sys::proc::text(format!("/proc/{pid}/{f}")).unwrap_or_default();
            if !s.trim().is_empty() {
                all.push_str(&format!("== {f}\n{s}\n"));
            }
        }
        for l in ["exe", "cwd", "root"] {
            all.push_str(&format!("== {l} -> {}\n", std::fs::read_link(format!("/proc/{pid}/{l}")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()));
        }
        all.push_str("== fd\n");
        for e in std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            all.push_str(&format!("{} -> {}\n", e.file_name().to_string_lossy(), std::fs::read_link(e.path()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()));
        }
        if let Ok((env, _)) = crate::sys::proc::strings(format!("/proc/{pid}/environ"), 1 << 20) {
            all.push_str(if secrets { "== environ\n" } else { "== environ (names only)\n" });
            for v in env.split(|b| *b == 0).filter(|v| !v.is_empty()) {
                let v = String::from_utf8_lossy(v);
                all.push_str(if secrets { &v } else { v.split('=').next().unwrap_or("") });
                all.push('\n');
            }
        }
        a.text(&format!("volatile/processes/{pid}.txt"), all.as_bytes())?;
        n += 1;
    }
    a.step(began, "copied each process's files from /proc", &format!("{n} processes"));
    Ok(())
}

/// Collect as `o` says. `say` is told what is being done.
pub fn collect(ctx: &Ctx, o: &Order, say: &dyn Fn(&str)) -> Result<Done, String> {
    let began = now_epoch();
    if !ctx.is_root {
        return Err("collecting evidence needs root: another account sees only its own part".into());
    }
    if !o.dir.starts_with('/') {
        return Err("the directory for the archive: a whole path, starting with /".into());
    }
    if o.dir == DIR {
        ctx.root.mkdir(DIR, 0o700).map_err(|e| format!("{DIR}: {e}"))?;
    }
    let dir = ctx.root.p(&o.dir);
    if !dir.is_dir() {
        return Err(format!("{} isn't a directory: mount the disk or make it first", o.dir));
    }
    let host: String = crate::util::read_trim("/proc/sys/kernel/hostname").chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).take(40).collect();
    let top = format!("evidence-{host}-{}", crate::util::compact_utc(began));
    let gz = crate::util::which("gzip");
    let done = dir.join(format!("{top}.tar{}", if gz { ".gz" } else { "" }));
    // under another name until it is whole: a collection cut off by a power cut isn't taken for one
    let path = PathBuf::from(format!("{}.part", done.display()));
    let shown = done.display().to_string();
    let write = |e: io::Error| format!("writing {shown}: {}", crate::util::plain_io(&e.to_string()));
    // a new file, for root's eyes only: never over another archive, never through a link
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(write)?;
    let (out, gzip): (Box<dyn Write>, Option<Child>) = if gz {
        // fast rather than small: the machine is under examination, not on holiday
        let mut c = Command::new(crate::util::bin_path("gzip")).args(["-1", "-n", "-c"]).stdin(Stdio::piped()).stdout(Stdio::from(file)).stderr(Stdio::null()).spawn().map_err(|e| format!("gzip: {e}"))?;
        (Box::new(io::BufWriter::new(c.stdin.take().ok_or("gzip has no input")?)), Some(c))
    } else {
        (Box::new(io::BufWriter::new(file)), None)
    };
    let mut a = Archive { out, gzip, manifest: String::new(), log: String::from("START (UTC)  END (UTC)  STEP: RESULT\n"), members: 0, total: 0, top, missed: Vec::new(), links: String::new() };
    let r = fill(ctx, o, say, &mut a, began, &dir);
    if let Err(e) = r {
        // half an archive looks like a whole one: take it away
        drop(a);
        let _ = std::fs::remove_file(&path);
        return Err(if e.to_string() == CANCELLED { "cancelled: nothing was kept".into() } else { write(e) });
    }
    let (members, missed) = (a.members, a.missed.clone());
    a.close().map_err(write)?;
    if done.exists() {
        let _ = std::fs::remove_file(&path);
        return Err(format!("{} is already there", done.display()));
    }
    std::fs::rename(&path, &done).map_err(write)?;
    let path = done;
    // on the disk before anybody is told that it is safe to go on
    hash::open_quietly(&path).and_then(|f| f.sync_all()).map_err(write)?;
    say("working out the archive's checksum");
    let sums = hash::file_sums(&path, u64::MAX).map_err(write)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let beside = PathBuf::from(format!("{}.sha256", path.display()));
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside).and_then(|mut f| f.write_all(format!("{}  {name}\n", sums.sha256).as_bytes())).map_err(write)?;
    Ok(Done { archive: format!("{}/{name}", o.dir.trim_end_matches('/')), sha256: sums.sha256, bytes: sums.bytes, members, missed, seconds: now_epoch() - began })
}

/// Everything into the archive, in order. An error is one of writing.
fn fill(ctx: &Ctx, o: &Order, say: &dyn Fn(&str), a: &mut Archive, began: u64, target: &Path) -> io::Result<()> {
    // whose, when, with what: before anything else is touched
    let me = if ctx.root.is_real() { std::fs::File::open("/proc/self/exe").and_then(|mut f| hash::sums(&mut f, u64::MAX, |_| Ok(()))).map(|s| s.sha256).unwrap_or_default() } else { "not worked out in a test".into() };
    let line = |v: &str| if v.trim().is_empty() { "not given".to_string() } else { sanitize(v.trim()) };
    let case = format!(
        "Case                {}\nCollected by        {}\nWhy                 {}\nAccount             {}\nMachine             {}\nMachine ID          {}\nBoot ID             {}\nSystem              {}\nKernel              {}\nStarted (UTC)       {}\nStarted (local)     {}\nUp for              {} s\nProgram             ctrlpanel {}\nIts SHA-256         {me}\nPassword hashes, private keys and environments: {}\n\nTimes in this archive are UTC unless they say otherwise. volatile/time has what the clock's own\nkeeper says about its error. collection.log has every step, manifest.sha256 every member's checksum:\nafter unpacking, `sha256sum -c manifest.sha256` in the archive's directory checks them all.\n",
        line(&o.case),
        line(&o.examiner),
        line(&o.note),
        crate::util::actor(),
        crate::util::read_trim("/proc/sys/kernel/hostname"),
        crate::util::read_trim("/etc/machine-id"),
        crate::util::read_trim("/proc/sys/kernel/random/boot_id"),
        ctx.root.read_string("/etc/os-release").unwrap_or_default().lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("").trim_matches('"'),
        crate::util::read_trim("/proc/version"),
        iso_utc(began),
        crate::util::fmt_stamp(began as i64),
        crate::sys::proc::uptime_secs(),
        env!("CARGO_PKG_VERSION"),
        if o.secrets { "included" } else { "left out" },
    );
    a.text("case.txt", case.as_bytes())?;

    say("network and processes");
    let t = now_epoch();
    for f in KERNEL_FILES {
        if let Ok(b) = std::fs::read(f) {
            a.text(&format!("volatile/kernel-files{f}"), &b)?;
        }
    }
    a.step(t, "read the kernel's own tables", &format!("{} files", KERNEL_FILES.len()));
    if ctx.root.is_real() {
        // the network first: a connection lives for seconds
        for (name, argv) in &COMMANDS[..10] {
            command(ctx, a, name, argv)?;
        }
        processes(a, o.secrets)?;
        for (name, argv) in &COMMANDS[10..] {
            if crate::progress::cancelled() {
                return Err(io::Error::other(CANCELLED));
            }
            say(&format!("asking {}", argv[0]));
            command(ctx, a, name, argv)?;
        }
    }

    say("the time line and what stands out");
    let t = now_epoch();
    let tl = super::timeline::collect(ctx, began as i64 - 30 * 86_400, began as i64);
    a.text("findings/timeline-30-days.csv", super::timeline::csv(&tl).as_bytes())?;
    let (files, _) = super::timeline::walk(&ctx.root);
    a.text("findings/bodyfile.txt", super::timeline::bodyfile(&files).as_bytes())?;
    let (cmds, notes) = super::history::collect(&ctx.root);
    let mut h = String::new();
    for (p, l, w) in &notes {
        h.push_str(&format!("{}\t{p}\t{w}\n", l.label()));
    }
    for c in cmds.iter().filter(|c| !c.why.is_empty()) {
        h.push_str(&format!("{}\t{}:{}\t{}\t{}\t{}\n", c.level.label(), c.file, c.line, c.user, c.text, c.why));
    }
    a.text("findings/commands-worth-a-look.tsv", h.as_bytes())?;
    a.step(t, "put together the time line, the body file and the commands worth a look", &format!("{} events, {} files", tl.events.len(), files.len()));

    if o.files {
        let mine = target.to_string_lossy().into_owned();
        let keep = |p: &str| (o.secrets || !secret(p)) && !p.starts_with(&mine) && !p.starts_with("/var/lib/ctrlpanel/evidence");
        let homes = crate::sys::preload::homes(&ctx.root);
        // temporary files go first: they are the ones that get cleaned
        for (what, dir, depth) in [
            ("temporary files", "/dev/shm", 6), ("temporary files", "/tmp", 6), ("temporary files", "/var/tmp", 6), ("logs", "/run/log/journal", 3), ("logs", "/var/log", 5), ("scheduled jobs", "/var/spool/cron", 3), ("scheduled jobs", "/var/spool/at", 2), ("configuration", "/etc", 10),
            ("units", "/run/systemd/system", 3), ("local programs", "/usr/local/bin", 3), ("local programs", "/usr/local/sbin", 3), ("local programs", "/usr/local/lib", 4), ("package records", "/var/lib/dpkg/info", 1), ("the panel's own history", "/var/lib/ctrlpanel/changes", 2),
        ] {
            say(what);
            if room(target) < ROOM {
                a.miss(dir, format!("less than {} are left in {}", fmt_bytes(ROOM), o.dir));
                continue;
            }
            // of the package records only the lists of files and checksums
            let some = |p: &str| keep(p) && (dir != "/var/lib/dpkg/info" || p.ends_with(".md5sums")) && (dir != "/var/lib/ctrlpanel/changes" || o.secrets || p.ends_with("manifest.json") || !p.contains('.'));
            a.tree(ctx, dir, depth, &some)?;
        }
        say("the homes' start files and histories");
        for h in homes {
            for n in ctx.root.list(&h).into_iter().filter(|n| n.starts_with('.')) {
                let p = format!("{h}/{n}");
                if keep(&p) && ctx.root.stat(&p).is_some_and(|m| !m.is_dir && m.len < 16 << 20) {
                    a.file(&ctx.root.p(&p), &p, &format!("files{p}"))?;
                }
            }
            for d in [".ssh", ".config/systemd", ".config/autostart", ".local/share/fish"] {
                a.tree(ctx, &format!("{h}/{d}"), 4, &keep)?;
            }
        }
        if ctx.root.is_real() {
            say("the installed packages");
            let t = now_epoch();
            match crate::sys::packages::installed(ctx.family) {
                Ok(v) => {
                    a.text("state/packages.txt", v.iter().map(|(n, v)| format!("{n}\t{v}\n")).collect::<String>().as_bytes())?;
                    a.step(t, "listed the installed packages", &format!("{} packages", v.len()));
                }
                Err(e) => a.miss("the installed packages", e),
            }
        }
    }

    let mut missed = String::new();
    for (w, why) in &a.missed {
        missed.push_str(&format!("{}\t{why}\n", sanitize(w)));
    }
    a.text("not-collected.tsv", missed.as_bytes())?;
    let links = std::mem::take(&mut a.links);
    a.text("files/symbolic-links.tsv", links.as_bytes())?;
    a.step(began, "finished", &format!("{} members, {}, {} not collected", a.members, fmt_bytes(a.total), a.missed.len()));
    let log = std::mem::take(&mut a.log);
    a.text("collection.log", log.as_bytes())?;
    // the manifest is last, and can't hold its own checksum
    let m = std::mem::take(&mut a.manifest);
    a.text("manifest.sha256", m.as_bytes())?;
    a.members -= 2;
    Ok(())
}

/// One program's answer into the archive, with the command at its top in the log only: the member is what
/// it printed and nothing else.
fn command(ctx: &Ctx, a: &mut Archive, name: &str, argv: &[&str]) -> io::Result<()> {
    if !ctx.have(argv[0]) {
        a.miss(&argv.join(" "), format!("{} isn't installed", argv[0]));
        return Ok(());
    }
    let t = now_epoch();
    let o = ctx.cmd(argv);
    if o.out.trim().is_empty() && !o.ok() {
        a.step(t, &format!("ran `{}`", argv.join(" ")), &format!("failed: {}", o.reason()));
        a.miss(&argv.join(" "), o.reason());
        return Ok(());
    }
    a.text(name, o.out.as_bytes())?;
    a.step(t, &format!("ran `{}`", argv.join(" ")), &format!("{}{}", fmt_bytes(o.out.len() as u64), if o.ok() { String::new() } else { format!(", but it ended with an error: {}", o.reason()) }));
    Ok(())
}

/// The room left where `p` is.
fn room(p: &Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return 0 };
    // SAFETY: a NUL-terminated path and a zeroed statvfs for the answer.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) != 0 { 0 } else { s.f_bavail as u64 * s.f_frsize as u64 }
    }
}

// ------------------------------------------------------------------------------- checking one

/// What checking an archive found.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Checked {
    /// Members whose checksum is the manifest's.
    pub good: usize,
    /// Members that differ, or that the manifest doesn't name.
    pub bad: Vec<(String, String)>,
    /// In the manifest, but not in the archive.
    pub missing: Vec<String>,
    /// The archive's own SHA-256, and whether the file beside it agrees (None: there is none).
    pub sha256: String,
    pub beside: Option<bool>,
    /// The case file's text.
    pub case: String,
}

impl Checked {
    /// Whether everything is as it was collected.
    pub fn whole(&self) -> bool {
        self.good > 0 && self.bad.is_empty() && self.missing.is_empty() && self.beside != Some(false)
    }
}

/// Check the archive at `path` against its own manifest and the checksum beside it.
pub fn verify(path: &str) -> Result<Checked, String> {
    let p = Path::new(path);
    let e = |e: io::Error| format!("{path}: {}", crate::util::plain_io(&e.to_string()));
    let sums = hash::file_sums(p, u64::MAX).map_err(e)?;
    let mut c = Checked { sha256: sums.sha256, ..Default::default() };
    c.beside = crate::fsys::read_file(Path::new(&format!("{path}.sha256"))).ok().map(|t| String::from_utf8_lossy(&t).split_whitespace().next() == Some(c.sha256.as_str()));
    let mut file = hash::open_quietly(p).map_err(e)?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).map_err(e)?;
    let file = hash::open_quietly(p).map_err(e)?;
    let mut child = None;
    let mut r: Box<dyn Read> = if magic == [0x1f, 0x8b] {
        let mut g = Command::new(crate::util::bin_path("gzip")).args(["-dc"]).stdin(Stdio::from(file)).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("gzip: {e}"))?;
        let out = g.stdout.take().ok_or("gzip has no output")?;
        child = Some(g);
        Box::new(io::BufReader::new(out))
    } else {
        Box::new(io::BufReader::new(file))
    };
    let read = members(&mut r);
    drop(r);
    if let Some(mut g) = child {
        let _ = g.wait();
    }
    let (found, manifest, case) = read.map_err(|e| format!("{path} can't be read to its end: {}", crate::util::plain_io(&e.to_string())))?;
    let want: std::collections::BTreeMap<&str, &str> = manifest.lines().filter_map(|l| l.split_once("  ").map(|(h, n)| (n, h))).collect();
    if want.is_empty() {
        return Err(format!("{path} has no manifest.sha256: it isn't an archive made here, or its end is missing"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (n, h) in &found {
        if !seen.insert(n.as_str()) {
            c.bad.push((n.clone(), "it is in the archive twice: unpacking keeps the last one".into()));
            continue;
        }
        if n == "manifest.sha256" {
            continue;
        }
        match want.get(n.as_str()) {
            Some(w) if w == h => c.good += 1,
            Some(_) => c.bad.push((n.clone(), "its content isn't what was collected".into())),
            None => c.bad.push((n.clone(), "the manifest doesn't name it: it was added later".into())),
        }
    }
    c.missing = want.keys().filter(|n| !seen.contains(**n)).map(|n| n.to_string()).collect();
    c.case = case;
    Ok(c)
}

/// The members of a tar stream: (name without the top directory, SHA-256) of every file, the manifest's
/// text and the case's.
fn members(r: &mut dyn Read) -> io::Result<(Vec<(String, String)>, String, String)> {
    let mut out = Vec::new();
    let (mut manifest, mut case) = (String::new(), String::new());
    let (mut long, mut big): (Option<String>, Option<u64>) = (None, None);
    loop {
        let mut h = [0u8; 512];
        r.read_exact(&mut h)?;
        if h.iter().all(|b| *b == 0) {
            return Ok((out, manifest, case));
        }
        let text = |a: usize, n: usize| { let b = &h[a..a + n]; String::from_utf8_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(n)]).into_owned() };
        let sum: u64 = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
        if u64::from_str_radix(text(148, 8).trim(), 8) != Ok(sum) {
            return Err(io::Error::other("a member's header is damaged"));
        }
        let kind = h[156];
        let size = if kind == b'x' { None } else { big.take() }.unwrap_or_else(|| u64::from_str_radix(text(124, 12).trim(), 8).unwrap_or(0));
        let mut body = r.take(size);
        if kind == b'x' {
            let mut b = Vec::new();
            body.read_to_end(&mut b)?;
            let mut at = 0;
            while let Some(sp) = b[at..].iter().position(|c| *c == b' ') {
                let Some(n) = std::str::from_utf8(&b[at..at + sp]).ok().and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > sp + 1 && at + n <= b.len()) else { break };
                let rec = String::from_utf8_lossy(&b[at + sp + 1..at + n - 1]).into_owned();
                if let Some(p) = rec.strip_prefix("path=") {
                    long = Some(p.to_string());
                }
                if let Some(s) = rec.strip_prefix("size=") {
                    big = s.parse().ok();
                }
                at += n;
            }
        } else if kind == b'L' {
            // GNU tar's own way to write a long name: an archive that was unpacked and packed again
            let mut b = Vec::new();
            body.by_ref().take(1 << 16).read_to_end(&mut b)?;
            io::copy(&mut body, &mut io::sink())?;
            long = Some(String::from_utf8_lossy(&b).trim_end_matches('\0').to_string());
        } else {
            let full = long.take().unwrap_or_else(|| if &h[257..263] == b"ustar\0" && h[345] != 0 { format!("{}/{}", text(345, 155), text(0, 100)) } else { text(0, 100) });
            let full = full.trim_start_matches("./").to_string();
            let name = full.split_once('/').map_or(full.clone(), |(_, n)| n.to_string());
            let mut kept = Vec::new();
            let want = matches!(name.as_str(), "manifest.sha256" | "case.txt");
            let s = hash::sums(&mut body, u64::MAX, |b| { if want && kept.len() < 64 << 20 { kept.extend_from_slice(b) } Ok(()) })?;
            if s.bytes != size {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if name == "manifest.sha256" {
                manifest = String::from_utf8_lossy(&kept).into_owned();
            } else if name == "case.txt" {
                case = String::from_utf8_lossy(&kept).into_owned();
            }
            match kind {
                b'0' | 0 | b'7' => out.push((name, s.sha256)),
                // a directory, or a header for all that follows
                b'5' | b'g' => {}
                // a link or a device: a collection holds none (an empty checksum fits no manifest)
                _ => out.push((name, String::new())),
            }
        }
        let mut pad = vec![0u8; ((512 - size % 512) % 512) as usize];
        r.read_exact(&mut pad)?;
    }
}

/// The archives in `dir`, newest first: (path, size, when, whose case).
pub fn archives(ctx: &Ctx, dir: &str) -> Vec<(String, u64, i64)> {
    let mut v: Vec<(String, u64, i64)> = ctx.root.list(dir).into_iter().filter(|n| n.starts_with("evidence-") && (n.ends_with(".tar.gz") || n.ends_with(".tar"))).filter_map(|n| { let p = format!("{dir}/{n}"); std::fs::metadata(ctx.root.p(&p)).ok().map(|m| (p, m.len(), m.mtime())) }).collect();
    v.sort_by_key(|(_, _, t)| std::cmp::Reverse(*t));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    #[test]
    fn pax_records_count_themselves() {
        assert_eq!(pax("path", b"a"), b"9 path=a\n");
        for n in [1, 85, 86, 87, 88, 89, 90, 900, 988, 989, 990, 991, 992] {
            let r = pax("path", &vec![b'x'; n]);
            let len: usize = std::str::from_utf8(&r).unwrap().split(' ').next().unwrap().parse().unwrap();
            assert_eq!(len, r.len(), "{n}");
        }
    }

    #[test]
    fn an_archive_is_collected_checked_and_a_change_is_noticed() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-evidence-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        let put = |p: &str, b: &[u8]| {
            std::fs::create_dir_all(root.p(p).parent().unwrap()).unwrap();
            std::fs::write(root.p(p), b).unwrap();
        };
        put("/etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n");
        put("/etc/shadow", b"root:$y$secret:1::::::\n");
        put("/etc/ssh/ssh_host_ed25519_key", b"PRIVATE");
        let deep = format!("/etc/{}/{}", "d".repeat(80), "ü".repeat(40));
        put(&deep, b"long name");
        put("/var/log/auth.log", &vec![b'l'; 5000]);
        put("/root/.bash_history", b"history -c\n");
        std::os::unix::fs::symlink("/etc/passwd", root.p("/etc/link")).unwrap();
        std::fs::create_dir_all(root.p("/out")).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let o = Order { dir: "/out".into(), case: "IR-7".into(), examiner: "al".into(), note: "x\u{1b}[31m".into(), files: true, secrets: false };
        let d = collect(&ctx, &o, &|_| {}).unwrap();
        let real = root.p(&d.archive).to_string_lossy().into_owned();
        let c = verify(&real).unwrap();
        assert!(c.whole() && c.beside == Some(true) && c.sha256 == d.sha256, "{c:?}");
        assert!(c.case.contains("IR-7") && !c.case.contains('\u{1b}'));
        // what tar itself makes of it
        let list = Command::new("tar").args(["-tzf", &real]).output().unwrap();
        let names = String::from_utf8_lossy(&list.stdout).into_owned();
        assert!(list.status.success() && names.contains("files/etc/passwd") && names.contains("files/var/log/auth.log") && names.contains("files/root/.bash_history") && names.contains("collection.log"), "{names}");
        assert!(!names.contains("shadow") && !names.contains("ssh_host_ed25519_key"), "{names}");
        let x = root.p("/x");
        std::fs::create_dir_all(&x).unwrap();
        assert!(Command::new("tar").args(["-xzf", &real, "-C"]).arg(&x).status().unwrap().success());
        let top = std::fs::read_dir(&x).unwrap().next().unwrap().unwrap().path();
        assert!(Command::new("sha256sum").args(["-c", "--quiet", "manifest.sha256"]).current_dir(&top).status().unwrap().success(), "sha256sum reads the manifest");
        assert_eq!(std::fs::read(top.join(format!("files{deep}"))).unwrap(), b"long name");
        assert_eq!(std::fs::read_to_string(top.join("files/symbolic-links.tsv")).unwrap(), "/etc/link\t/etc/passwd\n");
        assert!(std::fs::read_to_string(top.join("findings/commands-worth-a-look.tsv")).unwrap().contains("history -c"));
        // somebody unpacks it, changes a log, adds a file, takes one away, and packs it again
        std::fs::write(top.join("files/var/log/auth.log"), vec![b'L'; 5000]).unwrap();
        std::fs::write(top.join("files/new"), b"x").unwrap();
        std::fs::remove_file(top.join("files/etc/passwd")).unwrap();
        let forged = root.p("/forged.tar.gz");
        assert!(Command::new("tar").args(["--format=pax", "-czf"]).arg(&forged).arg("-C").arg(&x).arg(top.file_name().unwrap()).status().unwrap().success());
        let c = verify(&forged.to_string_lossy()).unwrap();
        assert!(!c.whole() && c.bad.len() == 2 && c.missing == ["files/etc/passwd"], "{c:?}");
        // packed by another tar, which writes the names its own way; with a link, and a file twice
        std::os::unix::fs::symlink("/etc/shadow", top.join("files/link")).unwrap();
        assert!(Command::new("tar").args(["--format=gnu", "-cf"]).arg(root.p("/gnu.tar")).arg("-C").arg(&x).arg(".").status().unwrap().success());
        assert!(Command::new("tar").args(["--format=gnu", "-rf"]).arg(root.p("/gnu.tar")).arg("-C").arg(&x).arg(format!("./{}/case.txt", top.file_name().unwrap().to_string_lossy())).status().unwrap().success());
        let c = verify(&root.p("/gnu.tar").to_string_lossy()).unwrap();
        let mut names: Vec<&str> = c.bad.iter().map(|b| b.0.as_str()).collect();
        names.sort_unstable();
        assert_eq!((names, c.missing.len()), (vec!["case.txt", "files/link", "files/new", "files/var/log/auth.log"], 1), "{c:?}");
        // cut off, or something else
        let b = std::fs::read(&real).unwrap();
        std::fs::write(&forged, &b[..b.len() / 2]).unwrap();
        assert!(verify(&forged.to_string_lossy()).is_err());
        std::fs::write(&forged, b"no archive").unwrap();
        assert!(verify(&forged.to_string_lossy()).is_err());
        assert_eq!(archives(&ctx, "/out").len(), 1);
        for (dir, why) in [("/nowhere", "isn't a directory"), ("out", "whole path")] {
            assert!(collect(&ctx, &Order { dir: dir.into(), ..o.clone() }, &|_| {}).unwrap_err().contains(why));
        }
        let _ = std::fs::remove_dir_all(&root.0);
    }
}
