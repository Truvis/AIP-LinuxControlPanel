// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Storage: block devices (lsblk), mounts with their options and usage, and a bounded
//! "what's using the space" directory scan.

use std::path::Path;

use serde_json::Value;

use crate::util::{du_without, read, run, sanitize};

/// One block device, flattened out of lsblk's tree.
#[derive(Clone, Debug, Default)]
pub struct Device {
    /// How deep in the tree: 0 for a disk, 1 for its partitions, 2 for what sits on those (LVM,
    /// LUKS)...
    pub depth: usize,
    /// The kernel name (sda, nvme0n1p2, dm-0...).
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// disk, part, lvm, crypt, rom, loop...
    pub kind: String,
    /// The file system or signature on it (ext4, swap, LVM2_member, crypto_LUKS...).
    pub fstype: String,
    /// Where it is mounted, space-separated (btrfs subvolumes can give several).
    pub mounts: String,
    /// The device model, for disks.
    pub model: String,
    /// Rotational: a spinning disk.
    pub rota: bool,
    /// The transport: sata, nvme, usb...
    pub tran: String,
}

/// Block devices as a flattened tree, depth first (lsblk -J, -b for sizes in bytes).
pub fn devices() -> Result<Vec<Device>, String> {
    let mut o = run(&["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL,ROTA,TRAN"]);
    if !o.ok() {
        // util-linux before 2.37 has MOUNTPOINT, not MOUNTPOINTS
        o = run(&["lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,ROTA,TRAN"]);
    }
    if !o.ok() {
        return Err(o.reason());
    }
    let v: Value = serde_json::from_str(&o.out).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    fn walk(list: &[Value], depth: usize, out: &mut Vec<Device>) {
        for d in list {
            let s = |k: &str| d.get(k).and_then(Value::as_str).map(sanitize).unwrap_or_default();
            // Older lsblk prints numbers and booleans as strings (size "512110190592", rota "1"), and a
            // single mountpoint instead of a list; every form is read.
            let mounts = match d.get("mountpoints").or_else(|| d.get("mountpoint")) {
                Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(sanitize).collect::<Vec<_>>().join(" "),
                Some(Value::String(s)) => sanitize(s),
                _ => String::new(),
            };
            let size = match d.get("size") {
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
                Some(Value::String(s)) => s.parse().unwrap_or(0),
                _ => 0,
            };
            let rota = matches!(d.get("rota"), Some(Value::Bool(true))) || d.get("rota").and_then(Value::as_str) == Some("1");
            out.push(Device { depth, name: s("name"), size, kind: s("type"), fstype: s("fstype"), mounts, model: s("model"), rota, tran: s("tran") });
            if let Some(Value::Array(children)) = d.get("children") {
                walk(children, depth + 1, out);
            }
        }
    }
    walk(v.get("blockdevices").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]), 0, &mut out);
    Ok(out)
}

/// One mounted file system with its usage.
#[derive(Clone, Debug, Default)]
pub struct Mount {
    /// The mount point.
    pub target: String,
    /// The device or source (/dev/vda1, tmpfs, server:/export...).
    pub source: String,
    /// The file system type.
    pub fstype: String,
    /// The mount's own options, plus the restricting superblock options (see parse_mountinfo).
    pub options: String,
    /// Total size in bytes.
    pub size: u64,
    /// Used bytes.
    pub used: u64,
    /// Bytes still available to unprivileged users (root may have a reserve on top).
    pub avail: u64,
    /// Total inodes (0 on file systems that don't have a fixed number).
    pub inodes: u64,
    /// Free inodes.
    pub inodes_free: u64,
    /// The file system's device number, major:minor: bind mounts of one file system share it.
    pub dev: String,
    /// For a network file system: whether it answered (see [`probe`]); None for local ones, and
    /// for a local FUSE one unless it didn't answer.
    pub answer: Option<Answer>,
}

/// Network file systems: a statvfs of one waits for its server, and an NFS mount is hard by
/// default, its requests "retried indefinitely" (nfs(5)): a dead server blocks the caller.
pub fn is_network(fstype: &str) -> bool {
    matches!(fstype, "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "ceph" | "glusterfs" | "fuse.glusterfs" | "fuse.sshfs" | "fuse.s3fs" | "fuse.rclone" | "afs" | "lustre" | "9p" | "virtiofs")
}

/// File systems whose statvfs can wait for ever: the network ones, and every FUSE one, where a
/// program answers for it (a bucket or a share mounted by gcsfuse, mount-s3 or rclone, a pool of
/// local disks by mergerfs) and may be stuck. fuseblk is a local disk's (ntfs-3g).
pub fn can_hang(fstype: &str) -> bool {
    is_network(fstype) || fstype == "fuse" || fstype.starts_with("fuse.")
}

/// Whether a mounted file system answered a statvfs of its mount point in the time given.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// It answered.
    Yes,
    /// No answer in time: its server is down, unreachable or stuck (a hard NFS mount waits for
    /// it for ever).
    No,
    /// ESTALE: the server no longer knows the files (the export changed, or the file system
    /// behind it was replaced): only a new mount fixes it.
    Stale,
    /// Another error, as the kernel words it (a soft mount gives EIO once it gives up).
    Error(String),
}

impl Answer {
    /// A few words for a table.
    pub fn label(&self) -> String {
        match self {
            Answer::Yes => "answering".into(),
            Answer::No => "NOT ANSWERING".into(),
            Answer::Stale => "stale (ESTALE)".into(),
            Answer::Error(e) => format!("error: {e}"),
        }
    }
}

/// How long a network file system has to answer before it counts as not answering.
pub const NET_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Mount points, and devices, whose question is still waiting in the kernel. Looked at again, they
/// answer No at once: a thread blocked there can't be stopped, so another one would only wait behind
/// it.
static WAITING: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// statvfs(3) of `path` within `limit`, on a thread of its own: whether the file system
/// answered, and its numbers when it did.
pub fn probe(path: &str, limit: std::time::Duration) -> (Answer, Option<Numbers>) {
    probe_with(path, limit, statvfs_errno)
}

/// [`probe`] with the call to make, for tests.
fn probe_with(path: &str, limit: std::time::Duration, call: Statvfs) -> (Answer, Option<Numbers>) {
    match within(path, limit, call) {
        Ok(Some(Ok(v))) => (Answer::Yes, Some(v)),
        Ok(Some(Err(e))) if e == libc::ESTALE => (Answer::Stale, None),
        Ok(Some(Err(e))) => (Answer::Error(std::io::Error::from_raw_os_error(e).to_string()), None),
        Ok(None) => (Answer::No, None),
        Err(e) => (Answer::Error(e), None),
    }
}

/// What `call` says of `path`, on a thread of its own, or None when it doesn't within `limit` (or an
/// earlier question about `path` still waits). Err: there was no thread to ask from.
pub(crate) fn within<T: Send + 'static>(path: &str, limit: std::time::Duration, call: fn(&str) -> T) -> Result<Option<T>, String> {
    let lock = || WAITING.lock().unwrap_or_else(|e| e.into_inner());
    {
        let mut w = lock();
        if w.iter().any(|p| p == path) {
            return Ok(None);
        }
        w.push(path.to_string());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.to_string();
    let started = std::thread::Builder::new().name("ask".into()).spawn(move || {
        let r = call(&p);
        WAITING.lock().unwrap_or_else(|e| e.into_inner()).retain(|x| *x != p);
        let _ = tx.send(r);
    });
    if let Err(e) = started {
        lock().retain(|x| x != path);
        return Err(format!("no thread to ask it from: {e}"));
    }
    Ok(rx.recv_timeout(limit).ok())
}

/// Pseudo and virtual file systems, left out of the mount list unless all are asked for;
/// squashfs too, as snap packages mount dozens of them.
const PSEUDO: &[&str] = &[
    "proc", "sysfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "pstore", "bpf", "mqueue",
    "hugetlbfs", "configfs", "fusectl", "autofs", "binfmt_misc", "efivarfs", "rpc_pipefs", "nsfs", "ramfs", "selinuxfs",
    "squashfs", "devtmpfs",
];

/// Unescape the octal escapes mountinfo uses for spaces and the like.
pub(crate) fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // \NNN: three octal digits are one byte. The kernel writes space, tab, newline and backslash
        // this way (\040, \011, \012, \134), so the fields stay space-separated.
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (u16::from(b[i + 1] - b'0') << 6) | (u16::from(b[i + 2] - b'0') << 3) | u16::from(b[i + 3] - b'0');
            out.push(v as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse /proc/PID/mountinfo (proc_pid_mountinfo(5)). Without `all`, pseudo file systems and
/// the tmpfs mounts other than /tmp, /dev/shm and /run are left out.
pub fn parse_mountinfo(text: &str, all: bool) -> Vec<Mount> {
    let mut out = Vec::new();
    for line in text.lines() {
        // id parent major:minor root mountpoint opts [optional...] - fstype source superopts
        let Some((left, right)) = line.split_once(" - ") else { continue };
        let l: Vec<&str> = left.split_whitespace().collect();
        let r: Vec<&str> = right.split_whitespace().collect();
        if l.len() < 6 || r.len() < 2 {
            continue;
        }
        let fstype = r[0].to_string();
        if !all && (PSEUDO.contains(&fstype.as_str()) || (fstype == "tmpfs" && !matches!(l[4], "/tmp" | "/dev/shm" | "/run"))) {
            continue;
        }
        // The per-mount options (field 6), plus the superblock options after the - that restrict the
        // mount as well (nodev, nosuid, noexec, ro).
        let mut opts: Vec<&str> = l[5].split(',').collect();
        for o in r.get(2).map(|s| s.split(',').collect::<Vec<_>>()).unwrap_or_default() {
            if !opts.contains(&o) && matches!(o, "nodev" | "nosuid" | "noexec" | "ro" | "rw") {
                opts.push(o);
            }
        }
        out.push(Mount {
            target: sanitize(&unescape(l[4])),
            source: sanitize(&unescape(r[1])),
            fstype: sanitize(&fstype),
            options: sanitize(&opts.join(",")),
            dev: sanitize(l[2]),
            ..Default::default()
        });
    }
    out
}

/// The mounted file systems with their usage. A path mounted twice in a row keeps its first
/// (lower) entry, while statvfs measures the file system on top. A network or FUSE file system
/// gets [`NET_LIMIT`] to answer ([`probe`]).
pub fn mounts(all: bool) -> Vec<Mount> {
    mounts_within(all, NET_LIMIT)
}

/// [`mounts`], giving network and FUSE file systems `limit` to answer (one that doesn't has no
/// size, and its answer says so).
pub fn mounts_within(all: bool, limit: std::time::Duration) -> Vec<Mount> {
    let mut list = parse_mountinfo(&read("/proc/self/mountinfo"), all);
    measure(&mut list, limit, statvfs_errno);
    list.dedup_by(|a, b| a.target == b.target);
    list
}

/// Fill in each mount's numbers, with the statvfs to call (another one in tests). The mount points
/// that can hang are asked together, [`TOGETHER`] at a time: thirty mounts of a server that is down
/// cost one `limit`, not thirty. A path counts as one when anything mounted there can: statvfs
/// asks the file system on top.
fn measure(list: &mut [Mount], limit: std::time::Duration, call: Statvfs) {
    let paths: std::collections::BTreeSet<String> = list.iter().filter(|m| can_hang(&m.fstype)).map(|m| m.target.clone()).collect();
    let paths: Vec<String> = paths.into_iter().collect();
    let mut asked = std::collections::HashMap::new();
    for part in paths.chunks(TOGETHER) {
        std::thread::scope(|s| {
            let answers: Vec<_> = part.iter().map(|p| (p, s.spawn(move || probe_with(p, limit, call)))).collect();
            asked.extend(answers.into_iter().filter_map(|(p, t)| Some((p.as_str(), t.join().ok()?))));
        });
    }
    for m in list {
        let numbers = match asked.get(m.target.as_str()) {
            Some((a, n)) => {
                if is_network(&m.fstype) || *a == Answer::No {
                    m.answer = Some(a.clone());
                }
                *n
            }
            None => call(&m.target).ok(),
        };
        if let Some((size, used, avail, inodes, ifree)) = numbers {
            (m.size, m.used, m.avail, m.inodes, m.inodes_free) = (size, used, avail, inodes, ifree);
        }
    }
}

/// How many mounts are asked for their numbers at the same time.
const TOGETHER: usize = 32;

/// What statvfs says of a file system (see [`statvfs_errno`]).
type Numbers = (u64, u64, u64, u64, u64);

/// The call that says it, or the errno it failed with.
type Statvfs = fn(&str) -> Result<Numbers, i32>;

/// (size, used, available to unprivileged users, inodes, free inodes) for the file system
/// holding `path`, or the errno. Block counts are in units of f_frsize when it is set (statvfs(3)).
fn statvfs_errno(path: &str) -> Result<Numbers, i32> {
    let c = std::ffi::CString::new(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: zeroed statvfs is a valid out-parameter; c is a NUL-terminated path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is a NUL-terminated path and st a valid statvfs to fill in.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    let bs = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    let size = st.f_blocks as u64 * bs;
    let used = (st.f_blocks as u64).saturating_sub(st.f_bfree as u64) * bs;
    Ok((size, used, st.f_bavail as u64 * bs, st.f_files as u64, st.f_ffree as u64))
}

/// An entry of a scanned directory: its name, its size in bytes (or, for a mount point left out,
/// the file system type there), and whether it is a directory.
pub type Scanned = (String, Result<u64, String>, bool);

/// Sizes of the entries directly under `dir`, largest first; each is measured on its own file
/// system. The kernel's own file systems and network ones mounted there or further down are left out:
/// counting /proc (hundreds of entries for each process) used up the budget on a busy server, so /var
/// and /home showed as a few KiB, and a share whose server is down would never answer. A FUSE one is
/// left out when the program behind it doesn't answer.
pub fn scan(dir: &str, budget: usize) -> Vec<Scanned> {
    let mountinfo = read("/proc/self/mountinfo");
    let mut skip = left_out(&mountinfo);
    skip.extend(stuck(&mountinfo, dir, NET_LIMIT, statvfs_errno));
    scan_with(dir, budget, &skip)
}

/// The FUSE mount points in `dir` that don't answer within `limit`, with their types.
fn stuck(mountinfo: &str, dir: &str, limit: std::time::Duration, call: Statvfs) -> std::collections::HashMap<String, String> {
    let mut list = parse_mountinfo(mountinfo, true);
    list.retain(|m| can_hang(&m.fstype) && !is_network(&m.fstype) && std::path::Path::new(&m.target).starts_with(dir));
    measure(&mut list, limit, call);
    list.into_iter().filter(|m| m.answer == Some(Answer::No)).map(|m| (m.target, m.fstype)).collect()
}

/// The mount points a scan leaves out, with their types, from /proc/self/mountinfo: where a path is
/// mounted over again, the last mount is the one on top.
fn left_out(mountinfo: &str) -> std::collections::HashMap<String, String> {
    let mut m: std::collections::HashMap<String, String> = parse_mountinfo(mountinfo, true).into_iter().map(|x| (x.target, x.fstype)).collect();
    // squashfs holds real files (a snap's), only of no use in the mount list
    m.retain(|_, t| is_network(t) || (PSEUDO.contains(&t.as_str()) && t != "squashfs"));
    m
}

/// [`scan`], given the mount points to leave out.
fn scan_with(dir: &str, budget: usize, skip: &std::collections::HashMap<String, String>) -> Vec<Scanned> {
    // One budget shared by every du call below: once it is spent, sizes stop growing and are
    // lower bounds.
    let mut left = budget;
    // those further down, by the directory they are in
    let mut below: std::collections::HashMap<std::path::PathBuf, Vec<String>> = Default::default();
    for t in skip.keys().map(std::path::Path::new) {
        if let (Some(d), Some(n)) = (t.parent(), t.file_name()) {
            below.entry(d.to_path_buf()).or_default().push(n.to_string_lossy().into_owned());
        }
    }
    let mut out: Vec<Scanned> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| {
                    let p = e.path();
                    let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    // mount points come sanitized
                    let size = match skip.get(&sanitize(&p.to_string_lossy())) {
                        Some(t) => Err(t.clone()),
                        None => Ok(du_without(&p, &mut left, &below)),
                    };
                    (sanitize(&e.file_name().to_string_lossy()), size, is_dir)
                })
                .collect()
        })
        .unwrap_or_default();
    // the ones left out come last
    out.sort_by_key(|e| std::cmp::Reverse(e.1.as_ref().ok().copied()));
    if left == 0 {
        out.push(("(scan budget reached: sizes are lower bounds)".into(), Ok(0), false));
    }
    out
}

/// The parent directory, or / at the top, for going up in the scan.
pub fn parent(dir: &str) -> String {
    Path::new(dir).parent().map(|p| p.to_string_lossy().into_owned()).filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into())
}

/// mountinfo parsing.
#[cfg(test)]
mod tests {
    fn answers(_: &str) -> Result<(u64, u64, u64, u64, u64), i32> {
        Ok((10, 4, 6, 100, 90))
    }
    fn stale(_: &str) -> Result<(u64, u64, u64, u64, u64), i32> {
        Err(libc::ESTALE)
    }
    fn soft_gave_up(_: &str) -> Result<(u64, u64, u64, u64, u64), i32> {
        Err(libc::EIO)
    }
    fn slow(_: &str) -> Result<(u64, u64, u64, u64, u64), i32> {
        std::thread::sleep(std::time::Duration::from_millis(800));
        Ok((1, 1, 0, 0, 0))
    }

    /// A scan leaves out kernel and network file systems mounted in the directory, so they don't
    /// use up the budget; a separate local one and a btrfs subvolume are measured.
    #[test]
    fn a_scan_leaves_out_kernel_and_network_mounts() {
        let d = std::env::temp_dir().join(format!("ctrlpanel-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (sub, n) in [("a-proc", 40), ("home", 10), ("nas", 40), ("var", 10)] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
            for i in 0..n {
                std::fs::write(d.join(sub).join(i.to_string()), vec![b'x'; 8192]).unwrap();
            }
        }
        let at = d.to_string_lossy();
        let info = format!(
            "20 1 0:5 / {at}/a-proc rw - proc proc rw\n21 1 0:40 / {at}/home rw - btrfs /dev/sda2 rw,subvol=/home\n\
             22 1 0:41 / {at}/nas rw - nfs4 srv:/x rw\n23 1 0:42 / {at}/var rw - autofs systemd-1 rw\n24 23 8:3 / {at}/var rw - ext4 /dev/sda3 rw\n"
        );
        // room for home and var, not for the others as well
        let v = scan_with(&at, 30, &left_out(&info));
        let _ = std::fs::remove_dir_all(&d);
        let get = |n: &str| v.iter().find(|e| e.0 == n).map(|e| e.1.clone());
        assert_eq!((get("a-proc"), get("nas")), (Some(Err("proc".into())), Some(Err("nfs4".into()))));
        for n in ["home", "var"] {
            assert!(get(n).is_some_and(|s| s.is_ok_and(|b| b >= 10 * 8192)), "{n}: {v:?}");
        }
        assert!(v.len() == 4 && v[0].1.is_ok() && v[3].1.is_err(), "{v:?}");
    }

    /// A share is left out below the entry it is under too: /mnt/nas, when / is scanned. (Its server
    /// down, the scan never came back.)
    #[test]
    fn a_scan_leaves_out_mounts_further_down() {
        let d = std::env::temp_dir().join(format!("ctrlpanel-scan-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["mnt/nas/x", "mnt/a/nas", "mnt/nas2"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
            std::fs::write(d.join(sub).join("f"), vec![b'x'; 1 << 20]).unwrap();
        }
        let at = d.to_string_lossy();
        let skip = left_out(&format!("22 1 0:41 / {at}/mnt/nas rw - nfs4 srv:/x rw\n"));
        let v = scan_with(&at, 100, &skip);
        let _ = std::fs::remove_dir_all(&d);
        let mnt = v.iter().find(|e| e.0 == "mnt").and_then(|e| e.1.clone().ok()).unwrap();
        assert!((2 << 20..3 << 20).contains(&mnt), "the two that aren't the share, and only they: {mnt}");
    }

    #[test]
    fn a_network_mount_that_doesnt_answer_doesnt_block() {
        use std::time::{Duration, Instant};
        assert_eq!(probe_with("/t/answers", Duration::from_secs(2), answers), (Answer::Yes, Some((10, 4, 6, 100, 90))));
        assert_eq!(probe_with("/t/stale", Duration::from_secs(2), stale).0, Answer::Stale);
        assert!(matches!(probe_with("/t/eio", Duration::from_secs(2), soft_gave_up).0, Answer::Error(e) if e.contains("Input/output error")));
        // no answer in time: No, after the limit and not after the call
        let t = Instant::now();
        assert_eq!(probe_with("/t/slow", Duration::from_millis(100), slow), (Answer::No, None));
        assert!(t.elapsed() < Duration::from_millis(600), "{:?}", t.elapsed());
        // still waiting: No at once, no second thread behind the first
        let t = Instant::now();
        assert_eq!(probe_with("/t/slow", Duration::from_secs(5), slow).0, Answer::No);
        assert!(t.elapsed() < Duration::from_millis(50), "{:?}", t.elapsed());
        // once the first call is back, it is asked again
        std::thread::sleep(Duration::from_millis(900));
        assert_eq!(probe_with("/t/slow", Duration::from_secs(5), slow).0, Answer::Yes);
        assert!(is_network("nfs4") && is_network("cifs") && !is_network("ext4") && !is_network("tmpfs"));
    }

    /// A FUSE mount is asked before the scan: only one that doesn't answer is left out, and only where
    /// the scan would come by it.
    #[test]
    fn a_scan_leaves_out_stuck_fuse_mounts() {
        fn call(p: &str) -> Result<Numbers, i32> {
            if p.contains("stuck") {
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok((1, 0, 0, 0, 0))
        }
        let info = "30 1 0:50 / /srv/pool rw - fuse.mergerfs a:b rw\n31 1 0:51 / /srv/b/stuck1 rw - fuse.gcsfuse bucket rw\n32 1 0:52 / /mnt/stuck2 rw - fuse.gcsfuse bucket rw\n33 1 0:53 / /srv/nas rw - nfs4 srv:/x rw\n";
        let limit = std::time::Duration::from_millis(300);
        let got: Vec<(String, String)> = stuck(info, "/srv", limit, call).into_iter().collect();
        assert_eq!(got, [("/srv/b/stuck1".to_string(), "fuse.gcsfuse".to_string())]);
    }

    /// Mounts that don't answer are waited for together, the numbers go to the right ones, and any
    /// FUSE type is asked with a limit: a stuck gcsfuse used to stop the panel before its first frame.
    #[test]
    fn stuck_mounts_are_waited_for_together() {
        use std::time::{Duration, Instant};
        fn call(p: &str) -> Result<(u64, u64, u64, u64, u64), i32> {
            if p.contains("/dead") {
                std::thread::sleep(Duration::from_secs(3));
            }
            Ok((p.len() as u64, 0, 0, 0, 0))
        }
        let m = |target: String, fstype: &str| Mount { target, fstype: fstype.into(), ..Default::default() };
        let mut list: Vec<Mount> = (0..20).map(|i| m(format!("/m/dead{i}"), if i % 2 == 0 { "nfs4" } else { "fuse.gcsfuse" })).collect();
        list.push(m("/".into(), "ext4"));
        // a share mounted over a local file system: the same path asked once, for both
        list.push(m("/m/over".into(), "ext4"));
        list.push(m("/m/over".into(), "nfs4"));
        list.push(m("/m/pool".into(), "fuse.mergerfs"));
        let t = Instant::now();
        measure(&mut list, Duration::from_millis(400), call);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(list[..20].iter().all(|m| m.size == 0 && m.answer == Some(Answer::No)));
        let rest: Vec<(u64, Option<Answer>)> = list[20..].iter().map(|m| (m.size, m.answer.clone())).collect();
        assert_eq!(rest, [(1, None), (7, None), (7, Some(Answer::Yes)), (7, None)]);
    }

    use super::*;

    /// Pseudo file systems are left out, superblock options are added, and \040 becomes a space.
    #[test]
    fn mountinfo_lines() {
        let t = "29 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
                 30 29 0:26 / /dev/shm rw,nosuid,nodev shared:2 - tmpfs tmpfs rw\n\
                 31 29 0:5 / /proc rw,nosuid,nodev,noexec - proc proc rw\n\
                 40 29 8:2 / /mnt/my\\040disk rw - ext4 /dev/sdb1 rw\n";
        let m = parse_mountinfo(t, false);
        assert_eq!(m.len(), 3);
        assert_eq!(m[1].target, "/dev/shm");
        assert!(m[1].options.contains("nosuid") && !m[1].options.contains("noexec"));
        assert_eq!(m[2].target, "/mnt/my disk");
    }
}
