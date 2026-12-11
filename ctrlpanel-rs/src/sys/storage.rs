// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Storage: block devices (lsblk), mounts with their options and usage, and a bounded
//! "what's using the space" directory scan.

use std::path::Path;

use serde_json::Value;

use crate::util::{du, read, run, sanitize};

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
}

/// Pseudo and virtual file systems, left out of the mount list unless all are asked for;
/// squashfs too, as snap packages mount dozens of them.
const PSEUDO: &[&str] = &[
    "proc", "sysfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "pstore", "bpf", "mqueue",
    "hugetlbfs", "configfs", "fusectl", "autofs", "binfmt_misc", "efivarfs", "rpc_pipefs", "nsfs", "ramfs", "selinuxfs",
    "squashfs", "devtmpfs",
];

/// Unescape the octal escapes mountinfo uses for spaces and the like.
fn unescape(s: &str) -> String {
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
/// (lower) entry, while statvfs measures the file system on top.
pub fn mounts(all: bool) -> Vec<Mount> {
    let mut list = parse_mountinfo(&read("/proc/self/mountinfo"), all);
    for m in &mut list {
        if let Some((size, used, avail, inodes, ifree)) = statvfs(&m.target) {
            (m.size, m.used, m.avail, m.inodes, m.inodes_free) = (size, used, avail, inodes, ifree);
        }
    }
    list.dedup_by(|a, b| a.target == b.target);
    list
}

/// (size, used, available to unprivileged users, inodes, free inodes) for the file system
/// holding `path`. Block counts are in units of f_frsize when it is set (statvfs(3)).
pub fn statvfs(path: &str) -> Option<(u64, u64, u64, u64, u64)> {
    let c = std::ffi::CString::new(path).ok()?;
    // SAFETY: zeroed statvfs is a valid out-parameter; c is a NUL-terminated path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is a NUL-terminated path and st a valid statvfs to fill in.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let bs = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    let size = st.f_blocks as u64 * bs;
    let used = (st.f_blocks as u64).saturating_sub(st.f_bfree as u64) * bs;
    Some((size, used, st.f_bavail as u64 * bs, st.f_files as u64, st.f_ffree as u64))
}

/// Sizes of the entries directly under `dir`, largest first; stays on one filesystem.
pub fn scan(dir: &str, budget: usize) -> Vec<(String, u64, bool)> {
    // One budget shared by every du call below: once it is spent, sizes stop growing and are
    // lower bounds.
    let mut left = budget;
    let mut out: Vec<(String, u64, bool)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| {
                    let p = e.path();
                    let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    (sanitize(&e.file_name().to_string_lossy()), du(&p, &mut left), is_dir)
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|e| std::cmp::Reverse(e.1));
    if left == 0 {
        out.push(("(scan budget reached: sizes are lower bounds)".into(), 0, false));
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
