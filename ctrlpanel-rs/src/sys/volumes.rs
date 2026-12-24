// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! LVM volume groups and logical volumes, growing a logical volume with its file system, and
//! swap: what is in use, and adding or removing a swap file.
//!
//! | What | Read with | Change with | Reference |
//! |---|---|---|---|
//! | volume groups | `vgs --reportformat json --units b --nosuffix` | | vgs(8) |
//! | logical volumes | `lvs --reportformat json --units b --nosuffix` | `lvextend -r -L +SIZE VG/LV` (one-way: XFS can't shrink, and ext4 only unmounted) | lvextend(8), fsadm(8) |
//! | swap in use | /proc/swaps | | proc(5) |
//! | a swap file | | `fallocate`, `chmod 600`, `mkswap`, `swapon`, an /etc/fstab line (on btrfs: `btrfs filesystem mkswapfile`) | mkswap(8), swapon(8), btrfs-filesystem(8) |
//!
//! | physical volumes | `pvs --reportformat json` | `pvcreate DEV` (`pvremove`), `pvremove DEV` (`pvcreate`) | pvcreate(8), pvremove(8) |
//! | volume groups (new, more, gone) | | `vgcreate VG PV...` (`vgremove`), `vgextend VG PV` (`vgreduce`), `vgremove VG` of an empty group (`vgcreate`) | vgcreate(8), vgextend(8), vgremove(8) |
//! | logical volumes (new, gone) | | `lvcreate -y -n LV -L SIZE VG` (`lvremove`), `lvremove -y VG/LV` (one-way: its data is gone) | lvcreate(8), lvremove(8) |
//!
//! A device becomes a physical volume only when it holds nothing (no file system or other
//! signature, not mounted); a logical volume is removed only when nothing has it open, and only
//! after its name is typed; a volume group only when it is empty; a physical volume only when no
//! group uses it. Shrinking and RAID are left out.

use crate::engine::{Plan, Step};
use crate::security::Ctx;
use serde_json::Value;

/// A volume group.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Vg {
    /// The volume group's name.
    pub name: String,
    /// Its size, bytes.
    pub size: u64,
    /// Bytes not yet given to a logical volume.
    pub free: u64,
    /// How many logical volumes it holds.
    pub lvs: u64,
}

/// A physical volume.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pv {
    /// Its device (/dev/sdb, /dev/sdc1).
    pub name: String,
    /// The volume group it belongs to, or empty.
    pub vg: String,
    /// Its size, bytes.
    pub size: u64,
}

/// A logical volume.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lv {
    /// The logical volume's name.
    pub name: String,
    /// The volume group it is in.
    pub vg: String,
    /// Its size, bytes.
    pub size: u64,
    /// Its device path (/dev/VG/LV).
    pub path: String,
    /// The volume it is a snapshot of, if any.
    pub origin: String,
    /// The thin pool it is in, if any.
    pub pool: String,
    /// Something has it open (mounted, swap, a process): lv_attr's sixth letter is o.
    pub open: bool,
}

/// One swap area from /proc/swaps.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Swap {
    /// The swap file's or partition's path.
    pub path: String,
    /// partition or file.
    pub kind: String,
    /// Its size, bytes.
    pub size: u64,
    /// Bytes of it in use.
    pub used: u64,
    /// Its priority: higher is used first; swap given none by its user gets a negative one.
    pub priority: i64,
}

/// The rows of an LVM JSON report ({"report":[{"vg":[...]}]} or "lv").
fn report(out: &str, key: &str) -> Vec<Value> {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v.pointer("/report/0").and_then(|r| r.get(key)).and_then(Value::as_array).cloned().unwrap_or_default()
}

/// A number field of an LVM report (sizes come as strings of bytes with --nosuffix).
fn num(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(|x| x.as_str().and_then(|s| s.trim().parse().ok()).or_else(|| x.as_u64())).unwrap_or(0)
}

/// A text field.
fn text(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).map(crate::util::sanitize).unwrap_or_default()
}

/// `vgs --reportformat json --units b --nosuffix -o vg_name,vg_size,vg_free`.
pub fn parse_vgs(out: &str) -> Vec<Vg> {
    report(out, "vg").iter().map(|v| Vg { name: text(v, "vg_name"), size: num(v, "vg_size"), free: num(v, "vg_free"), lvs: num(v, "lv_count") }).collect()
}

/// `lvs --reportformat json --units b --nosuffix -o lv_name,vg_name,lv_size,lv_path,origin,lv_attr,pool_lv`.
pub fn parse_lvs(out: &str) -> Vec<Lv> {
    report(out, "lv").iter().map(|v| Lv { name: text(v, "lv_name"), vg: text(v, "vg_name"), size: num(v, "lv_size"), path: text(v, "lv_path"), origin: text(v, "origin"), pool: text(v, "pool_lv"), open: text(v, "lv_attr").chars().nth(5) == Some('o') }).collect()
}

/// `pvs --reportformat json --units b --nosuffix -o pv_name,vg_name,pv_size`.
pub fn parse_pvs(out: &str) -> Vec<Pv> {
    report(out, "pv").iter().map(|v| Pv { name: text(v, "pv_name"), vg: text(v, "vg_name"), size: num(v, "pv_size") }).collect()
}

/// /proc/swaps: sizes in KiB.
pub fn parse_swaps(text: &str) -> Vec<Swap> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            // /proc/swaps writes a space in a path as \040 (octal)
            (w.len() >= 5).then(|| Swap { path: w[0].replace("\\040", " "), kind: w[1].into(), size: w[2].parse::<u64>().unwrap_or(0) * 1024, used: w[3].parse::<u64>().unwrap_or(0) * 1024, priority: w[4].parse().unwrap_or(0) })
        })
        .collect()
}

/// Volume groups, logical volumes and swap areas, now.
pub fn read() -> (Vec<Vg>, Vec<Lv>, Vec<Swap>, Vec<Pv>) {
    let (mut vgs, mut lvs, mut pvs) = (Vec::new(), Vec::new(), Vec::new());
    if crate::util::which("lvs") {
        vgs = parse_vgs(&crate::util::run(&["vgs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "vg_name,vg_size,vg_free,lv_count"]).out);
        lvs = parse_lvs(&crate::util::run(&["lvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "lv_name,vg_name,lv_size,lv_path,origin,lv_attr,pool_lv"]).out);
        pvs = parse_pvs(&crate::util::run(&["pvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "pv_name,vg_name,pv_size"]).out);
    }
    (vgs, lvs, parse_swaps(&crate::util::read("/proc/swaps")), pvs)
}

/// A volume group or logical volume name LVM accepts: letters, digits and _ . + -, not
/// starting with - (lvm(8), VALID NAMES).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 120 && !s.starts_with('-') && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.+-".contains(c))
}

/// A block device path: /dev/ and a name of letters, digits and / _ - . :.
fn valid_dev(s: &str) -> bool {
    s.starts_with("/dev/") && !s.contains("..") && s[5..].chars().all(|c| c.is_ascii_alphanumeric() || "/_-.:".contains(c)) && s.len() > 5
}

/// Whether `dev` is a block device on this system.
pub fn is_block(dev: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(dev).is_ok_and(|m| m.file_type().is_block_device())
}

/// What a device holds now: its own signatures (a file system, LVM2_member, swap, a partition
/// table inside it) and where it is mounted; empty strings for a blank, unused device. blkid -p
/// probes the device itself: lsblk's PTTYPE column names, for a partition, the table of the disk
/// it sits in, which made every partition look taken.
pub fn device_use(dev: &str) -> (String, String) {
    let b = crate::util::run(&["blkid", "-p", "-o", "export", "--", dev]);
    let get = |k: &str| b.out.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).unwrap_or("").to_string();
    let sig: Vec<String> = [get("TYPE"), get("PTTYPE")].into_iter().filter(|s| !s.is_empty()).collect();
    let m = crate::util::run(&["lsblk", "-dno", "MOUNTPOINTS", "--", dev]);
    let mounts: Vec<&str> = m.out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    (crate::util::sanitize(&sig.join(" ")), crate::util::sanitize(&mounts.join(", ")))
}

/// The plan that makes `dev` a physical volume. `used` is what [`device_use`] found on it.
pub fn pv_create_plan(dev: &str, used: &(String, String), pvs: &[Pv]) -> Result<Plan, String> {
    if !valid_dev(dev) {
        return Err("Device: a path such as /dev/sdb or /dev/sdc1".into());
    }
    if pvs.iter().any(|p| p.name == dev) {
        return Err(format!("{dev} is a physical volume already"));
    }
    if !used.1.is_empty() {
        return Err(format!("{dev} is mounted at {}: unmount it first", used.1));
    }
    if !used.0.trim().is_empty() {
        return Err(format!("{dev} holds {}: pvcreate would destroy it. If it is meant to go, clear it first: wipefs -a {dev}", used.0.trim()));
    }
    Ok(Plan::new(format!("Make {dev} an LVM physical volume"), "storage").step(Step::run_undo(&["pvcreate", "--", dev], &["pvremove", "--", dev])))
}

/// The plan that creates volume group `name` from unused physical volumes.
pub fn vg_create_plan(name: &str, devs: &[String], pvs: &[Pv], vgs: &[Vg]) -> Result<Plan, String> {
    if !valid_name(name) {
        return Err("Name: letters, digits and _ . + -".into());
    }
    if vgs.iter().any(|g| g.name == name) {
        return Err(format!("there is a volume group {name} already"));
    }
    if devs.is_empty() {
        return Err("Physical volumes: at least one (P, or ctrlpanel pv add, makes one of an empty device)".into());
    }
    for d in devs {
        match pvs.iter().find(|p| &p.name == d) {
            None => return Err(format!("{d} isn't a physical volume (P, or ctrlpanel pv add, makes it one)")),
            Some(p) if !p.vg.is_empty() => return Err(format!("{d} belongs to {} already", p.vg)),
            _ => {}
        }
    }
    let mut argv: Vec<&str> = vec!["vgcreate", "--", name];
    argv.extend(devs.iter().map(String::as_str));
    Ok(Plan::new(format!("Create volume group {name} on {}", devs.join(", ")), "storage").step(Step::run_undo(&argv, &["vgremove", "--", name])))
}

/// The plan that adds an unused physical volume to group `vg`.
pub fn vg_extend_plan(vg: &str, dev: &str, pvs: &[Pv]) -> Result<Plan, String> {
    match pvs.iter().find(|p| p.name == dev) {
        None => Err(format!("{dev} isn't a physical volume (P, or ctrlpanel pv add, makes it one)")),
        Some(p) if !p.vg.is_empty() => Err(format!("{dev} belongs to {} already", p.vg)),
        Some(p) => Ok(Plan::new(format!("Add {dev} ({}) to volume group {vg}", crate::util::fmt_bytes(p.size)), "storage").step(Step::run_undo(&["vgextend", "--", vg, dev], &["vgreduce", "--", vg, dev]))),
    }
}

/// The plan that removes an empty volume group, undone by creating it again on the same
/// physical volumes.
pub fn vg_remove_plan(vg: &Vg, pvs: &[Pv]) -> Result<Plan, String> {
    if vg.lvs > 0 {
        return Err(format!("{} still holds {} logical volume(s): remove them first", vg.name, vg.lvs));
    }
    let mine: Vec<&str> = pvs.iter().filter(|p| p.vg == vg.name).map(|p| p.name.as_str()).collect();
    let mut undo: Vec<&str> = vec!["vgcreate", "--", &vg.name];
    undo.extend(&mine);
    Ok(Plan::new(format!("Remove the empty volume group {}", vg.name), "storage").step(Step::run_undo(&["vgremove", "--", &vg.name], &undo)))
}

/// The plan that turns a physical volume no group uses back into a plain device.
pub fn pv_remove_plan(pv: &Pv) -> Result<Plan, String> {
    if !pv.vg.is_empty() {
        return Err(format!("{} belongs to {}: take it out of the group first (vgreduce, after pvmove if it holds data)", pv.name, pv.vg));
    }
    Ok(Plan::new(format!("Stop using {} as a physical volume", pv.name), "storage").step(Step::run_undo(&["pvremove", "--", &pv.name], &["pvcreate", "--", &pv.name])))
}

/// The plan that creates logical volume `name` of `size` bytes (None: all that is free) in
/// `vg`, undone by removing it (it is new and empty).
pub fn lv_create_plan(vg: &Vg, name: &str, size: Option<u64>, lvs: &[Lv]) -> Result<Plan, String> {
    if !valid_name(name) {
        return Err("Name: letters, digits and _ . + -".into());
    }
    if lvs.iter().any(|l| l.vg == vg.name && l.name == name) {
        return Err(format!("{}/{name} exists already", vg.name));
    }
    let size_arg: Vec<String> = match size {
        Some(b) if b == 0 || b > vg.free => return Err(format!("Size: {} has {} free", vg.name, crate::util::fmt_bytes(vg.free))),
        Some(b) => vec!["-L".into(), format!("{}m", b >> 20)],
        None if vg.free == 0 => return Err(format!("{} has no free space", vg.name)),
        None => vec!["-l".into(), "100%FREE".into()],
    };
    let target = format!("{}/{name}", vg.name);
    let mut argv = vec!["lvcreate".to_string(), "-y".into(), "-n".into(), name.to_string()];
    argv.extend(size_arg);
    argv.push(vg.name.clone());
    let mut p = Plan::new(format!("Create logical volume {target} ({})", size.map_or("all the free space".into(), crate::util::fmt_bytes)), "storage").step(Step::Run { argv, undo: Some(vec!["lvremove".into(), "-y".into(), target.clone()]) });
    if size.is_some() {
        p.notes.push("LVM rounds the size up to whole extents (4 MiB unless the group was made otherwise)".into());
    }
    p.notes.push(format!("then make a file system on /dev/{target} (Disks: f, or ctrlpanel disk format) and mount it (Disks: m, or ctrlpanel disk mount)"));
    Ok(p)
}

/// The plan that removes a logical volume nothing has open: one-way, its data is gone. `lvs`: all
/// of them. `lvremove -y` answers yes too when it asks about removing what depends on the volume
/// (a thin pool's volumes, a volume's snapshots), so those are refused here; a snapshot of a thin
/// volume stands on its own.
pub fn lv_remove_plan(lv: &Lv, lvs: &[Lv]) -> Result<Plan, String> {
    if lv.open {
        return Err(format!("{}/{} is in use (mounted, swap, or open): unmount it and take it out of fstab first", lv.vg, lv.name));
    }
    let on: Vec<&str> = lvs.iter().filter(|l| l.vg == lv.vg && (l.pool == lv.name || l.origin == lv.name && (l.pool.is_empty() || lv.pool.is_empty()))).map(|l| l.name.as_str()).collect();
    if !on.is_empty() {
        return Err(format!("{} would go with {}/{} (its thin volumes or snapshots): remove them first", on.join(", "), lv.vg, lv.name));
    }
    let target = format!("{}/{}", lv.vg, lv.name);
    let mut p = Plan::new(format!("Remove logical volume {target} ({})", crate::util::fmt_bytes(lv.size)), "storage").step(Step::Run { argv: vec!["lvremove".into(), "-y".into(), target], undo: None });
    p.notes.push("one-way: everything on it is gone, and a rollback can't bring it back".into());
    Ok(p)
}

/// A size as typed: a number with G or M (GiB, MiB), as bytes.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim().to_uppercase();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len()));
    let n: f64 = n.parse().ok()?;
    let m = match unit.trim_end_matches("IB").trim_end_matches('B') {
        "G" | "" => 1u64 << 30,
        "M" => 1 << 20,
        "T" => 1 << 40,
        _ => return None,
    };
    (n > 0.0).then_some((n * m as f64) as u64)
}

/// What is on a logical volume, for growing it: the file system, where it is mounted, and for
/// btrfs the volume's device id in the file system (btrfs resizes one device: ID:max).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FsOn {
    pub fstype: String,
    pub mount: Option<String>,
    pub devid: String,
}

/// The device id `dev` has in a mounted btrfs, from `btrfs filesystem show MOUNT` ("devid N size
/// ... path /dev/mapper/vg-lv"); "1" when it can't be told.
pub fn btrfs_devid(show: &str, dev: &str) -> String {
    let want = std::fs::canonicalize(dev).ok();
    show.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.first() == Some(&"devid")).then(|| (w.get(1).copied().unwrap_or("1"), w.last().copied().unwrap_or("")))
        })
        .find(|(_, path)| *path == dev || (want.is_some() && std::fs::canonicalize(path).ok() == want))
        .map_or_else(|| "1".to_string(), |(id, _)| id.to_string())
}

/// Read what is on `lv` now.
pub fn fs_on(lv: &Lv) -> FsOn {
    let (sig, mounts) = device_use(&lv.path);
    let fstype = sig.split_whitespace().next().unwrap_or("").to_string();
    let mount = mounts.split(", ").next().filter(|m| !m.is_empty()).map(String::from);
    let devid = match (&*fstype, &mount) {
        ("btrfs", Some(m)) => btrfs_devid(&crate::util::run(&["btrfs", "filesystem", "show", m]).out, &lv.path),
        _ => "1".into(),
    };
    FsOn { fstype, mount, devid }
}

/// The plan that grows `lv` by `add` bytes and the file system `fs` on it with it: `lvextend -r`
/// (fsadm, or lvm2's own helper since 2.03.17) for ext4 and XFS; for btrfs, which fsadm doesn't
/// know (Debian 12's lvm2 refuses it), lvextend and then `btrfs filesystem resize ID:max` on its
/// mount point, which only a mounted btrfs allows.
pub fn grow_plan(lv: &Lv, vg: &Vg, add: u64, fs: &FsOn) -> Result<Plan, String> {
    let ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.+-".contains(c));
    if !ok(&lv.name) || !ok(&lv.vg) {
        return Err("unexpected volume name".into());
    }
    if add == 0 || add > vg.free {
        return Err(format!("{} has {} free: grow by at most that", vg.name, crate::util::fmt_bytes(vg.free)));
    }
    // whole MiB, which every extent size divides into
    let mib = add >> 20;
    let target = format!("{}/{}", lv.vg, lv.name);
    let mut p = Plan::new(format!("Grow {target} by {}", crate::util::fmt_bytes(mib << 20)), "storage");
    if fs.fstype == "btrfs" {
        let Some(m) = &fs.mount else { return Err(format!("{target} holds btrfs, which grows only while mounted: mount it, then grow it")) };
        if !fs.devid.chars().all(|c| c.is_ascii_digit()) || fs.devid.is_empty() {
            return Err("unexpected btrfs device id".into());
        }
        p.steps.push(Step::Run { argv: vec!["lvextend".into(), "-L".into(), format!("+{mib}m"), target], undo: None });
        p.steps.push(Step::Run { argv: vec!["btrfs".into(), "filesystem".into(), "resize".into(), format!("{}:max", fs.devid), m.clone()], undo: None });
        p.notes.push("one-way: this can't be rolled back".into());
        p.notes.push(format!("btrfs grows while mounted at {m}: btrfs filesystem resize, after lvextend (fsadm doesn't know btrfs)"));
    } else {
        p.steps.push(Step::Run { argv: vec!["lvextend".into(), "-r".into(), "-L".into(), format!("+{mib}m"), target], undo: None });
        p.notes.push("one-way: XFS can't shrink, and shrinking ext4 needs it unmounted; this can't be rolled back".into());
        p.notes.push("-r grows the file system too (fsadm), while it stays mounted".into());
    }
    Ok(p)
}

/// The plan that makes and turns on a swap file of `size` bytes at `path`, kept across reboots
/// by an /etc/fstab line. `fstype` is the file system it is on.
pub fn swapfile_plan(ctx: &Ctx, path: &str, size: u64, fstype: &str) -> Result<Plan, String> {
    if !path.starts_with('/') || path.contains(char::is_whitespace) || path.contains("..") || path.ends_with('/') {
        return Err("an absolute path without spaces, such as /swapfile".into());
    }
    if ctx.exists(path) {
        return Err(format!("{path} already exists"));
    }
    let dir = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/");
    if !ctx.exists(dir) {
        return Err(format!("{dir} doesn't exist: the swap file goes in a directory on a mounted file system"));
    }
    if size < 64 << 20 {
        return Err("at least 64 MiB".into());
    }
    let mib = format!("{}m", size >> 20);
    let mut p = Plan::new(format!("Add a {} swap file at {path}", crate::util::fmt_bytes(size)), "storage");
    // the file goes away on a rollback (after swapoff and the fstab line, steps in reverse)
    if fstype == "btrfs" {
        // btrfs needs a file without copy-on-write or compression; mkswapfile makes it so and runs mkswap
        p.steps.push(Step::Run { argv: vec!["btrfs".into(), "filesystem".into(), "mkswapfile".into(), "--size".into(), mib, path.into()], undo: Some(vec!["rm".into(), "-f".into(), "--".into(), path.into()]) });
    } else {
        p.steps.push(Step::Run { argv: vec!["fallocate".into(), "-l".into(), mib, "--".into(), path.into()], undo: Some(vec!["rm".into(), "-f".into(), "--".into(), path.into()]) });
        p.steps.push(Step::Chmod { path: path.into(), mode: 0o600 });
        // nothing to undo: the file itself goes
        p.steps.push(Step::Run { argv: vec!["mkswap".into(), "--".into(), path.into()], undo: Some(vec!["true".into()]) });
    }
    if !matches!(fstype, "ext4" | "xfs" | "btrfs" | "ext3") {
        p.notes.push(format!("{path} is on {fstype}: swap files work on ext4, XFS and btrfs; others may refuse swapon"));
    }
    let f = crate::sys::manage::fstab_add(ctx, path, "none", "swap", "defaults", true)?;
    p.steps.extend(f.steps);
    p.notes.extend(f.notes);
    p.notes.push("the swap is on at once and at every boot".into());
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LVM: a PV only from a blank device, a group from unused PVs, an LV within the free space,
    /// removals only of what nothing uses.
    #[test]
    fn lvm_plans() {
        let pvs = vec![Pv { name: "/dev/sdb".into(), vg: String::new(), size: 10 << 30 }, Pv { name: "/dev/sdc".into(), vg: "data".into(), size: 10 << 30 }];
        let vgs = vec![Vg { name: "data".into(), size: 10 << 30, free: 4 << 30, lvs: 1 }];
        let lvs = vec![Lv { name: "web".into(), vg: "data".into(), size: 6 << 30, open: true, ..Lv::default() }];
        let blank = (String::new(), String::new());
        assert!(pv_create_plan("/dev/sdd", &blank, &pvs).is_ok());
        assert!(pv_create_plan("/dev/sdd", &("ext4".into(), String::new()), &pvs).unwrap_err().contains("holds ext4"));
        assert!(pv_create_plan("/dev/sdd", &(String::new(), "/mnt".into()), &pvs).unwrap_err().contains("mounted"));
        assert!(pv_create_plan("/dev/sdb", &blank, &pvs).unwrap_err().contains("already"));
        assert!(pv_create_plan("/dev/../etc", &blank, &pvs).is_err() && pv_create_plan("sdb", &blank, &pvs).is_err());
        let g = vg_create_plan("new", &["/dev/sdb".into()], &pvs, &vgs).unwrap();
        assert!(matches!(&g.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "vgcreate -- new /dev/sdb" && u.join(" ") == "vgremove -- new"));
        assert!(vg_create_plan("new", &["/dev/sdc".into()], &pvs, &vgs).unwrap_err().contains("belongs to data"));
        assert!(vg_extend_plan("data", "/dev/sdb", &pvs).is_ok() && vg_extend_plan("data", "/dev/sdc", &pvs).is_err());
        let l = lv_create_plan(&vgs[0], "logs", Some(2 << 30), &lvs).unwrap();
        assert!(matches!(&l.steps[0], Step::Run { argv, undo: Some(u) } if argv.join(" ") == "lvcreate -y -n logs -L 2048m data" && u.join(" ") == "lvremove -y data/logs"));
        assert!(lv_create_plan(&vgs[0], "logs", Some(5 << 30), &lvs).unwrap_err().contains("free"));
        assert!(lv_create_plan(&vgs[0], "web", None, &lvs).unwrap_err().contains("exists"));
        assert!(lv_remove_plan(&lvs[0], &lvs).unwrap_err().contains("in use"));
        assert!(lv_remove_plan(&Lv { open: false, ..lvs[0].clone() }, &lvs).unwrap().notes[0].contains("one-way"));
        // `lvremove -y` takes what depends on a volume with it, without a word: a pool's thin volumes, a
        // volume's snapshots; a thin snapshot stands alone, and other groups have pools of that name
        let lv = |vg: &str, name: &str, origin: &str, pool: &str| Lv { name: name.into(), vg: vg.into(), origin: origin.into(), pool: pool.into(), ..Lv::default() };
        let all = [lv("pve", "data", "", ""), lv("pve", "vm-1", "", "data"), lv("pve", "snap-vm-1", "vm-1", "data"), lv("pve", "root", "", ""), lv("pve", "root-old", "root", ""), lv("other", "data", "", "")];
        assert!(lv_remove_plan(&all[0], &all).unwrap_err().starts_with("vm-1, snap-vm-1 would go with pve/data"));
        assert!(lv_remove_plan(&all[3], &all).unwrap_err().starts_with("root-old would go with pve/root"));
        for i in [1, 2, 4, 5] {
            assert!(lv_remove_plan(&all[i], &all).is_ok(), "{}", all[i].name);
        }
        assert_eq!(parse_lvs(r#"{"report":[{"lv":[{"lv_name":"vm-1","vg_name":"pve","lv_size":"1","lv_path":"/dev/pve/vm-1","origin":"","lv_attr":"Vwi---tz--","pool_lv":"data"}]}]}"#)[0].pool, "data");
        assert!(vg_remove_plan(&vgs[0], &pvs).unwrap_err().contains("still holds"));
        let empty = Vg { lvs: 0, ..vgs[0].clone() };
        assert!(matches!(&vg_remove_plan(&empty, &pvs).unwrap().steps[0], Step::Run { undo: Some(u), .. } if u.join(" ") == "vgcreate -- data /dev/sdc"));
        assert!(pv_remove_plan(&pvs[1]).is_err() && pv_remove_plan(&pvs[0]).is_ok());
        assert!(parse_lvs(r#"{"report":[{"lv":[{"lv_name":"web","vg_name":"data","lv_size":"1","lv_path":"/dev/data/web","origin":"","lv_attr":"-wi-ao----"}]}]}"#)[0].open);
    }

    /// LVM's JSON reports and /proc/swaps.
    #[test]
    fn parses() {
        let vgs = parse_vgs(r#"{"report":[{"vg":[{"vg_name":"ubuntu-vg","vg_size":"106296246272","vg_free":"53148123136"}]}]}"#);
        assert_eq!(vgs[0], Vg { name: "ubuntu-vg".into(), size: 106_296_246_272, free: 53_148_123_136, lvs: 0 });
        let lvs = parse_lvs(r#"{"report":[{"lv":[{"lv_name":"ubuntu-lv","vg_name":"ubuntu-vg","lv_size":"53148123136","lv_path":"/dev/ubuntu-vg/ubuntu-lv","origin":""}]}]}"#);
        assert_eq!((lvs[0].name.as_str(), lvs[0].path.as_str()), ("ubuntu-lv", "/dev/ubuntu-vg/ubuntu-lv"));
        let s = parse_swaps("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swap.img                               file\t\t4194300\t\t0\t\t-2\n");
        assert_eq!((s[0].path.as_str(), s[0].kind.as_str(), s[0].size, s[0].priority), ("/swap.img", "file", 4_194_300 * 1024, -2));
        assert_eq!(parse_size("4G"), Some(4 << 30));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("1.5g"), Some(3 << 29));
        assert!(parse_size("x").is_none() && parse_size("0G").is_none());
    }

    /// Growing within the free space only.
    #[test]
    fn grows() {
        let vg = Vg { name: "vg0".into(), size: 100 << 30, free: 10 << 30, lvs: 1 };
        let lv = Lv { name: "root".into(), vg: "vg0".into(), ..Default::default() };
        let ext4 = FsOn { fstype: "ext4".into(), mount: Some("/srv".into()), devid: "1".into() };
        let p = grow_plan(&lv, &vg, 5 << 30, &ext4).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: None } if argv.join(" ") == "lvextend -r -L +5120m vg0/root"));
        assert!(grow_plan(&lv, &vg, 20 << 30, &ext4).is_err());
        assert!(grow_plan(&Lv { name: "a;b".into(), ..lv.clone() }, &vg, 1 << 30, &ext4).is_err());
        // btrfs: lvextend without -r, then btrfs's own resize of this device, mounted only
        let b = FsOn { fstype: "btrfs".into(), mount: Some("/data".into()), devid: "2".into() };
        let p = grow_plan(&lv, &vg, 1 << 30, &b).unwrap();
        let argv: Vec<String> = p.steps.iter().filter_map(|s| if let Step::Run { argv, .. } = s { Some(argv.join(" ")) } else { None }).collect();
        assert_eq!(argv, ["lvextend -L +1024m vg0/root", "btrfs filesystem resize 2:max /data"]);
        assert!(grow_plan(&lv, &vg, 1 << 30, &FsOn { mount: None, ..b.clone() }).unwrap_err().contains("only while mounted"));
        assert!(grow_plan(&lv, &vg, 1 << 30, &FsOn { devid: "1;x".into(), ..b }).is_err());
        // the device id from btrfs filesystem show
        let show = "Label: 'd'  uuid: 1\n\tTotal devices 2 FS bytes used 144.00KiB\n\tdevid    1 size 352.00MiB used 0 path /dev/mapper/vg0-a\n\tdevid    2 size 352.00MiB used 0 path /dev/mapper/vg0-root\n";
        assert_eq!(btrfs_devid(show, "/dev/mapper/vg0-root"), "2");
        assert_eq!(btrfs_devid(show, "/dev/mapper/other"), "1");
    }
}
