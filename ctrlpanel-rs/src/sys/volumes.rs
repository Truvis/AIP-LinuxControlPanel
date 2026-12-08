// Copyright (c) 2026 TRUValue Information Security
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
//! Shrinking, removing volumes, partitioning and RAID are left out: they destroy data and
//! can't be undone.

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
    report(out, "vg").iter().map(|v| Vg { name: text(v, "vg_name"), size: num(v, "vg_size"), free: num(v, "vg_free") }).collect()
}

/// `lvs --reportformat json --units b --nosuffix -o lv_name,vg_name,lv_size,lv_path,origin`.
pub fn parse_lvs(out: &str) -> Vec<Lv> {
    report(out, "lv").iter().map(|v| Lv { name: text(v, "lv_name"), vg: text(v, "vg_name"), size: num(v, "lv_size"), path: text(v, "lv_path"), origin: text(v, "origin") }).collect()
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
pub fn read() -> (Vec<Vg>, Vec<Lv>, Vec<Swap>) {
    let (mut vgs, mut lvs) = (Vec::new(), Vec::new());
    if crate::util::which("lvs") {
        vgs = parse_vgs(&crate::util::run(&["vgs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "vg_name,vg_size,vg_free"]).out);
        lvs = parse_lvs(&crate::util::run(&["lvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "lv_name,vg_name,lv_size,lv_path,origin"]).out);
    }
    (vgs, lvs, parse_swaps(&crate::util::read("/proc/swaps")))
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

/// The plan that grows `lv` by `add` bytes and its file system with it (`lvextend -r`).
pub fn grow_plan(lv: &Lv, vg: &Vg, add: u64) -> Result<Plan, String> {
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
    let mut p = Plan::new(format!("Grow {target} by {}", crate::util::fmt_bytes(mib << 20)), "storage").step(Step::Run { argv: vec!["lvextend".into(), "-r".into(), "-L".into(), format!("+{mib}m"), target], undo: None });
    p.notes.push("one-way: XFS can't shrink, and shrinking ext4 needs it unmounted; this can't be rolled back".into());
    p.notes.push("-r grows the file system too (fsadm), while it stays mounted".into());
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

    /// LVM's JSON reports and /proc/swaps.
    #[test]
    fn parses() {
        let vgs = parse_vgs(r#"{"report":[{"vg":[{"vg_name":"ubuntu-vg","vg_size":"106296246272","vg_free":"53148123136"}]}]}"#);
        assert_eq!(vgs[0], Vg { name: "ubuntu-vg".into(), size: 106_296_246_272, free: 53_148_123_136 });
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
        let vg = Vg { name: "vg0".into(), size: 100 << 30, free: 10 << 30 };
        let lv = Lv { name: "root".into(), vg: "vg0".into(), ..Default::default() };
        let p = grow_plan(&lv, &vg, 5 << 30).unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, undo: None } if argv.join(" ") == "lvextend -r -L +5120m vg0/root"));
        assert!(grow_plan(&lv, &vg, 20 << 30).is_err());
        assert!(grow_plan(&Lv { name: "a;b".into(), ..lv }, &vg, 1 << 30).is_err());
    }
}
