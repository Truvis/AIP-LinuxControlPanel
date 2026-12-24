// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Disks and their partitions, drawn as a map: what is where, what is free, what is in use;
//! and the changes an administrator makes on a disk that isn't in use: a new partition table, a
//! new partition in free space, deleting a partition, making a file system.
//!
//! | What | Read with | Change with (undo) | Reference |
//! |---|---|---|---|
//! | disks, partitions, file systems, mounts | `lsblk --json --bytes` | | lsblk(8) |
//! | the partition table, free space | `sfdisk --json DISK` | | sfdisk(8) |
//! | a new table or partition, deleting one | | `sfdisk` (the table as it was, saved with `sfdisk --dump` first and written back), then `partx -u` so the kernel sees it | sfdisk(8), partx(8) |
//! | a file system | `wipefs --no-act` | `mkfs.TYPE` (one-way: what was there is gone) | mkfs(8), wipefs(8) |
//!
//! "In use" means mounted, active swap, held by LVM, RAID or dm-crypt (holders in sysfs),
//! named in /etc/fstab or /etc/crypttab, or the disk the system runs from: every change here
//! refuses such a target, and the destructive ones also ask for the device's name typed out.

use crate::engine::{Plan, Step};
use crate::util::run;
use serde_json::Value;

/// A block device from lsblk: a disk or one of its partitions.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dev {
    /// The kernel's name (sda, nvme0n1p2).
    pub name: String,
    /// The device node (/dev/sda).
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// disk, part, loop, rom, lvm, crypt...
    pub kind: String,
    /// The file system or signature on it (ext4, vfat, swap, LVM2_member...), empty for none.
    pub fstype: String,
    /// Its file-system label.
    pub label: String,
    /// Its file-system UUID.
    pub uuid: String,
    /// The partition's own UUID and name, from the partition table.
    pub partuuid: String,
    pub partlabel: String,
    /// Where it is mounted (several for bind mounts and btrfs subvolumes).
    pub mounts: Vec<String>,
    /// The model (disks).
    pub model: String,
    /// Read-only (a write-protected or read-only device).
    pub ro: bool,
    /// The signatures on a disk itself, its partition table's among them (disks only, see [`signatures`]).
    pub holds: Vec<String>,
    /// Why the disk couldn't be looked at for that, when it couldn't.
    pub unread: Option<String>,
    /// The partitions (disks) or what is stacked on it (LVM, crypt).
    pub children: Vec<Dev>,
}

/// lsblk's JSON (`--json --bytes -o NAME,PATH,SIZE,TYPE,FSTYPE,LABEL,UUID,PARTUUID,PARTLABEL,MOUNTPOINTS,MODEL,RO`).
pub fn parse_lsblk(json: &str) -> Vec<Dev> {
    fn dev(v: &Value) -> Dev {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(crate::util::sanitize).unwrap_or_default();
        // sizes come as numbers with --bytes (older lsblk: as strings)
        let size = v.get("size").and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0);
        let mounts = v
            .get("mountpoints")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(crate::util::sanitize).collect())
            .or_else(|| v.get("mountpoint").and_then(Value::as_str).map(|m| vec![crate::util::sanitize(m)]))
            .unwrap_or_default();
        Dev {
            name: s("name"),
            path: s("path"),
            size,
            kind: s("type"),
            fstype: s("fstype"),
            label: s("label"),
            uuid: s("uuid"),
            partuuid: s("partuuid"),
            partlabel: s("partlabel"),
            mounts,
            model: s("model"),
            ro: v.get("ro").and_then(Value::as_bool).unwrap_or(false),
            holds: Vec::new(),
            unread: None,
            children: v.get("children").and_then(Value::as_array).map(|c| c.iter().map(dev).collect()).unwrap_or_default(),
        }
    }
    let v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    v.get("blockdevices").and_then(Value::as_array).map(|a| a.iter().map(dev).collect()).unwrap_or_default()
}

/// One partition in a partition table, in sectors.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Part {
    /// Its device node.
    pub node: String,
    pub start: u64,
    pub size: u64,
    /// The partition type (a GUID on GPT, a hex code on MBR).
    pub ptype: String,
}

/// A disk's partition table from `sfdisk --json`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    /// gpt or dos.
    pub label: String,
    /// Bytes per sector.
    pub sector: u64,
    /// The first and last sectors partitions may use.
    pub first: u64,
    pub last: u64,
    pub parts: Vec<Part>,
}

/// `sfdisk --json DISK`. MBR tables give no firstlba and lastlba: the usual 2048 and the disk's
/// last sector (`disk_sectors` - 1) stand in.
pub fn parse_table(json: &str, disk_sectors: u64) -> Option<Table> {
    let v: Value = serde_json::from_str(json).ok()?;
    let t = v.get("partitiontable")?;
    let n = |k: &str| t.get(k).and_then(Value::as_u64);
    let parts = t
        .get("partitions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| Part {
                    node: p.get("node").and_then(Value::as_str).unwrap_or("").to_string(),
                    start: p.get("start").and_then(Value::as_u64).unwrap_or(0),
                    size: p.get("size").and_then(Value::as_u64).unwrap_or(0),
                    ptype: p.get("type").and_then(Value::as_str).unwrap_or("").to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Table { label: t.get("label").and_then(Value::as_str).unwrap_or("").to_string(), sector: n("sectorsize").unwrap_or(512), first: n("firstlba").unwrap_or(2048), last: n("lastlba").unwrap_or(disk_sectors.saturating_sub(1)), parts })
}

/// The unallocated stretches of a table worth a partition (1 MiB or more): (start, size) in
/// sectors, in disk order.
pub fn free_space(t: &Table) -> Vec<(u64, u64)> {
    let min = (1 << 20) / t.sector.max(1);
    let mut parts = t.parts.clone();
    parts.sort_by_key(|p| p.start);
    let mut out = Vec::new();
    let mut at = t.first;
    for p in &parts {
        if p.start > at && p.start - at >= min {
            out.push((at, p.start - at));
        }
        at = at.max(p.start + p.size);
    }
    if t.last + 1 > at && t.last + 1 - at >= min {
        out.push((at, t.last + 1 - at));
    }
    out
}

/// Whether a word of fstab, crypttab or /proc/swaps names `d`: a tag (fstab(5): UUID=, LABEL=,
/// PARTUUID=, PARTLABEL=, the value quoted or not, a space in it written \040), its node, or another
/// name for the node (a link such as /dev/disk/by-uuid/..., which Ubuntu's server installer writes;
/// /dev/dm-1 for a volume).
fn names(d: &Dev, word: &str) -> bool {
    let w = crate::sys::storage::unescape(&word.replace('"', ""));
    let tag = |t: &str, v: &str| !v.is_empty() && w.strip_prefix(t).is_some_and(|x| x == v);
    let same_node = || w.starts_with("/dev/") && std::fs::canonicalize(&w).is_ok_and(|p| std::fs::canonicalize(&d.path).is_ok_and(|q| p == q));
    w == d.path || tag("UUID=", &d.uuid) || tag("LABEL=", &d.label) || tag("PARTUUID=", &d.partuuid) || tag("PARTLABEL=", &d.partlabel) || same_node()
}

/// Everything that makes a device "in use", for a refusal: its own mounts and swap, what holds
/// it (LVM, RAID, dm-crypt), and fstab or crypttab entries naming it (see [`names`]).
pub fn in_use(d: &Dev, fstab: &str, crypttab: &str, swaps: &str, holders: &[String]) -> Vec<String> {
    let mut why = Vec::new();
    if !d.mounts.is_empty() {
        why.push(format!("mounted at {}", d.mounts.join(", ")));
    }
    if swaps.lines().skip(1).any(|l| l.split_whitespace().next().is_some_and(|w| names(d, w))) {
        why.push("in use as swap".into());
    }
    if !holders.is_empty() {
        why.push(format!("held by {}", holders.join(", ")));
    }
    for (file, text) in [("/etc/fstab", fstab), ("/etc/crypttab", crypttab)] {
        if text.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| l.split_whitespace().any(|w| names(d, w))) {
            why.push(format!("named in {file}"));
        }
    }
    why
}

/// What holds a block device (sysfs holders), by the name people know: device-mapper's own name
/// (vgdemo-home, luks-…) for dm-N, the kernel's name for the rest (md0).
pub fn holders_of(dev: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(format!("/sys/class/block/{dev}/holders"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| {
            let k = e.file_name().to_string_lossy().into_owned();
            let dm = std::fs::read_to_string(format!("/sys/class/block/{k}/dm/name")).unwrap_or_default();
            if dm.trim().is_empty() { k } else { dm.trim().to_string() }
        })
        .collect();
    v.sort();
    v
}

/// The devices under `d` (itself included) that are in use, with why.
pub fn busy_tree(d: &Dev, fstab: &str, crypttab: &str, swaps: &str, root_disk: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    if d.name == root_disk {
        out.push((d.path.clone(), vec!["the system runs from this disk".into()]));
    }
    fn walk(d: &Dev, fstab: &str, crypttab: &str, swaps: &str, out: &mut Vec<(String, Vec<String>)>) {
        let holders = holders_of(&d.name);
        let why = in_use(d, fstab, crypttab, swaps, &holders);
        if !why.is_empty() {
            out.push((d.path.clone(), why));
        }
        for c in &d.children {
            walk(c, fstab, crypttab, swaps, out);
        }
    }
    walk(d, fstab, crypttab, swaps, &mut out);
    out
}

/// The disk the root file system is on (its kernel name), found by walking up from the device
/// mounted at /.
pub fn root_disk(devs: &[Dev]) -> String {
    fn find(d: &Dev, top: &str) -> Option<String> {
        if d.mounts.iter().any(|m| m == "/") {
            return Some(top.to_string());
        }
        d.children.iter().find_map(|c| find(c, top))
    }
    devs.iter().find_map(|d| find(d, &d.name)).unwrap_or_default()
}

/// The disks, with their partitions and file systems (loop devices only when they back a file).
pub fn read() -> Vec<Dev> {
    let o = run(&["lsblk", "--json", "--bytes", "-o", "NAME,PATH,SIZE,TYPE,FSTYPE,LABEL,UUID,PARTUUID,PARTLABEL,MOUNTPOINTS,MODEL,RO"]);
    // zram is compressed memory, not a disk to partition (Volumes and swap shows it)
    let mut devs: Vec<Dev> = parse_lsblk(&o.out).into_iter().filter(|d| (d.kind == "disk" || d.kind == "loop") && d.size > 0 && !d.name.starts_with("zram")).collect();
    // lsblk names swap's place "[SWAP]": not a mount point (in use as swap says it)
    fn no_swap_mark(d: &mut Dev) {
        d.mounts.retain(|m| m != "[SWAP]");
        d.children.iter_mut().for_each(no_swap_mark);
    }
    devs.iter_mut().for_each(no_swap_mark);
    // lsblk reads file systems from udev's database, which lags a fresh mkfs (and is empty
    // without udevd): ask blkid for what it shows none on, at every depth (a logical volume on a
    // partition is a disk's grandchild; Ubuntu 24.04's udev in a slow VM left one "holding no
    // file system" right after mkfs.btrfs)
    fn probe(d: &mut Dev) {
        if d.fstype.is_empty() && d.children.is_empty() && safe_dev(&d.path) {
            let o = run(&["blkid", "-p", "-o", "export", &d.path]);
            let get = |k: &str| o.out.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).map(crate::util::sanitize).unwrap_or_default();
            d.fstype = get("TYPE");
            d.label = get("LABEL");
            d.uuid = get("UUID");
        }
        d.children.iter_mut().for_each(probe);
    }
    devs.iter_mut().for_each(probe);
    for d in devs.iter_mut().filter(|d| safe_dev(&d.path)) {
        match signatures(&run(&["wipefs", "-p", &d.path])) {
            Ok(v) => d.holds = v,
            Err(e) => d.unread = Some(e),
        }
    }
    devs
}

/// The partition tables blkid knows, as `wipefs` names them. Not minix: that is a file system's name too.
const TABLES: [&str; 12] = ["gpt", "PMBR", "dos", "mac", "bsd", "sun", "sgi", "atari", "aix", "solaris_x86", "ultrix", "unixware"];

/// The signatures on a device from `wipefs -p` (it only lists them, wipefs(8)), each once. blkid -p
/// names one, and none at all where it finds two (an old file system under a newer one); wipefs lists
/// them all. Lines are `OFFSET,UUID,LABEL,TYPE`, and a label can hold a comma, so the type is what comes
/// after the last.
fn signatures(o: &crate::util::Output) -> Result<Vec<String>, String> {
    if !o.ok() {
        return Err(o.reason());
    }
    let mut v: Vec<String> = Vec::new();
    for t in o.out.lines().filter(|l| l.starts_with("0x")).filter_map(|l| l.rsplit(',').next()).map(|t| crate::util::sanitize(t.trim())) {
        if !t.is_empty() && !v.contains(&t) {
            v.push(t);
        }
    }
    Ok(v)
}

/// A disk's partition table, if it has one.
pub fn table(d: &Dev) -> Option<Table> {
    parse_table(&run(&["sfdisk", "--json", &d.path]).out, d.size / 512)
}

/// A path the panel passes to sh: /dev/ and safe characters only.
fn safe_dev(p: &str) -> bool {
    p.starts_with("/dev/") && p.len() < 64 && p[5..].chars().all(|c| c.is_ascii_alphanumeric() || "-_/.".contains(c)) && !p.contains("..")
}

/// Where the table is saved before a change, for the rollback.
fn dump_path(d: &Dev) -> String {
    format!("/var/lib/ctrlpanel/partition-tables/{}-{}.sfdisk", d.name.replace('/', "_"), crate::util::now_epoch())
}

/// The steps that save `d`'s table, change it with the shell command `change`, and have the
/// kernel read it again (`partx -u`: sfdisk alone doesn't always tell it); the undo writes the
/// saved table back. A disk without a table has nothing to save: its undo wipes the new one.
fn table_change(p: &mut Plan, d: &Dev, had_table: bool, change: &str) {
    let dump = dump_path(d);
    let dev = &d.path;
    if had_table {
        // saved at apply time, so the undo puts back the table as it was then
        p.steps.push(Step::Run { argv: vec!["sh".into(), "-c".into(), format!("mkdir -p /var/lib/ctrlpanel/partition-tables && sfdisk --dump '{dev}' > '{dump}'")], undo: Some(vec!["rm".into(), "-f".into(), dump.clone()]) });
    }
    // partx -u is best effort: sfdisk already told the kernel when nothing on the disk is in
    // use, and partx refuses a table with no partitions at all ("range <1:0>")
    let change = format!("{change} && {{ partx -u '{dev}' 2>/dev/null || true; }}");
    let undo = if had_table { format!("sfdisk -q --no-reread '{dev}' < '{dump}' && {{ partx -u '{dev}' 2>/dev/null || true; }}") } else { format!("wipefs -q -a '{dev}' && {{ partx -u '{dev}' 2>/dev/null || true; }}") };
    p.steps.push(Step::Run { argv: vec!["sh".into(), "-c".into(), change], undo: Some(vec!["sh".into(), "-c".into(), undo]) });
}

/// The plan for a new, empty partition table (gpt or dos) on a disk with nothing on it. A file system,
/// LUKS or a volume straight on the disk is refused, with a table beside it or without: the new table is
/// written over its start (17 KiB for gpt), and no rollback brings that back.
pub fn new_table_plan(d: &Dev, label: &str, busy: &[(String, Vec<String>)], has_table: bool) -> Result<Plan, String> {
    refuse_busy(busy)?;
    if !["gpt", "dos"].contains(&label) || !safe_dev(&d.path) {
        return Err("a gpt or dos (MBR) table, on a /dev device".into());
    }
    if d.ro {
        return Err(format!("{} is read-only", d.path));
    }
    if let Some(e) = &d.unread {
        return Err(format!("can't tell what {} holds ({e}): no table is written over it", d.path));
    }
    // a table sfdisk reads can be written back; one it doesn't (an Apple partition map) can't. lsblk's
    // name counts as well: udev's database knows what blkid found when the disk appeared
    let mut holds: Vec<String> = d.holds.iter().filter(|h| !has_table || !TABLES.contains(&h.as_str())).cloned().collect();
    if !d.fstype.is_empty() && !holds.contains(&d.fstype) {
        holds.push(d.fstype.clone());
    }
    if !holds.is_empty() {
        let label = if d.label.is_empty() { String::new() } else { format!(" labelled {}", d.label) };
        return Err(format!("{} holds {}{label}, on the whole disk: a partition table would destroy it, and a rollback couldn't bring it back. If it is meant to go, clear it first: wipefs -a {}", d.path, holds.join(" and "), d.path));
    }
    let mut p = Plan::new(format!("New {label} partition table on {}", d.path), "storage");
    if !has_table {
        // looked at again when it runs: something may have been put on the disk since it was read
        p.steps.push(Step::check(&["sh", "-c", "n=$(wipefs -p \"$1\") && [ -z \"$n\" ] || { echo \"$1 isn't empty any more: look at it again\" >&2; exit 1; }", "sh", &d.path]));
    }
    table_change(&mut p, d, has_table, &format!("printf '%s\\n' 'label: {label}' | sfdisk -q '{}'", d.path));
    p.notes.push(if has_table { "every partition on it is dropped from the table (a rollback writes the old table back; their data stays until something writes over it)".into() } else { "no partition table, file system, LUKS, LVM, RAID or swap was found on it: a rollback wipes the new table again (data without any signature, a raw database volume say, would be lost where the table is written)".to_string() });
    if label == "dos" && d.size > 2 << 40 {
        p.notes.push("a dos (MBR) table can't use more than 2 TiB: gpt suits this disk".into());
    }
    Ok(p)
}

/// The plan for a new partition of `size` bytes (0: all the free space it starts in) at the
/// start of free area `at` (sectors), of kind linux, swap or efi.
pub fn new_part_plan(d: &Dev, t: &Table, at: u64, size: u64, kind: &str, busy_self: &[(String, Vec<String>)]) -> Result<Plan, String> {
    // the disk itself may hold mounted partitions: a new one in free space doesn't touch them,
    // but the disk the system runs from is refused, to keep its table out of reach
    if let Some((p, why)) = busy_self.iter().find(|(_, w)| w.iter().any(|x| x.starts_with("the system runs from"))) {
        return Err(format!("{p}: {}", why.join("; ")));
    }
    if !safe_dev(&d.path) {
        return Err("unexpected device path".into());
    }
    // MBR has four primary slots, and the panel makes no extended partitions
    if t.label == "dos" && t.parts.len() >= 4 {
        return Err(format!("{}'s dos (MBR) table holds four partitions already: a gpt table holds 128", d.path));
    }
    let (start, len) = free_space(t).into_iter().find(|(s, _)| *s == at).ok_or("that free space is gone: look again")?;
    let sectors = if size == 0 { len } else { size.div_ceil(t.sector) };
    if sectors > len {
        return Err(format!("{} free there: make it smaller", crate::util::fmt_bytes(len * t.sector)));
    }
    let ty = match kind {
        "swap" => "S",
        "efi" => "U",
        _ => "L",
    };
    let mut p = Plan::new(format!("New {} partition on {} ({})", kind, d.path, crate::util::fmt_bytes(sectors * t.sector)), "storage");
    table_change(&mut p, d, true, &format!("printf '%s\\n' 'start={start}, size={sectors}, type={ty}' | sfdisk -q --append '{}'", d.path));
    p.notes.push("only the table changes: format it next (f, or ctrlpanel disk format) to put a file system on it".into());
    Ok(p)
}

/// The plan that deletes partition `part` (its number on the disk) when nothing uses it.
pub fn delete_part_plan(d: &Dev, part: &Dev, number: u32, busy: &[(String, Vec<String>)]) -> Result<Plan, String> {
    refuse_busy(busy)?;
    if !safe_dev(&d.path) {
        return Err("unexpected device path".into());
    }
    let mut p = Plan::new(format!("Delete partition {} ({})", part.path, crate::util::fmt_bytes(part.size)), "storage");
    // sfdisk --delete takes the device, then the partition numbers
    table_change(&mut p, d, true, &format!("sfdisk -q --delete '{}' {number}", d.path));
    p.notes.push("its data stays on the disk until something writes over it: a rollback writes the old table back and it is there again".into());
    if !part.fstype.is_empty() {
        p.notes.push(format!("it holds a {} file system{}", part.fstype, if part.label.is_empty() { String::new() } else { format!(" labelled {}", part.label) }));
    }
    Ok(p)
}

/// The file systems the panel can make, when their mkfs is installed.
pub const FILESYSTEMS: [&str; 5] = ["ext4", "xfs", "btrfs", "vfat", "swap"];

/// Whether the running kernel can mount `fs`: built in or loaded (/proc/filesystems), or a
/// module of that name in its modules.dep or modules.builtin. RHEL 9 and its rebuilds leave
/// btrfs out (# CONFIG_BTRFS_FS is not set) while EPEL still ships mkfs.btrfs. True when it can't
/// be told (no /lib/modules for this kernel, as in a container).
pub fn kernel_mounts(fs: &str) -> bool {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let dir = format!("/lib/modules/{}", rel.trim());
    kernel_mounts_with(fs, &std::fs::read_to_string("/proc/filesystems").unwrap_or_default(), std::fs::read_to_string(format!("{dir}/modules.dep")).ok().as_deref(), std::fs::read_to_string(format!("{dir}/modules.builtin")).ok().as_deref())
}

fn kernel_mounts_with(fs: &str, filesystems: &str, dep: Option<&str>, builtin: Option<&str>) -> bool {
    if fs == "swap" || filesystems.lines().any(|l| l.split_whitespace().last() == Some(fs)) {
        return true;
    }
    let Some(dep) = dep else { return true };
    // "kernel/fs/btrfs/btrfs.ko.xz: kernel/lib/raid6/raid6_pq.ko.xz ..." and "kernel/fs/vfat/vfat.ko"
    let named = |l: &str| l.split(':').next().and_then(|m| m.rsplit('/').next()).and_then(|f| f.split(".ko").next()) == Some(fs);
    dep.lines().any(named) || builtin.is_some_and(|b| b.lines().any(named))
}

/// The plan that makes file system `fs` on `part` (labelled `label`): one-way.
pub fn format_plan(part: &Dev, fs: &str, label: &str, busy: &[(String, Vec<String>)]) -> Result<Plan, String> {
    refuse_busy(busy)?;
    if !safe_dev(&part.path) {
        return Err("unexpected device path".into());
    }
    if !label.is_empty() && !label.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err("Label: letters, digits, - _ and .".into());
    }
    let mut argv: Vec<String> = match fs {
        "ext4" => vec!["mkfs.ext4".into(), "-q".into(), "-F".into()],
        "xfs" => vec!["mkfs.xfs".into(), "-q".into(), "-f".into()],
        "btrfs" => vec!["mkfs.btrfs".into(), "-q".into(), "-f".into()],
        "vfat" => vec!["mkfs.vfat".into()],
        "swap" => vec!["mkswap".into()],
        _ => return Err(format!("one of {}", FILESYSTEMS.join(", "))),
    };
    if !crate::util::which(&argv[0]) {
        return Err(format!("{} isn't installed", argv[0]));
    }
    if !kernel_mounts(fs) {
        return Err(format!("this kernel can't mount {fs}: it isn't built in and has no module for it (RHEL 9 and its rebuilds leave btrfs out), so a file system made now couldn't be used here"));
    }
    if !label.is_empty() {
        argv.push(if fs == "vfat" { "-n".into() } else { "-L".into() });
        argv.push(label.into());
    }
    argv.push(part.path.clone());
    // old signatures first: mkfs.btrfs and mkfs.vfat leave another file system's superblock where
    // they don't write (xfs at offset 0 under a new btrfs), and blkid, lsblk and mount then find
    // two and name neither
    let mut p = Plan::new(format!("Make {fs} on {}", part.path), "storage").step(Step::Run { argv: vec!["wipefs".into(), "-q".into(), "-a".into(), part.path.clone()], undo: None }).step(Step::Run { argv, undo: None });
    p.notes.push(if part.fstype.is_empty() { "one-way: it looks empty now (no signature found)".to_string() } else { format!("one-way: the {} file system on it, and everything in it, is gone", part.fstype) });
    p.notes.push("then mount it (m, or ctrlpanel disk mount) to use it".into());
    Ok(p)
}

/// Everything the Disks view and `ctrlpanel disk` act on: the disks, their partition tables,
/// and what on each is in use (with why).
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Whether sfdisk is here: without it no table can be read or changed.
    pub sfdisk: bool,
    pub devs: Vec<Dev>,
    pub tables: Vec<Option<Table>>,
    pub busy: Vec<Vec<(String, Vec<String>)>>,
}

/// Read the disks, their tables, and what is in use (fstab, crypttab, swap, holders, the disk
/// the system runs from).
pub fn snapshot() -> Snapshot {
    let mut devs = read();
    // the system's disk first, network and loop devices last, the rest in name order
    let root = root_disk(&devs);
    devs.sort_by(|a, b| {
        let rank = |d: &Dev| (d.name != root, d.name.starts_with("nbd") || d.name.starts_with("loop"));
        rank(a).cmp(&rank(b)).then_with(|| crate::ui::natural(&a.name, &b.name))
    });
    let fstab = crate::util::read("/etc/fstab");
    let crypttab = crate::util::read("/etc/crypttab");
    let swaps = crate::util::read("/proc/swaps");
    let tables = devs.iter().map(table).collect();
    let busy = devs.iter().map(|d| busy_tree(d, &fstab, &crypttab, &swaps, &root)).collect();
    Snapshot { sfdisk: crate::util::which("sfdisk"), devs, tables, busy }
}

/// What to say when sfdisk is missing.
pub const NO_SFDISK: &str = "sfdisk isn't installed, so partition tables can't be read or changed (Debian and Ubuntu: the fdisk package; Packages › Recommended installs it)";

/// A partition's number: the digits its node ends with (sda12, nvme0n1p3, loop0p1).
pub fn part_number(node: &str) -> u32 {
    let digits: String = node.chars().rev().take_while(char::is_ascii_digit).collect();
    digits.chars().rev().collect::<String>().parse().unwrap_or(0)
}

impl Snapshot {
    /// The disk named `name` (/dev/vdb or vdb).
    pub fn disk(&self, name: &str) -> Option<usize> {
        self.devs.iter().position(|d| d.path == name || d.name == name)
    }

    /// The partition named `name`: its disk, its place among the disk's children, its number.
    pub fn part(&self, name: &str) -> Option<(usize, usize, u32)> {
        self.devs.iter().enumerate().find_map(|(di, d)| d.children.iter().position(|c| c.path == name || c.name == name).map(|ci| (di, ci, part_number(&d.children[ci].path))))
    }

    /// Any block device under a disk (a partition, a logical volume, an opened LUKS device, at any
    /// depth) by its path, kernel name, or a link to it (/dev/VG/LV for /dev/mapper/VG-LV): the
    /// disk it is under, and the device.
    pub fn find(&self, name: &str) -> Option<(usize, &Dev)> {
        let real = std::fs::canonicalize(name).ok();
        let same = |d: &Dev| d.path == name || d.name == name || (real.is_some() && std::fs::canonicalize(&d.path).ok() == real);
        fn walk<'a>(d: &'a Dev, same: &dyn Fn(&Dev) -> bool) -> Option<&'a Dev> {
            d.children.iter().find_map(|c| if same(c) { Some(c) } else { walk(c, same) })
        }
        self.devs.iter().enumerate().find_map(|(di, d)| walk(d, &same).map(|c| (di, c)))
    }

    /// What makes this one device in use (its own entry of its disk's list).
    pub fn busy_of(&self, di: usize, path: &str) -> Vec<(String, Vec<String>)> {
        self.busy[di].iter().filter(|(x, _)| x == path).cloned().collect()
    }
}

/// Mount points that are part of the running system: unmounting them here is refused.
pub const SYSTEM_MOUNTS: [&str; 6] = ["/", "/boot", "/boot/efi", "/usr", "/var", "/home"];

/// The plan that mounts partition `p` at `target` with `opts`: for this boot only, or at boot too
/// (an /etc/fstab line by UUID, through the fstab code).
pub fn mount_plan(ctx: &crate::security::Ctx, p: &Dev, target: &str, opts: &str, boot: bool) -> Result<Plan, String> {
    if p.fstype.is_empty() || p.fstype == "swap" {
        return Err(format!("{} holds no file system to mount: format it first", p.path));
    }
    if !target.starts_with('/') || target.contains(char::is_whitespace) || target.contains("..") {
        return Err("Mount point: an absolute path without spaces".into());
    }
    let spec = if p.uuid.is_empty() { p.path.clone() } else { format!("UUID={}", p.uuid) };
    if boot {
        return crate::sys::manage::fstab_add(ctx, &spec, target, &p.fstype, opts, true);
    }
    // nofail means something only in fstab
    let opts = if opts.is_empty() { "defaults".to_string() } else { opts.replace("nofail", "").replace(",,", ",").trim_matches(',').to_string() };
    let opts = if opts.is_empty() { "defaults".to_string() } else { opts };
    let mut plan = Plan::new(format!("Mount {} at {target}", p.path), "storage");
    if !std::path::Path::new(target).exists() {
        plan.steps.push(Step::Mkdir { path: target.to_string(), mode: 0o755 });
    }
    plan.steps.push(Step::run_undo(&["mount", "-o", &opts, &p.path, target], &["umount", target]));
    plan.notes.push("for this boot only: it isn't added to /etc/fstab".into());
    Ok(plan)
}

/// The plan that unmounts partition `p` (where it is mounted first), undone by mounting it again;
/// the running system's own mount points are refused.
pub fn umount_plan(p: &Dev) -> Result<Plan, String> {
    umount_plan_from(p, &crate::util::read("/proc/self/mountinfo"))
}

/// [`umount_plan`] with the mounts of /proc/self/mountinfo.
fn umount_plan_from(p: &Dev, mountinfo: &str) -> Result<Plan, String> {
    let Some(m) = p.mounts.first() else { return Err(format!("{} isn't mounted", p.path)) };
    if SYSTEM_MOUNTS.contains(&m.as_str()) {
        return Err(format!("{m} is part of the running system: unmounting it here is refused"));
    }
    // mount DEVICE DIR doesn't read /etc/fstab (mount(8)): the options go back as they are now
    let options = options_now(mountinfo, m);
    let back: Vec<&str> = match &options {
        Some(o) => vec!["mount", "-o", o, &p.path, m],
        None => vec!["mount", &p.path, m],
    };
    Ok(Plan::new(format!("Unmount {m}"), "storage").step(Step::run_undo(&["umount", m], &back)).note("programs with files open there make it fail (lsof shows them)"))
}

/// The options of the file system on top at `target`, to mount it with again: the mount's own (nosuid,
/// ro...), then the file system's (subvol=, errors=...), from /proc/self/mountinfo
/// (proc_pid_mountinfo(5)). Left out are what the mount's own say already, the subvolume's number (it
/// has its path), and what the kernel says of a FUSE mount that its program (ntfs-3g) doesn't take.
fn options_now(mountinfo: &str, target: &str) -> Option<String> {
    let (own, fs) = mountinfo.lines().rev().find_map(|l| {
        let (left, right) = l.split_once(" - ")?;
        let l: Vec<&str> = left.split_whitespace().collect();
        (crate::sys::storage::unescape(l.get(4)?) == target).then(|| (l.get(5).copied().unwrap_or(""), right.split_whitespace().nth(2).unwrap_or("")))
    })?;
    // read-only as a whole (after an error, say) though the mount itself isn't
    let ro = fs.split(',').any(|o| o == "ro");
    let mut v: Vec<&str> = own.split(',').filter(|o| !o.is_empty()).map(|o| if ro && o == "rw" { "ro" } else { o }).collect();
    for o in fs.split(',').filter(|o| !o.is_empty()) {
        let name = o.split('=').next().unwrap_or(o);
        if !matches!(name, "rw" | "ro" | "subvolid" | "fd" | "rootmode" | "user_id" | "group_id" | "blksize") && !v.contains(&o) {
            v.push(o);
        }
    }
    Some(crate::sys::storage::unescape(&v.join(",")))
}

/// Err with the reasons when anything in `busy` is in use.
fn refuse_busy(busy: &[(String, Vec<String>)]) -> Result<(), String> {
    match busy.first() {
        Some((p, why)) => Err(format!("{p} is in use: {}", why.join("; "))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn file_systems_this_kernel_mounts() {
        let fsl = "nodev\tsysfs\nnodev\ttmpfs\n\text4\n\txfs\n";
        // AlmaLinux 9: no btrfs anywhere
        let el9 = "kernel/fs/xfs/xfs.ko.xz: kernel/fs/xfs/foo.ko.xz\nkernel/fs/fat/vfat.ko.xz: kernel/fs/fat/fat.ko.xz\n";
        assert!(!kernel_mounts_with("btrfs", fsl, Some(el9), Some("kernel/fs/ext4/ext4.ko\n")));
        assert!(kernel_mounts_with("vfat", fsl, Some(el9), None));
        assert!(kernel_mounts_with("ext4", fsl, Some(el9), None));
        assert!(kernel_mounts_with("swap", "", Some(""), None));
        // Debian: btrfs a module, not loaded yet
        assert!(kernel_mounts_with("btrfs", fsl, Some("kernel/fs/btrfs/btrfs.ko: kernel/lib/raid6/raid6_pq.ko\n"), None));
        // built in
        assert!(kernel_mounts_with("btrfs", fsl, Some(""), Some("kernel/fs/btrfs/btrfs.ko\n")));
        // no modules directory (a container): can't tell, so not refused
        assert!(kernel_mounts_with("btrfs", fsl, None, None));
    }

    use super::*;

    /// lsblk's and sfdisk's JSON (util-linux 2.39), free space and in-use checks.
    #[test]
    fn parses_and_finds_free_space() {
        let l = r#"{"blockdevices":[{"name":"loop0","path":"/dev/loop0","size":1073741824,"type":"loop","fstype":null,"label":null,"uuid":null,"mountpoints":[null],"model":null,"ro":false,
            "children":[{"name":"loop0p1","path":"/dev/loop0p1","size":209715200,"type":"part","fstype":"ext4","label":"data","uuid":"1234-5678","mountpoints":["/srv"],"model":null,"ro":false}]}]}"#;
        let d = parse_lsblk(l);
        assert_eq!((d[0].size, d[0].children[0].mounts.as_slice(), d[0].children[0].label.as_str()), (1_073_741_824, &["/srv".to_string()][..], "data"));
        assert_eq!(root_disk(&d), "");
        let t = parse_table(r#"{"partitiontable":{"label":"gpt","device":"/dev/loop0","unit":"sectors","firstlba":2048,"lastlba":2097118,"sectorsize":512,"partitions":[{"node":"/dev/loop0p1","start":2048,"size":409600,"type":"0FC63DAF"}]}}"#, 2_097_152).unwrap();
        assert_eq!(free_space(&t), [(411_648, 2_097_119 - 411_648)]);
        let empty = Table { label: "gpt".into(), sector: 512, first: 2048, last: 2_097_118, parts: vec![] };
        assert_eq!(free_space(&empty), [(2048, 2_095_071)]);
        // in use: mounted, in fstab by UUID, held
        let p = &d[0].children[0];
        assert!(in_use(p, "", "", "", &[]).iter().any(|w| w.contains("/srv")));
        let free = Dev { mounts: vec![], ..p.clone() };
        assert!(in_use(&free, "UUID=1234-5678 /data ext4 defaults 0 2\n", "", "", &[]).iter().any(|w| w.contains("fstab")));
        assert!(in_use(&free, "# UUID=1234-5678 /data ext4\n", "", "", &[]).is_empty());
        assert!(!in_use(&free, "", "", "", &["dm-0".into()]).is_empty());
        // by the partition's own UUID or name, a quoted tag, and a link to the node (/dev/./null
        // stands in for /dev/disk/by-uuid/...)
        let named = Dev { path: "/dev/null".into(), partuuid: "3c1f-02".into(), partlabel: "backup".into(), ..free.clone() };
        for spec in ["PARTUUID=3c1f-02", "PARTLABEL=\"backup\"", "UUID=\"1234-5678\"", "/dev/./null"] {
            assert_eq!(in_use(&named, &format!("{spec} /data ext4 noauto 0 2\n"), "", "", &[]), ["named in /etc/fstab"], "{spec}");
        }
        assert!(in_use(&named, "PARTUUID=3c1f-01 /data ext4 noauto 0 2\n/dev/zero /x ext4 noauto 0 0\n", "", "", &[]).is_empty());
        assert_eq!(in_use(&named, "", "", "Filename Type Size Used Priority\n/dev/./null partition 1 0 -2\n", &[]), ["in use as swap"]);
    }

    /// fstab writes a space in a name as \040. A disk whose name has one ("Basic data partition" is
    /// what Windows calls every partition) was offered for formatting though fstab names it.
    #[test]
    fn names_with_spaces_in_fstab() {
        let d = Dev { path: "/dev/sdy1".into(), label: "My Disk".into(), partlabel: "Basic data partition".into(), ..Default::default() };
        for spec in ["LABEL=My\\040Disk", "LABEL=\"My\\040Disk\"", "PARTLABEL=Basic\\040data\\040partition"] {
            assert_eq!(in_use(&d, &format!("{spec} /backup ext4 noauto 0 0\n"), "", "", &[]), ["named in /etc/fstab"], "{spec}");
        }
        assert!(in_use(&d, "LABEL=My\\040Disks /backup ext4 noauto 0 0\nLABEL=My /b ext4 noauto 0 0\n", "", "", &[]).is_empty());
    }

    /// A disk with a file system, LUKS or LVM straight on it has no partition table, and was called
    /// blank: the new table went over it, and the rollback offered for it (wipefs -a) wiped the rest.
    #[test]
    fn a_disk_that_holds_something_gets_no_new_table() {
        let disk = |fstype: &str| Dev { name: "sdy".into(), path: "/dev/sdy".into(), size: 4 << 40, kind: "disk".into(), fstype: fstype.into(), ..Default::default() };
        for what in ["ext4", "crypto_LUKS", "LVM2_member", "linux_raid_member", "swap", "zfs_member"] {
            // a table as well (a disk image written to a stick, an array of whole disks): the same
            for has_table in [false, true] {
                let e = new_table_plan(&disk(what), "gpt", &[], has_table).unwrap_err();
                assert!(e.contains(&format!("holds {what}")) && e.contains("wipefs -a /dev/sdy"), "{e}");
            }
        }
        // what lsblk doesn't name: two signatures, of which blkid -p names neither; a table sfdisk can't read
        let said = |out: &str, code: i32| signatures(&crate::util::Output { code, out: out.into(), err: "wipefs: error: /dev/sdy: Permission denied".into() });
        let two = said("# offset,uuid,label,type\n0x438,37ef28a8,a,b\\x20c,ext4\n0x1fe,,,dos\n0xff6,fc73b496,,swap\n0x10,,,swap\n", 0).unwrap();
        assert_eq!(two, ["ext4", "dos", "swap"]);
        let on = |holds: &[&str]| Dev { holds: holds.iter().map(|h| h.to_string()).collect(), ..disk("") };
        assert!(new_table_plan(&on(&["ext4", "swap"]), "gpt", &[], false).unwrap_err().contains("holds ext4 and swap"));
        assert!(new_table_plan(&on(&["mac"]), "gpt", &[], false).unwrap_err().contains("holds mac"));
        assert!(new_table_plan(&on(&["gpt", "PMBR"]), "dos", &[], true).is_ok(), "a table of its own is saved and comes back");
        assert!(new_table_plan(&on(&["dos", "iso9660"]), "gpt", &[], true).unwrap_err().contains("holds iso9660,"));
        assert!(new_table_plan(&on(&["dos", "minix"]), "gpt", &[], true).unwrap_err().contains("holds minix,"));
        // not known: no table either
        let e = new_table_plan(&Dev { unread: said("", 1).err(), ..disk("") }, "gpt", &[], false).unwrap_err();
        assert!(e.contains("can't tell") && e.contains("Permission denied"), "{e}");
        // nothing found: said so, and looked at once more when it runs
        assert_eq!(said("", 0), Ok(vec![]));
        let p = new_table_plan(&disk(""), "gpt", &[], false).unwrap();
        assert!(!p.notes.iter().any(|n| n.contains("blank")), "{:?}", p.notes);
        assert!(matches!(&p.steps[0], Step::Check { argv } if argv[2].contains("wipefs -p") && argv.last().unwrap() == "/dev/sdy"), "{:?}", p.steps);
        assert!(!new_table_plan(&disk(""), "gpt", &[], true).unwrap().notes.iter().any(|n| n.contains("blank")));
    }

    /// Mounted again by a rollback, a disk had lost its options: `mount DEVICE DIR` doesn't read fstab
    /// (mount(8)), so nosuid and noexec were gone, and a btrfs subvolume came back as the whole disk.
    #[test]
    fn unmounted_and_back_with_its_options() {
        let p = Dev { path: "/dev/sdz1".into(), mounts: vec!["/srv/up load".into()], ..Default::default() };
        let undo = |line: &str| {
            let plan = umount_plan_from(&p, &format!("22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n{line}\n")).unwrap();
            let Step::Run { argv, undo: Some(u) } = &plan.steps[0] else { panic!("{:?}", plan.steps) };
            assert_eq!(argv.join("|"), "umount|/srv/up load");
            u.join("|")
        };
        assert_eq!(undo("50 22 0:44 /@upload /srv/up\\040load rw,nosuid,nodev,noexec,relatime shared:9 - btrfs /dev/sdz1 rw,seclabel,space_cache=v2,subvolid=256,subvol=/@upload"), "mount|-o|rw,nosuid,nodev,noexec,relatime,seclabel,space_cache=v2,subvol=/@upload|/dev/sdz1|/srv/up load");
        assert_eq!(undo("50 22 8:17 / /srv/up\\040load ro,relatime - ext4 /dev/sdz1 rw,errors=remount-ro"), "mount|-o|ro,relatime,errors=remount-ro|/dev/sdz1|/srv/up load");
        // made read-only by the file system itself
        assert_eq!(undo("50 22 8:17 / /srv/up\\040load rw,relatime - ext4 /dev/sdz1 ro"), "mount|-o|ro,relatime|/dev/sdz1|/srv/up load");
        // what ntfs-3g's kernel side says isn't what ntfs-3g takes
        assert_eq!(undo("50 22 8:17 / /srv/up\\040load rw,nosuid,relatime - fuseblk /dev/sdz1 rw,user_id=0,group_id=0,allow_other,blksize=4096"), "mount|-o|rw,nosuid,relatime,allow_other|/dev/sdz1|/srv/up load");
    }

    /// The plans: the table saved and written back as the undo; refusals.
    #[test]
    fn plans() {
        let d = Dev { name: "loop0".into(), path: "/dev/loop0".into(), size: 1 << 30, kind: "loop".into(), ..Default::default() };
        let t = Table { label: "gpt".into(), sector: 512, first: 2048, last: 2_097_118, parts: vec![] };
        let p = new_part_plan(&d, &t, 2048, 200 << 20, "linux", &[]).unwrap();
        let Step::Run { argv, undo: Some(u) } = &p.steps[1] else { panic!() };
        assert!(argv[2].contains("start=2048, size=409600, type=L") && argv[2].contains("--append") && argv[2].contains("partx -u"), "{argv:?}");
        assert!(u[2].contains("sfdisk -q --no-reread '/dev/loop0' <"), "{u:?}");
        assert!(new_part_plan(&d, &t, 9999, 0, "linux", &[]).is_err());
        assert!(new_part_plan(&d, &t, 2048, 2 << 30, "linux", &[]).is_err());
        let busy = vec![("/dev/loop0p1".to_string(), vec!["mounted at /srv".to_string()])];
        assert!(new_table_plan(&d, "gpt", &busy, true).unwrap_err().contains("in use"));
        // a fifth partition on a dos table is refused before sfdisk runs
        let p = |n: u64| Part { node: format!("/dev/loop0p{n}"), start: 2048 * n, size: 2048, ptype: "83".into() };
        let dos = Table { label: "dos".into(), sector: 512, first: 2048, last: 2_097_151, parts: (1..=4).map(p).collect() };
        assert!(new_part_plan(&d, &dos, 10240, 0, "linux", &[]).unwrap_err().contains("four partitions"));
        assert_eq!(part_number("/dev/nvme0n1p12"), 12);
        let part = Dev { name: "loop0p1".into(), path: "/dev/loop0p1".into(), fstype: "ext4".into(), ..Default::default() };
        let f = format_plan(&part, "ext4", "data", &[]).unwrap();
        assert!(matches!(&f.steps[0], Step::Run { argv, undo: None } if argv.join(" ") == "wipefs -q -a /dev/loop0p1"));
        assert!(matches!(&f.steps[1], Step::Run { argv, undo: None } if argv.join(" ") == "mkfs.ext4 -q -F -L data /dev/loop0p1"));
        assert!(format_plan(&part, "ext4", "a b", &[]).is_err());
        let del = delete_part_plan(&d, &part, 1, &[]).unwrap();
        assert!(matches!(&del.steps[1], Step::Run { argv, .. } if argv[2].starts_with("sfdisk -q --delete '/dev/loop0' 1 && ")), "{:?}", del.steps);
        assert!(!safe_dev("/dev/sda; rm") && safe_dev("/dev/nvme0n1p2"));
    }
}
