// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Storage: mounts with usage and options, block devices, and a "what uses the space"
//! browser that stays on one filesystem; fstab, volumes, disks, autofs's automounts, software
//! RAID, btrfs, and the backup jobs.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::manage::{self, Entry};
use crate::sys::storage::{self, Device, Mount};
use crate::ui::*;
use crate::util::fmt_bytes;

/// Mounts, block devices (or why lsblk failed) and the fstab entries, loaded together.
type Snapshot = (Vec<Mount>, Result<Vec<Device>, String>, Vec<Entry>);

/// The sub-views, cycled with v.
/// A tab's own state, read on a loader's thread: reading it asks systemctl, the journal or LVM's
/// tools, a round trip each, and on the UI thread every key typed meanwhile waited.
enum Part {
    Vols((Vec<crate::sys::volumes::Vg>, Vec<crate::sys::volumes::Lv>, Vec<crate::sys::volumes::Swap>, Vec<crate::sys::volumes::Pv>)),
    Autofs(crate::sys::autofs::State),
    Raid(crate::sys::mdraid::State),
    Btr(crate::sys::btrfs::State),
    Bak(crate::sys::backups::State),
    Nd(crate::sys::netdisk::State),
    Shares(crate::sys::shares::State),
}

/// The tabs whose state [`Part`] reads.
const PART_TABS: [usize; 7] = [VOLUMES, AUTOMOUNT, RAID, BTRFS, BACKUPS, NETDISKS, SHARES];

const SUBS: [&str; 13] = ["Mounts", "Block devices", "Disk usage", "fstab", "Volumes and swap", "Disks", "Disk health", "Automount", "RAID", "Btrfs", "Backups", "Network disks", "Shares"];
/// LVM and swap.
const VOLUMES: usize = 4;
/// The disk map and partitioning.
const DISKS: usize = 5;
/// SMART: each drive's health, self-tests (see views::diskhealth).
const HEALTH: usize = 6;
/// autofs: mount points and their maps.
const AUTOMOUNT: usize = 7;
/// Software RAID: md arrays and their members.
const RAID: usize = 8;
/// Btrfs: space, devices and their errors, scrub, snapshots.
const BTRFS: usize = 9;
/// Backups: the jobs found, their last success, whether they are due.
const BACKUPS: usize = 10;
/// Network disks: NBD devices and iSCSI targets (see sys::netdisk).
const NETDISKS: usize = 11;
/// Shares: NFS exports and Samba shares served here, other machines' shares mounted here.
const SHARES: usize = 12;

/// The Storage section.
pub struct Storage {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the current sub-view.
    table: TableView,
    /// Loads mounts, devices and fstab in the background.
    loader: Loader<Snapshot>,
    /// The check of whether each mounted share answers (slow when one doesn't: off the screen's
    /// thread), and when it last finished.
    share_check: Loader<Vec<crate::sys::shares::Health>>,
    checked_at: Option<(u64, String)>,
    /// Measures the entries of `dir` in the background.
    scan: Loader<Vec<storage::Scanned>>,
    /// Mounted file systems with usage.
    mounts: Vec<Mount>,
    /// Block devices as a tree, or why they can't be listed.
    devices: Result<Vec<Device>, String>,
    /// The directory the disk usage browser shows.
    dir: String,
    /// Its entries, largest first.
    entries: Vec<storage::Scanned>,
    /// /etc/fstab's entries, with whether each is mounted.
    fstab: Vec<Entry>,
    /// Volume groups, logical volumes and swap areas, read when shown.
    vols: (Vec<crate::sys::volumes::Vg>, Vec<crate::sys::volumes::Lv>, Vec<crate::sys::volumes::Swap>, Vec<crate::sys::volumes::Pv>),
    /// The Disks tab: the map and the partitioning.
    disks: crate::views::disks::Disks,
    /// The Disk health tab: SMART.
    health: crate::views::diskhealth::DiskHealth,
    /// Disk usage: the file or directory a permissions or owner form is for.
    perm: Option<crate::sys::fileperm::Info>,
    /// autofs as configured, read when Automount is shown.
    autofs: crate::sys::autofs::State,
    /// The mount point a share form is for (None: a direct mount).
    af_point: Option<crate::sys::autofs::Point>,
    /// Software RAID, read when RAID is shown.
    raid: crate::sys::mdraid::State,
    /// The array the add-a-disk form is for.
    raid_for: Option<String>,
    /// Btrfs, read when Btrfs is shown.
    btr: crate::sys::btrfs::State,
    /// The btrfs file system (UUID) and the snapshot a form is for.
    btr_for: Option<(String, String)>,
    /// The backup jobs, read when Backups is shown.
    bak: crate::sys::backups::State,
    /// NBD devices and iSCSI targets, read when Network disks is shown.
    nd: crate::sys::netdisk::State,
    /// The portal last discovered and the targets it offers, for the second iSCSI form.
    nd_found: (String, Vec<(String, String)>),
    /// Shares served and mounted, read when Shares is shown.
    shares: crate::sys::shares::State,
    /// RAID and Btrfs are read again every few seconds until then (seconds since 1970): a
    /// change was just made, and what it started may show a moment later.
    watch_until: u64,
    /// Reads the open tab's state ([`Part`]) in the background.
    part: Loader<Part>,
    /// The tabs whose state has arrived once (a bit each): until then the tab says it is reading
    /// rather than show an empty state as if there were nothing.
    loaded: u32,
}

impl Default for Storage {
    /// Start on Mounts, with the disk usage browser at /.
    fn default() -> Self {
        Storage { sub: 0, table: TableView::default(), loader: Loader::default(), share_check: Loader::default(), checked_at: None, scan: Loader::default(), mounts: vec![], devices: Ok(vec![]), dir: "/".into(), entries: vec![], fstab: vec![], vols: Default::default(), disks: Default::default(), health: Default::default(), perm: None, autofs: Default::default(), af_point: None, raid: Default::default(), raid_for: None, btr: Default::default(), btr_for: None, bak: Default::default(), nd: Default::default(), nd_found: Default::default(), shares: Default::default(), watch_until: 0, part: Loader::default(), loaded: 0 }
    }
}

impl Storage {
    /// The volume group a Volumes row belongs to: the group itself, or a volume's or physical
    /// volume's group.
    fn vg_of(&self, key: &str) -> Option<String> {
        if let Some(g) = key.strip_prefix("vg:") {
            return Some(g.to_string());
        }
        if let Some(l) = key.strip_prefix("lv:") {
            return l.split('/').next().map(str::to_string);
        }
        key.strip_prefix("pv:").and_then(|p| self.vols.3.iter().find(|x| x.name == p)).map(|x| x.vg.clone()).filter(|g| !g.is_empty())
    }

    /// Refill the table of the current sub-view.
    fn rebuild(&mut self) {
        let rows = match self.sub {
            AUTOMOUNT => self.automount_rows(),
            RAID => self.raid_rows(),
            BTRFS => self.btrfs_rows(),
            BACKUPS => self.backup_rows(),
            NETDISKS => self.netdisk_rows(),
            SHARES => self.share_rows(),
            VOLUMES => {
                let (vgs, lvs, swaps, pvs) = &self.vols;
                let mut v: Vec<TRow> = Vec::new();
                for p in pvs {
                    v.push(TRow::new(format!("pv:{}", p.name), vec!["physical volume".into(), p.name.clone(), fmt_bytes(p.size), if p.vg.is_empty() { "unused".into() } else { format!("in {}", p.vg) }, String::new()]).color(0, MUTED).color(3, if p.vg.is_empty() { GREEN } else { DIM }));
                }
                for g in vgs {
                    v.push(TRow::new(format!("vg:{}", g.name), vec!["volume group".into(), g.name.clone(), fmt_bytes(g.size), format!("{} free", fmt_bytes(g.free)), String::new()]).color(0, ACCENT).color(3, if g.free > 0 { GREEN } else { DIM }));
                }
                for l in lvs {
                    v.push(TRow::new(format!("lv:{}/{}", l.vg, l.name), vec!["logical volume".into(), format!("{}/{}", l.vg, l.name), fmt_bytes(l.size), if l.open { "in use".into() } else { String::new() }, if l.origin.is_empty() { l.path.clone() } else { format!("snapshot of {}", l.origin) }]).color(0, CYAN));
                }
                for sw in swaps {
                    v.push(TRow::new(format!("swap:{}", sw.path), vec![format!("swap {}", sw.kind), sw.path.clone(), fmt_bytes(sw.size), format!("{} used", fmt_bytes(sw.used)), format!("priority {}", sw.priority)]).color(0, PURPLE));
                }
                if v.is_empty() {
                    v.push(TRow::new("none", vec![String::new(), "no LVM volumes and no swap (n adds a swap file)".into()]).color(1, DIM));
                }
                v
            }
            0 => self
                .mounts
                .iter()
                .map(|m| {
                    let p = if m.size > 0 { 100.0 * m.used as f64 / m.size as f64 } else { 0.0 };
                    // a file system can run out of inodes with space left: shown next to the space
                    let ip = if m.inodes > 0 { 100.0 * (m.inodes - m.inodes_free) as f64 / m.inodes as f64 } else { 0.0 };
                    // a network file system that didn't answer has no numbers: what happened instead
                    let quiet = m.answer.as_ref().filter(|a| **a != crate::sys::storage::Answer::Yes);
                    let use_cell = match quiet {
                        Some(a) if storage::is_network(&m.fstype) => format!("{}  (M reconnects)", a.label()),
                        Some(a) => a.label(),
                        None => format!("{} {p:>3.0}%", bar(p / 100.0, 10)),
                    };
                    TRow::new(m.target.clone(), vec![m.target.clone(), m.source.clone(), m.fstype.clone(), fmt_bytes(m.size), fmt_bytes(m.avail), use_cell, format!("{ip:.0}%"), m.options.clone()])
                        .color(5, if quiet.is_some() { RED } else { pct_color(p) })
                        .color(6, pct_color(ip))
                        .color(7, DIM)
                })
                .collect(),
            1 => match &self.devices {
                Ok(d) => d
                    .iter()
                    .enumerate()
                    .map(|(i, d)| {
                        let name = format!("{}{}", if d.depth > 0 { format!("{}└─", "  ".repeat(d.depth - 1)) } else { String::new() }, d.name);
                        let disk = if d.kind == "disk" { format!("{}{}", if d.rota { "HDD" } else { "SSD" }, if d.tran.is_empty() { String::new() } else { format!(" ({})", d.tran) }) } else { String::new() };
                        TRow::new(i.to_string(), vec![name, fmt_bytes(d.size), d.kind.clone(), d.fstype.clone(), d.mounts.clone(), d.model.clone(), disk]).color(2, if d.kind == "disk" { ACCENT } else { FG })
                    })
                    .collect(),
                Err(e) => vec![TRow::new("err", vec![e.clone()]).color(0, RED)],
            },
            3 => self
                .fstab
                .iter()
                .map(|e| {
                    TRow::new(e.line.to_string(), vec![e.spec.clone(), e.target.clone(), e.fstype.clone(), crate::engine::hide_passwords(&e.options), e.dump.clone(), e.pass.clone(), if e.mounted { "yes".into() } else { "no".into() }])
                        .color(6, if e.mounted { GREEN } else { DIM })
                })
                .collect(),
            _ => {
                let max = self.entries.iter().filter_map(|e| e.1.as_ref().ok().copied()).max().unwrap_or(1).max(1);
                // the mode and owner of each, as ls -l shows them (lstat: a link is a link)
                let users = crate::sys::proc::user_names();
                let groups: std::collections::HashMap<u32, String> = crate::util::read("/etc/group").lines().filter_map(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    Some((f.get(2)?.parse().ok()?, f[0].to_string()))
                }).collect();
                self.entries
                    .iter()
                    .map(|(n, s, d)| {
                        use std::os::unix::fs::MetadataExt;
                        // a network share isn't asked from here, nor a stuck FUSE mount: neither may answer
                        let m = match s {
                            Err(t) if storage::can_hang(t) => Err(std::io::ErrorKind::Other.into()),
                            _ => std::fs::symlink_metadata(format!("{}/{n}", self.dir.trim_end_matches('/'))),
                        };
                        let (mode, owner, odd) = match &m {
                            Ok(m) => {
                                let bits = m.mode() & 0o7777;
                                let kind = if m.file_type().is_symlink() { 'l' } else if m.is_dir() { 'd' } else { '-' };
                                let name = |map: &dyn Fn(u32) -> Option<String>, id: u32| map(id).unwrap_or_else(|| id.to_string());
                                let own = format!("{}:{}", name(&|u| users.get(&u).cloned(), m.uid()), name(&|g| groups.get(&g).cloned(), m.gid()));
                                // world-writable (a directory without the sticky bit), or setuid / setgid
                                let odd = kind != 'l' && ((bits & 0o002 != 0 && !(kind == 'd' && bits & 0o1000 != 0)) || (kind == '-' && bits & 0o6000 != 0));
                                (format!("{kind}{}", crate::sys::fileperm::mode_string(bits)), own, odd)
                            }
                            Err(_) => (String::new(), String::new(), false),
                        };
                        let (size, share) = match s {
                            Ok(b) => (fmt_bytes(*b), bar(*b as f64 / max as f64, 20)),
                            Err(t) => ("-".into(), format!("not counted ({t})")),
                        };
                        TRow::new(n.clone(), vec![format!("{n}{}", if *d { "/" } else { "" }), size, mode, owner, share])
                            .color(0, if *d { ACCENT } else { FG })
                            .color(2, if odd { YELLOW } else { MUTED })
                            .color(3, MUTED)
                            .color(4, PURPLE)
                    })
                    .collect()
            }
        };
        self.table.set_rows(rows);
    }

    /// The Automount rows: what needs attention, then each mount point followed by its map's
    /// entries.
    fn automount_rows(&self) -> Vec<TRow> {
        let st = &self.autofs;
        if !st.installed {
            return vec![TRow::new("missing", vec!["missing".into(), "autofs isn't installed: Enter installs it".into()]).color(0, YELLOW)];
        }
        let mut rows: Vec<TRow> = st.warnings.iter().enumerate().map(|(i, w)| TRow::new(format!("warn:{i}"), vec!["!".into(), w.clone()]).color(0, YELLOW).color(1, YELLOW)).collect();
        for (i, p) in st.points.iter().enumerate() {
            let (what, color) = if p.mount == "/-" { ("direct", PURPLE) } else { ("mount point", CYAN) };
            rows.push(TRow::new(format!("point:{i}"), vec![what.into(), p.mount.clone(), p.map.clone(), p.options.clone(), format!("{} · {}", p.source, p.file)]).color(0, color).color(1, color).color(4, MUTED));
            for (j, e) in st.entries.iter().enumerate().filter(|(_, e)| p.source == "file" && e.map == p.map_file) {
                let key = if p.mount == "/-" { e.key.clone() } else { format!("{}/{}", p.mount, e.key) };
                rows.push(TRow::new(format!("entry:{j}:{i}"), vec!["  share".into(), key, e.location.clone(), e.options.clone(), e.map.clone()]).color(0, MUTED).color(4, MUTED));
            }
        }
        if st.points.is_empty() {
            rows.push(TRow::new("none", vec![String::new(), "no automount points: n adds a directory whose shares mount when first used".into()]));
        }
        rows
    }

    /// The RAID rows: each array, then its members.
    fn raid_rows(&self) -> Vec<TRow> {
        let st = &self.raid;
        if st.arrays.is_empty() {
            let why = if st.installed { "no software RAID (md) arrays" } else { "no software RAID (md) arrays; mdadm isn't installed (Enter installs it)" };
            return vec![TRow::new("none", vec![String::new(), why.into()]).color(1, DIM)];
        }
        let mut rows = Vec::new();
        for a in &st.arrays {
            let h = a.health();
            let color = if a.trouble() { RED } else if h == "ok" { GREEN } else { YELLOW };
            let mut detail = Vec::new();
            if !a.label.is_empty() {
                detail.push(a.label.clone());
            }
            if let Some(k) = a.speed_kib {
                detail.push(format!("{k} KiB/s"));
            }
            if !a.finish.is_empty() {
                detail.push(format!("done in {}", a.finish));
            }
            if a.mismatch > 0 {
                detail.push(format!("{} sectors mismatched", a.mismatch));
            }
            detail.push(if a.in_conf { "in mdadm.conf".into() } else { "not in mdadm.conf (w)".into() });
            rows.push(TRow::new(format!("md:{}", a.name), vec![h.clone(), a.dev.clone(), a.level.clone(), format!("{}/{} members", a.raid_disks.saturating_sub(a.degraded), a.raid_disks), fmt_bytes(a.size), detail.join(" · ")]).color(0, color).color(1, ACCENT).color(5, if a.in_conf { MUTED } else { YELLOW }));
            for m in &a.members {
                let r = m.role();
                let c = match r.as_str() {
                    "faulty" => RED,
                    "active" => GREEN,
                    _ => YELLOW,
                };
                rows.push(TRow::new(format!("mem:{}:{}", a.name, m.name), vec![String::new(), format!("  {}", m.dev), r, m.slot.map(|s| format!("slot {s}")).unwrap_or_default(), String::new(), if m.errors > 0 { format!("{} read errors corrected", m.errors) } else { m.state.clone() }]).color(2, c).color(5, MUTED));
            }
        }
        rows
    }

    /// The selected RAID row's array, and its member when it is one.
    fn raid_selected(&self) -> (Option<crate::sys::mdraid::Array>, Option<String>) {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return (None, None) };
        let find = |n: &str| self.raid.arrays.iter().find(|a| a.name == n).cloned();
        if let Some(n) = key.strip_prefix("md:") {
            return (find(n), None);
        }
        if let Some((n, m)) = key.strip_prefix("mem:").and_then(|r| r.split_once(':')) {
            return (find(n), Some(m.to_string()));
        }
        (None, None)
    }

    /// Keys of the RAID tab; None for keys it leaves to the section.
    fn raid_key(&mut self, k: KeyCode, sh: &Shared) -> Option<Act> {
        use crate::sys::mdraid;
        let family = sh.distro.family;
        let ctx = Ctx::system(family);
        let (arr, member) = self.raid_selected();
        Some(match k {
            KeyCode::Char('c' | 'p' | 's') => match arr {
                Some(a) => Act::plan(mdraid::action_plan(&a, match k {
                    KeyCode::Char('c') => "check",
                    KeyCode::Char('p') => "repair",
                    _ => "idle",
                })),
                None => Act::info("select an array first"),
            },
            KeyCode::Char('x') => match (arr, member) {
                (Some(a), Some(m)) => Act::plan(mdraid::remove_plan(&a, &m)),
                _ => Act::info("select a member of an array (the rows under it) to take it out"),
            },
            KeyCode::Char('a') => match arr {
                Some(a) => {
                    let cands = mdraid::candidates(&ctx, &self.raid, &a);
                    let labels: Vec<String> = cands.iter().map(|(d, size)| format!("{d} ({})", fmt_bytes(*size))).collect();
                    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                    let disk = if refs.is_empty() {
                        Field::new("Disk", "", "no blank disk big enough was found: a device path, such as a former member coming back")
                    } else {
                        Field::choice("Disk", refs[0], &refs, &format!("blank disks and partitions of at least {} (each member's share)", fmt_bytes(a.component_kib * 1024)))
                    };
                    self.raid_for = Some(a.name.clone());
                    Act::Form { title: format!(" Add a disk to {} ", a.dev), tag: "raid-add", fields: vec![disk, Field::new("Type to confirm", "", "type the disk's name (such as sdc) to go ahead: whatever is on it is overwritten")] }
                }
                None => Act::info("select an array first"),
            },
            KeyCode::Char('w') => Act::plan(mdraid::conf_plan(&ctx, &self.raid)),
            KeyCode::Char('m') => Act::plan(mdraid::monitor_plan(&ctx, &self.raid)),
            KeyCode::Char('S') => Act::plan(mdraid::scrub_plan(&ctx, &self.raid)),
            KeyCode::Char('e') => Act::Edit { path: self.raid.conf.clone(), initial: None },
            KeyCode::Enter if !self.raid.installed && self.raid.arrays.is_empty() => Act::Prepare { title: "Install mdadm".into(), job: Box::new(move || manage::install(&Ctx::system(family), "mdadm")) },
            KeyCode::Char('i') | KeyCode::Enter => match arr {
                Some(a) => Act::Detail(a.dev.clone(), raid_detail(&a, member.as_deref(), &self.raid)),
                None if self.raid.arrays.is_empty() => Act::info("there are no software RAID (md) arrays here: mdadm --create makes one, and this tab then shows it"),
                None => Act::info("select an array or one of its members"),
            },
            _ => return None,
        })
    }

    /// The Btrfs rows: each file system, then its devices, then its snapshots and subvolumes.
    fn btrfs_rows(&self) -> Vec<TRow> {
        let st = &self.btr;
        if st.filesystems.is_empty() {
            return vec![TRow::new("none", vec![String::new(), "no mounted btrfs file system".into()]).color(1, DIM)];
        }
        let now = crate::util::now_epoch();
        let mut rows = Vec::new();
        for f in &st.filesystems {
            let errs = f.errors();
            let space = f.space_trouble();
            let (word, color) = match (errs.is_empty(), &space) {
                (false, _) => ("errors", RED),
                (true, Some((true, _))) => ("full", RED),
                (true, Some((false, _))) => ("check space", YELLOW),
                _ if f.scrub.status == "running" => ("scrubbing", CYAN),
                _ => ("ok", GREEN),
            };
            let scrub = match f.scrub.status.as_str() {
                "" => if st.installed { "scrub unknown (root)".to_string() } else { "btrfs-progs missing".to_string() },
                "never" => "never scrubbed (c)".to_string(),
                "running" => format!("scrubbing {:.0}%", f.scrub.percent.unwrap_or(0.0)),
                s => format!("{s} {}{}", f.scrub_age_days(now).map(|d| format!("{d}d ago")).unwrap_or_default(), if f.scrub.uncorrectable > 0 { format!(", {} uncorrectable", f.scrub.uncorrectable) } else if f.scrub.corrected > 0 { format!(", {} repaired", f.scrub.corrected) } else { String::new() }),
            };
            let space_text = format!("data {:.0}% · meta {:.0}% · {} unallocated", f.data.fill() * 100.0, f.metadata.fill() * 100.0, fmt_bytes(f.unallocated));
            let old = f.scrub.status == "never" || f.scrub_age_days(now).is_some_and(|d| d > 35);
            rows.push(
                TRow::new(format!("fs:{}", f.uuid), vec![word.into(), f.name(), f.mounts.iter().map(|m| m.0.as_str()).collect::<Vec<_>>().join(" "), fmt_bytes(f.size), space_text, scrub])
                    .color(0, color)
                    .color(1, ACCENT)
                    .color(4, match &space {
                        Some((true, _)) => RED,
                        Some(_) => YELLOW,
                        None => MUTED,
                    })
                    .color(5, if old { YELLOW } else { MUTED }),
            );
            for d in &f.devices {
                let bad: Vec<String> = d.errors.iter().filter(|e| e.1 > 0).map(|(k, n)| format!("{k} {n}")).collect();
                let what = if d.missing { "MISSING".to_string() } else if bad.is_empty() { "no errors".to_string() } else { bad.join(", ") };
                rows.push(TRow::new(format!("dev:{}:{}", f.uuid, d.devid), vec![String::new(), format!("  {}", if d.path.is_empty() { "?" } else { &d.path }), format!("device {}", d.devid), fmt_bytes(d.size), what, if d.error_count() > 0 { "z resets".into() } else { String::new() }]).color(4, if d.missing || !bad.is_empty() { RED } else { MUTED }).color(5, DIM));
            }
            for sv in &f.subvols {
                let kind = match (sv.snapshot, sv.readonly) {
                    (true, true) => "snapshot, read-only",
                    (true, false) => "snapshot",
                    (false, true) => "subvolume, read-only",
                    (false, false) => "subvolume",
                };
                rows.push(TRow::new(format!("sub:{}:{}", f.uuid, sv.id), vec![String::new(), format!("  {}", if sv.at.is_empty() { &sv.path } else { &sv.at }), kind.into(), String::new(), sv.created.clone(), String::new()]).color(2, if sv.snapshot { PURPLE } else { MUTED }).color(4, MUTED));
            }
        }
        rows
    }

    /// The selected Btrfs row's file system, and its subvolume when it is one.
    fn btrfs_selected(&self) -> (Option<crate::sys::btrfs::Fs>, Option<crate::sys::btrfs::Subvol>) {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return (None, None) };
        let mut parts = key.splitn(3, ':');
        let (kind, uuid, id) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let Some(f) = self.btr.filesystems.iter().find(|f| f.uuid == uuid).cloned() else { return (None, None) };
        let sub = if kind == "sub" { f.subvols.iter().find(|s| s.id.to_string() == id).cloned() } else { None };
        (Some(f), sub)
    }

    /// Keys of the Btrfs tab; None for keys it leaves to the section.
    fn btrfs_key(&mut self, k: KeyCode) -> Option<Act> {
        use crate::sys::btrfs;
        let (fs, sub) = self.btrfs_selected();
        let none = || Act::info(if self.btr.filesystems.is_empty() { "there is no mounted btrfs file system" } else { "select a btrfs file system (or one of its rows) first" });
        Some(match k {
            KeyCode::Char('c' | 's') => match fs {
                Some(f) => Act::plan(btrfs::scrub_plan(&f, k == KeyCode::Char('c'))),
                None => none(),
            },
            KeyCode::Char('b') => match fs {
                Some(f) => {
                    self.btr_for = Some((f.uuid.clone(), String::new()));
                    Act::Form {
                        title: format!(" Balance {} ", f.name()),
                        tag: "btrfs-balance",
                        fields: vec![Field::choice("Data chunks used up to", "50", &["50", "0", "10", "85"], &format!("% used: these are emptied into others and given back as unallocated ({} now); 0 frees only empty ones and needs no work space", fmt_bytes(f.unallocated)))],
                    }
                }
                None => none(),
            },
            KeyCode::Char('n') => match fs {
                Some(f) => {
                    let (y, mo, d, h, mi, _) = crate::util::civil(crate::util::now_epoch());
                    let name = format!("snap-{y:04}{mo:02}{d:02}-{h:02}{mi:02}");
                    let sources: Vec<&str> = f.mounts.iter().map(|m| m.0.as_str()).collect();
                    self.btr_for = Some((f.uuid.clone(), String::new()));
                    Act::Form {
                        title: format!(" New snapshot of {} ", f.name()),
                        tag: "btrfs-snapshot",
                        fields: vec![Field::choice("Of", sources[0], &sources, "the subvolume mounted there; the snapshot goes in its .snapshots folder"), Field::new("Name", &name, "letters, digits and . _ -")],
                    }
                }
                None => none(),
            },
            KeyCode::Char('x') => match (fs, sub) {
                (Some(f), Some(sv)) if sv.snapshot => {
                    let short = sv.path.rsplit('/').next().unwrap_or(&sv.path).to_string();
                    self.btr_for = Some((f.uuid.clone(), sv.at.clone()));
                    Act::Form { title: format!(" Delete the snapshot {} ", if sv.at.is_empty() { &sv.path } else { &sv.at }), tag: "btrfs-delete", fields: vec![Field::new("Type to confirm", "", &format!("type {short} to delete it: what only it holds is gone"))] }
                }
                (Some(_), Some(sv)) => Act::info(format!("{} is a subvolume, not a snapshot: ctrlpanel deletes snapshots only", sv.path)),
                _ => Act::info("select a snapshot (the rows under its file system) first"),
            },
            KeyCode::Char('z') => match fs {
                Some(f) if f.devices.iter().any(|d| d.error_count() > 0) => {
                    self.btr_for = Some((f.uuid.clone(), String::new()));
                    Act::Form { title: format!(" Reset the error counters of {} ", f.name()), tag: "btrfs-reset", fields: vec![Field::new("Type to confirm", "", &format!("type {} to reset them: {}", f.name(), f.errors().join("; ")))] }
                }
                Some(f) => Act::info(format!("{}'s error counters are all zero", f.name())),
                None => none(),
            },
            KeyCode::Char('i') | KeyCode::Enter => match fs {
                Some(f) => Act::Detail(f.name(), btrfs_detail(&f, sub.as_ref())),
                None => none(),
            },
            _ => return None,
        })
    }

    /// Backups: one row per job.
    fn backup_rows(&self) -> Vec<TRow> {
        use crate::sys::backups::{Health, Kind, Place};
        let st = &self.bak;
        if st.jobs.is_empty() {
            return vec![TRow::new("none", vec![String::new(), "no backup job found".into(), String::new(), String::new(), String::new(), String::new(), "i says what was looked for".into()]).color(1, DIM).color(6, DIM)];
        }
        let now = crate::util::now_epoch();
        let ago = |t: u64| format!("{} ago", crate::util::fmt_duration(now.saturating_sub(t)));
        st.jobs
            .iter()
            .map(|j| {
                let (h, _) = j.health(now);
                let (word, color) = match h {
                    Health::Failing => ("failed", RED),
                    Health::Overdue => ("overdue", YELLOW),
                    Health::Off if j.idle => ("unconfigured", YELLOW),
                    Health::Off => ("off", YELLOW),
                    Health::Unknown if j.running => ("running", CYAN),
                    Health::Unknown => ("no result", MUTED),
                    Health::Ok => ("ok", GREEN),
                };
                let last = match (j.last_ok, j.last_start) {
                    (Some(t), _) => ago(t),
                    (None, Some(t)) if j.service.is_empty() => format!("started {}", ago(t)),
                    _ if j.kind == Kind::Agent => "the server's".into(),
                    _ => "none on record".into(),
                };
                let next = match j.next {
                    Some(t) if t > now => format!("in {}", crate::util::fmt_duration(t - now)),
                    _ if !j.scheduled => "-".into(),
                    _ => j.every.map(|e| format!("every {}", crate::util::fmt_duration(e))).unwrap_or_default(),
                };
                let to = match (j.kind, j.dests.as_slice()) {
                    (Kind::Snapshot, _) => "snapshots here".to_string(),
                    (Kind::Agent, _) => "the backup server".to_string(),
                    (_, []) if j.idle => "nowhere yet".to_string(),
                    (_, []) => "not named".to_string(),
                    (_, d) => d
                        .iter()
                        .map(|d| match &d.place {
                            Place::Remote => format!("{} (remote)", d.target),
                            Place::Network(t, _) => format!("{} ({t})", d.target),
                            Place::OtherFs(m) => format!("{} (here, {m})", d.target),
                            Place::SameAsRoot => format!("{} (here, on /)", d.target),
                            Place::Unknown => d.target.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                };
                let here = j.stays_here() && j.kind != Kind::Agent;
                let tool = if j.kind == Kind::Snapshot { format!("{} (snap)", j.tool) } else { j.tool.clone() };
                let sched = if j.schedule.is_empty() { j.off.clone() } else { j.schedule.clone() };
                TRow::new(format!("job:{}", j.name), vec![word.into(), j.name.clone(), tool, sched, last, next, to])
                    .color(0, color)
                    .color(1, ACCENT)
                    .color(2, if j.kind == Kind::Snapshot { PURPLE } else { FG })
                    .color(4, if matches!(h, Health::Failing | Health::Overdue) { YELLOW } else { MUTED })
                    .color(6, if here { YELLOW } else { MUTED })
            })
            .collect()
    }

    /// Network disks' rows: NBD devices, then iSCSI targets.
    fn netdisk_rows(&self) -> Vec<TRow> {
        let st = &self.nd;
        let mut rows: Vec<TRow> = Vec::new();
        for n in &st.nbd {
            let from = if n.host.is_empty() { "(not in /etc/nbdtab)".to_string() } else { format!("{} on {}", n.export, n.host) };
            rows.push(
                TRow::new(format!("nbd:{}", n.dev), vec!["NBD".into(), format!("/dev/{}", n.dev), if n.connected { "connected".into() } else { "disconnected".into() }, from, if n.connected { crate::util::fmt_bytes(n.size) } else { String::new() }, if n.boot { "yes".into() } else { "no".into() }, n.mounted.join(", ")])
                    .color(2, if n.connected { GREEN } else { YELLOW }),
            );
        }
        for i in &st.iscsi {
            let dev = if i.disks.is_empty() { "-".to_string() } else { i.disks.iter().map(|d| format!("/dev/{d}")).collect::<Vec<_>>().join(", ") };
            rows.push(
                TRow::new(format!("iscsi:{}", i.target), vec!["iSCSI".into(), dev, if i.logged_in { "logged in".into() } else { "logged out".into() }, format!("{} at {}", i.target, i.portal), if i.size > 0 { fmt_bytes(i.size) } else { String::new() }, if i.boot { "yes".into() } else { "no".into() }, i.mounted.join(", ")])
                    .color(2, if i.logged_in { GREEN } else { YELLOW }),
            );
        }
        if rows.is_empty() {
            rows.push(TRow::new("none", vec![String::new(), String::new(), String::new(), "no network disk: n connects an NBD export, s logs in to an iSCSI target".into()]).color(3, MUTED));
        }
        rows
    }

    /// The Shares table: warnings first, then NFS exports, Samba shares and mounts.
    fn share_rows(&self) -> Vec<TRow> {
        use crate::sys::shares::Level;
        let st = &self.shares;
        let mut rows: Vec<TRow> = Vec::new();
        for (i, w) in st.warnings.iter().enumerate() {
            let (label, c) = match w.level {
                Level::Risk => ("⚠ risk", RED),
                Level::Broken => ("⚠ broken", YELLOW),
                Level::Note => ("note", CYAN),
            };
            rows.push(TRow::new(format!("w:{i}"), vec![label.into(), w.about.clone(), String::new(), w.text.clone(), String::new(), String::new()]).color(0, c).color(3, c));
        }
        for (i, e) in st.exports.iter().enumerate() {
            let state = if e.live { "exported" } else if st.nfs_active { "not exported" } else { "server off" };
            rows.push(TRow::new(format!("nfs:{i}"), vec!["NFS export".into(), e.path.clone(), if e.client == "*" { "everyone (*)".into() } else { e.client.clone() }, e.access(), state.into(), format!("{}{}", e.place, if e.ours { " (ctrlpanel)" } else { "" })]).color(4, if e.live { GREEN } else { YELLOW }).color(5, DIM));
        }
        for (i, sh) in st.shares.iter().enumerate() {
            let who = if sh.guest_ok { "guests, no password".to_string() } else if sh.valid_users.is_empty() { "any Samba user".into() } else { sh.valid_users.clone() };
            let state = if st.smb_active { "shared" } else { "Samba off" };
            rows.push(TRow::new(format!("smb:{i}"), vec!["SMB share".into(), format!("[{}] {}", sh.name, sh.path), who, sh.access(), state.into(), format!("{}{}", crate::sys::shares::SMB_CONF, if sh.ours { " (ctrlpanel)" } else { "" })]).color(4, if st.smb_active { GREEN } else { YELLOW }).color(5, DIM));
        }
        for (i, m) in st.mounts.iter().enumerate() {
            rows.push(
                {
                    use crate::sys::storage::Answer;
                    let (state, c) = match (m.mounted, &m.answer) {
                        // short: the state column is narrow (the warning row and Enter say more)
                        (true, Some(Answer::Yes)) => ("answering".to_string(), GREEN),
                        (true, Some(a)) => (format!("{}{}", a.label(), match m.server_up { Some(false) => ", server down", Some(true) => ", server up", None => "" }), RED),
                        (true, None) => ("checking…".to_string(), DIM),
                        (false, _) if m.options.contains("x-systemd.automount") => ("on first use".to_string(), MUTED),
                        (false, _) => ("not mounted".to_string(), MUTED),
                    };
                    TRow::new(format!("mnt:{i}"), vec![format!("{} mount", m.kind.to_uppercase()), m.target.clone(), m.source.clone(), if m.credentials.is_empty() { String::new() } else { format!("credentials {}", m.credentials) }, state, format!("{}{}", if m.fstab { "/etc/fstab" } else { "mounted by hand" }, if m.ours { " (ctrlpanel)" } else { "" })])
                        .color(4, c)
                        .color(5, DIM)
                },
            );
        }
        if st.exports.is_empty() && st.shares.is_empty() && st.mounts.is_empty() {
            rows.push(TRow::new("none", vec![String::new(), "nothing shared or mounted: n exports a directory over NFS, s shares one with Samba, m mounts another machine's share".into()]).color(1, MUTED));
        }
        rows
    }

    /// Read the open tab's own state again (the disk map, SMART, LVM, autofs, RAID, Btrfs,
    /// backups, network disks, shares).
    fn reload_tab(&mut self, sh: &Shared) {
        if self.sub == DISKS {
            self.disks.activate();
        }
        if self.sub == HEALTH {
            self.health.activate();
        }
        self.read_part(self.sub, sh.distro.family);
    }

    /// Read tab `tab`'s own state on a loader's thread ([`Part`]); nothing for the other tabs.
    /// A tab switched away from drops the read still on its way.
    fn read_part(&mut self, tab: usize, family: crate::distro::Family) {
        if !PART_TABS.contains(&tab) {
            return;
        }
        self.part.start(move || {
            let ctx = Ctx::system(family);
            match tab {
                VOLUMES => Part::Vols(crate::sys::volumes::read()),
                AUTOMOUNT => Part::Autofs(crate::sys::autofs::read(&ctx)),
                RAID => Part::Raid(crate::sys::mdraid::read(&ctx)),
                BTRFS => Part::Btr(crate::sys::btrfs::read(&ctx)),
                BACKUPS => Part::Bak(crate::sys::backups::read(&ctx)),
                NETDISKS => Part::Nd(crate::sys::netdisk::read(&ctx)),
                _ => Part::Shares(crate::sys::shares::read(&ctx)),
            }
        });
    }

    /// Check, in the background, whether each mounted share answers ([`crate::sys::shares::check_mounts`]).
    fn check_shares(&mut self) {
        if self.share_check.busy() || !self.shares.mounts.iter().any(|m| m.mounted) {
            return;
        }
        let mounts = self.shares.mounts.clone();
        self.share_check.start(move || crate::sys::shares::check_mounts(&mounts));
    }

    /// What the selected Shares row is: ("nfs" | "smb" | "mnt" | "w", index).
    fn share_sel(&self) -> Option<(String, usize)> {
        let k = self.table.selected()?.key.clone();
        let (kind, i) = k.split_once(':')?;
        Some((kind.to_string(), i.parse().ok()?))
    }

    /// Keys of the Shares tab; None for keys it leaves to the section.
    fn share_key(&mut self, k: KeyCode, sh: &Shared) -> Option<Act> {
        use crate::sys::shares;
        let ctx = Ctx::system(sh.distro.family);
        let sel = self.share_sel();
        let st = &self.shares;
        Some(match (k, sel.as_ref().map(|(k, i)| (k.as_str(), *i))) {
            (KeyCode::Char('n'), _) => Act::Form {
                title: " Export a directory over NFS ".into(),
                tag: "sh-nfs",
                fields: vec![
                    Field::new("Directory", "", "the directory to export (created if missing)"),
                    Field::new("Clients", "", "who may mount it: host names, addresses, a network such as 10.0.0.0/24, *.example.com, @netgroup, or * for everyone"),
                    Field::choice("Access", "read-only", &["read-only", "read-write"], "read-only is the default in exports(5)"),
                    Field::new("Options", "", "optional, comma-separated: no_subtree_check, all_squash, sec=krb5p, fsid=0... (root on a client is mapped to nobody unless you add no_root_squash)"),
                ],
            },
            (KeyCode::Char('s'), _) => Act::Form {
                title: " Share a directory with Samba (SMB) ".into(),
                tag: "sh-smb",
                fields: vec![
                    Field::new("Name", "", "the share's name on the network (\\\\host\\NAME); a $ at the end hides it from browsing"),
                    Field::new("Directory", "", "the directory to share (created if missing)"),
                    Field::choice("Access", "read-only", &["read-only", "read-write"], "Samba shares are read-only unless set otherwise"),
                    Field::choice("Who", "these users", &["these users", "any Samba user", "guests"], "guests need no password at all"),
                    Field { show_if: Some((3, "these users".into())), ..Field::new("Users", "", "user names and @groups, separated by spaces; each needs a Samba password (p)") },
                ],
            },
            (KeyCode::Char('m'), _) => Act::Form {
                title: " Mount another machine's share ".into(),
                tag: "sh-mount",
                fields: vec![
                    Field::choice("Kind", "smb", &["smb", "nfs"], "SMB (Windows, Samba, most NAS) or NFS"),
                    Field::new("Share", "", "SMB: //HOST/share   NFS: HOST:/path"),
                    Field::new("Mount point", "", "the local directory it appears in, e.g. /mnt/nas (created if missing)"),
                    Field { show_if: Some((0, "smb".into())), ..Field::new("User", "", "the user name on that server (empty or guest: no password); the password is asked for next, in the terminal") },
                    Field { show_if: Some((0, "smb".into())), ..Field::new("Owner here", "", "optional: the local user the files belong to, so they can write") },
                ],
            },
            (KeyCode::Char('p'), s) => {
                let user = match s {
                    Some(("smb", i)) => st.shares.get(i).map(|x| x.valid_users.split([' ', ',']).find(|u| !u.is_empty() && !u.starts_with(['@', '+', '&'])).unwrap_or("").to_string()).unwrap_or_default(),
                    _ => String::new(),
                };
                Act::Form { title: " Set a Samba password ".into(), tag: "sh-pass", fields: vec![Field::new("User", user, "a user of this machine; smbpasswd asks for the new password in the terminal next")] }
            }
            (KeyCode::Char('x') | KeyCode::Delete, Some(("nfs", i))) => match st.exports.get(i) {
                Some(e) => Act::plan(shares::nfs_remove_plan(&ctx, st, &e.path, Some(&e.client))),
                None => Act::None,
            },
            (KeyCode::Char('x') | KeyCode::Delete, Some(("smb", i))) => match st.shares.get(i) {
                Some(s) => Act::plan(shares::smb_remove_plan(&ctx, st, &s.name)),
                None => Act::None,
            },
            (KeyCode::Char('x') | KeyCode::Delete, Some(("mnt", i))) => match st.mounts.get(i) {
                Some(m) => Act::plan(shares::unmount_plan(&ctx, st, &m.target)),
                None => Act::None,
            },
            (KeyCode::Char('M'), Some(("mnt", i))) => match st.mounts.get(i) {
                Some(m) => Act::plan(shares::remount_plan(st, &m.target)),
                None => Act::None,
            },
            (KeyCode::Char('M'), _) => Act::info("select a mount of another machine's share to reconnect"),
            (KeyCode::Char('x'), _) => Act::info("select an export, a share or a mount"),
            (KeyCode::Char('e'), s) => {
                let path = match s {
                    Some(("nfs", i)) => st.exports.get(i).map(|e| e.place.rsplit_once(':').map_or(e.place.clone(), |(f, _)| f.to_string())),
                    Some(("mnt", _)) => Some("/etc/fstab".to_string()),
                    _ => Some(shares::SMB_CONF.to_string()),
                };
                match path {
                    Some(p) => Act::Edit { path: p.clone(), initial: if crate::fsys::Root::default().exists(&p) { None } else { Some(String::new()) } },
                    None => Act::None,
                }
            }
            (KeyCode::Enter, Some((kind, i))) => self.share_detail(kind, i),
            (KeyCode::Enter, None) => Act::info("nothing is shared or mounted here: n, s and m add one"),
            _ => return None,
        })
    }

    /// A row's details: what it is, in words, and what is wrong with it.
    fn share_detail(&self, kind: &str, i: usize) -> Act {
        let st = &self.shares;
        let warn_for = |about: &str| -> Vec<Line<'static>> {
            let w: Vec<Line<'static>> = st.warnings.iter().filter(|w| w.about == about).map(|w| Line::from(Span::styled(format!("  ⚠ {}", w.text), fg(match w.level { crate::sys::shares::Level::Risk => RED, crate::sys::shares::Level::Broken => YELLOW, crate::sys::shares::Level::Note => CYAN })))).collect();
            if w.is_empty() { Vec::new() } else { [vec![Line::from(""), heading("Watch out")], w].concat() }
        };
        match kind {
            "nfs" => {
                let Some(e) = st.exports.get(i) else { return Act::None };
                let mut l = vec![
                    kv("Directory", e.path.clone(), CYAN),
                    kv("Clients", if e.client == "*" { "everyone who can reach port 2049".into() } else { e.client.clone() }, FG),
                    kv("Access", e.access(), FG),
                    kv("Options", if e.options.is_empty() { "the defaults: ro, sync, root_squash, secure".into() } else { e.options.clone() }, MUTED),
                    kv("Exported now", if e.live { "yes" } else { "no" }, if e.live { GREEN } else { YELLOW }),
                    kv("Set in", e.place.clone(), DIM),
                    kv("Set up by", if e.ours { "ctrlpanel (x removes it)" } else { "not ctrlpanel: e edits the file" }, if e.ours { GREEN } else { MUTED }),
                ];
                l.extend(warn_for(&format!("NFS {} to {}", e.path, e.client)));
                Act::Detail(format!("NFS export {}", e.path), l)
            }
            "smb" => {
                let Some(s) = st.shares.get(i) else { return Act::None };
                let mut l = vec![
                    kv("Share", format!("[{}]", s.name), CYAN),
                    kv("Directory", s.path.clone(), FG),
                    kv("Access", s.access(), FG),
                    kv("Who", if s.guest_ok { "anyone, no password".into() } else if s.valid_users.is_empty() { "any user with a Samba password".into() } else { s.valid_users.clone() }, FG),
                ];
                if !s.comment.is_empty() {
                    l.push(kv("Comment", s.comment.clone(), MUTED));
                }
                if let Some(u) = &st.smb_users {
                    l.push(kv("Samba passwords", if u.is_empty() { "nobody has one yet (p sets one)".into() } else { u.join(", ") }, MUTED));
                }
                l.push(kv("Set up by", if s.ours { "ctrlpanel (x removes it)" } else { "not ctrlpanel: e edits smb.conf" }, if s.ours { GREEN } else { MUTED }));
                l.push(Line::from(""));
                l.push(heading("As Samba reads it (testparm -s)"));
                for (k, v) in &s.params {
                    l.push(kvw(k, v.clone(), 22, FG));
                }
                l.extend(warn_for(&format!("SMB [{}]", s.name)));
                Act::Detail(format!("SMB share [{}]", s.name), l)
            }
            "mnt" => {
                let Some(m) = st.mounts.get(i) else { return Act::None };
                let mut l = vec![
                    kv("From", m.source.clone(), CYAN),
                    kv("At", m.target.clone(), FG),
                    kv("State", if m.mounted { "mounted" } else if m.options.contains("x-systemd.automount") { "mounted on first use" } else { "not mounted" }, FG),
                    kv("Answers", match (&m.answer, m.server_up) {
                        (None, _) if m.mounted => "not checked yet (R checks again)".to_string(),
                        (None, _) => "-".to_string(),
                        (Some(a), up) => format!("{}{}", a.label(), match up { Some(true) => "; its server's port answers", Some(false) => "; its server's port doesn't answer either", None => "" }),
                    }, if matches!(m.answer, Some(crate::sys::storage::Answer::Yes) | None) { FG } else { RED }),
                    kv("Options", crate::engine::hide_passwords(&m.options), MUTED),
                ];
                if !m.credentials.is_empty() {
                    l.push(kv("Credentials", format!("{} (the password is kept there, not in fstab)", m.credentials), FG));
                }
                l.extend(warn_for(&format!("{} mount {}", m.kind.to_uppercase(), m.target)));
                Act::Detail(format!("{} mount {}", m.kind.to_uppercase(), m.target), l)
            }
            _ => {
                let Some(w) = st.warnings.get(i) else { return Act::None };
                Act::Detail(w.about.clone(), vec![Line::from(Span::styled(w.text.clone(), fg(FG)))])
            }
        }
    }

    /// The Shares forms.
    fn share_form(&mut self, tag: &str, v: &[String], sh: &Shared) -> Result<Act, String> {
        use crate::sys::shares;
        let ctx = Ctx::system(sh.distro.family);
        let g = |n: usize| v.get(n).map(String::as_str).unwrap_or("").trim();
        let st = &self.shares;
        match tag {
            "sh-nfs" => shares::nfs_add_plan(&ctx, st, g(0), g(1), g(2) == "read-write", g(3)),
            "sh-smb" => shares::smb_add_plan(&ctx, st, g(0), g(1), g(2) == "read-write", if g(3) == "these users" { g(4) } else { "" }, g(3) == "guests"),
            "sh-mount" => shares::mount_plan(&ctx, st, g(0), g(1), g(2), g(3), g(4)),
            "sh-pass" => shares::smb_password_plan(&ctx, st, g(0)),
            _ => return Ok(Act::None),
        }
        .map(Act::Confirm)
    }

    /// Keys of the Network disks tab; None for keys it leaves to the section.
    fn netdisk_key(&mut self, k: KeyCode, sh: &Shared) -> Option<Act> {
        use crate::sys::netdisk;
        let ctx = Ctx::system(sh.distro.family);
        let sel = self.table.selected().map(|r| r.key.clone()).unwrap_or_default();
        Some(match k {
            KeyCode::Char('n') => Act::Form {
                title: " Connect an NBD export ".into(),
                tag: "nd-nbd",
                fields: vec![
                    Field::new("Server", "", "the NBD server's host name or address"),
                    Field::new("Export", "", "the export's name on the server (nbd-server's section name)"),
                    Field::new("Port", "10809", "the server's port; 10809 is NBD's"),
                    Field::new("Device", netdisk::free_nbd(&self.nd, &ctx), "the local device it becomes: nbd0, nbd1..."),
                    Field::check("At boot", true, "connect it at every boot (nbd@.service, the nbd module loaded first)"),
                ],
            },
            KeyCode::Char('s') => Act::Form { title: " Log in to an iSCSI target ".into(), tag: "nd-iscsi", fields: vec![Field::new("Portal", "", "the target's address, IP[:port] (3260 when not given); its targets are listed next")] },
            KeyCode::Char('x') if sel.starts_with("nbd:") => Act::plan(netdisk::nbd_disconnect_plan(&ctx, &self.nd, &sel[4..])),
            KeyCode::Char('x') if sel.starts_with("iscsi:") => Act::plan(netdisk::iscsi_logout_plan(&self.nd, &sel[6..])),
            KeyCode::Char('b') if sel.starts_with("nbd:") => {
                let on = !self.nd.nbd.iter().find(|n| n.dev == sel[4..]).is_some_and(|n| n.boot);
                Act::plan(netdisk::nbd_boot_plan(&ctx, &self.nd, &sel[4..], on))
            }
            KeyCode::Char('b') if sel.starts_with("iscsi:") => {
                let on = !self.nd.iscsi.iter().find(|i| i.target == sel[6..]).is_some_and(|i| i.boot);
                Act::plan(netdisk::iscsi_boot_plan(&ctx, &self.nd, &sel[6..], on))
            }
            // up and down: now, as configured; what happens at boot and the configuration stay
            KeyCode::Char('c') if sel.starts_with("nbd:") => Act::plan(netdisk::up_plan(&self.nd, &sel[4..])),
            KeyCode::Char('c') if sel.starts_with("iscsi:") => Act::plan(netdisk::up_plan(&self.nd, &sel[6..])),
            KeyCode::Char('d') if sel.starts_with("nbd:") => Act::plan(netdisk::down_plan(&self.nd, &sel[4..])),
            KeyCode::Char('d') if sel.starts_with("iscsi:") => Act::plan(netdisk::down_plan(&self.nd, &sel[6..])),
            KeyCode::Char('x' | 'b' | 'c' | 'd') => Act::info("select a network disk first"),
            _ => return None,
        })
    }

    /// The Network disks forms: an NBD export to connect; an iSCSI portal to discover, then the
    /// target to log in to.
    fn netdisk_form(&mut self, tag: &str, v: &[String], sh: &Shared) -> Result<Act, String> {
        use crate::sys::netdisk;
        let ctx = Ctx::system(sh.distro.family);
        let get = |n: usize| v.get(n).map(String::as_str).unwrap_or("");
        match tag {
            "nd-nbd" => netdisk::nbd_connect_plan(&ctx, &self.nd, get(0), get(1), get(2), get(3), get(4) == "yes").map(Act::Confirm),
            "nd-iscsi" => {
                let found = netdisk::discover(&ctx, get(0))?;
                let names: Vec<String> = found.iter().map(|(_, t)| t.clone()).collect();
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                let portal = found[0].0.clone();
                self.nd_found = (portal.clone(), found);
                Ok(Act::Form {
                    title: format!(" iSCSI targets at {portal} "),
                    tag: "nd-iscsi-pick",
                    fields: vec![Field::choice("Target", refs[0], &refs, "the target to log in to"), Field::check("At boot", true, "log in at every boot (node.startup automatic)")],
                })
            }
            "nd-iscsi-pick" => {
                let (_, found) = &self.nd_found;
                let (portal, target) = found.iter().find(|(_, t)| t == get(0)).cloned().ok_or("the target list is gone: start again with s")?;
                netdisk::iscsi_login_plan(&ctx, &self.nd, &portal, &target, get(1) == "yes").map(Act::Confirm)
            }
            _ => Ok(Act::None),
        }
    }

    /// The selected backup job.
    fn backup_selected(&self) -> Option<crate::sys::backups::Job> {
        let key = self.table.selected()?.key.clone();
        let name = key.strip_prefix("job:")?;
        self.bak.jobs.iter().find(|j| j.name == name).cloned()
    }

    /// Keys of the Backups tab; None for keys it leaves to the section.
    fn backup_key(&mut self, k: KeyCode) -> Option<Act> {
        use crate::sys::backups;
        let j = self.backup_selected();
        let none = || Act::info(if self.bak.jobs.is_empty() { "no backup job was found (i says what was looked for)" } else { "select a job first" });
        Some(match (k, j) {
            (KeyCode::Char('r'), Some(j)) => Act::plan(backups::run_plan(&j, self.bak.systemd)),
            (KeyCode::Char('t'), Some(j)) => Act::plan(backups::timer_plan(&j, !j.scheduled, crate::sys::systemd::unit_now(&crate::util::run, &j.timer))),
            (KeyCode::Char('l'), Some(j)) if !j.service.is_empty() => crate::views::unit_log(&j.service),
            (KeyCode::Char('l'), Some(j)) => crate::views::unit_log(&backups::transient_unit(&j.name)),
            (KeyCode::Char('e'), Some(j)) => Act::Edit { path: j.file.clone(), initial: None },
            (KeyCode::Char('i') | KeyCode::Enter, Some(j)) => Act::Detail(j.name.clone(), backup_detail(&j, &self.bak)),
            (KeyCode::Char('i') | KeyCode::Enter, None) if self.bak.jobs.is_empty() => Act::Detail("Backups".into(), backup_detail_none()),
            (KeyCode::Char('r' | 't' | 'l' | 'e' | 'i'), None) => none(),
            _ => return None,
        })
    }

    /// The selected Automount row: its mount point, and its entry when it is one.
    fn af_selected(&self) -> (Option<crate::sys::autofs::Point>, Option<crate::sys::autofs::Entry>) {
        let Some(key) = self.table.selected().map(|r| r.key.clone()) else { return (None, None) };
        let st = &self.autofs;
        if let Some(i) = key.strip_prefix("point:").and_then(|i| i.parse::<usize>().ok()) {
            return (st.points.get(i).cloned(), None);
        }
        if let Some((j, i)) = key.strip_prefix("entry:").and_then(|r| r.split_once(':')) {
            return (i.parse::<usize>().ok().and_then(|i| st.points.get(i).cloned()), j.parse::<usize>().ok().and_then(|j| st.entries.get(j).cloned()));
        }
        (None, None)
    }

    /// The share form: a key under a mount point, or a full path for a direct mount.
    fn af_share_form(&mut self, point: Option<crate::sys::autofs::Point>) -> Act {
        let direct = point.as_ref().is_none_or(|p| p.mount == "/-");
        let title = match &point {
            Some(p) if !direct => format!("Add a share under {}", p.mount),
            _ => "Add a direct mount".into(),
        };
        self.af_point = point;
        Act::Form {
            title,
            tag: "af-share",
            fields: vec![
                if direct { Field::new("Path", "", "the full path where it appears, like /data/projects") } else { Field::new("Name", "", "the directory under the mount point, like projects; * for every name (with & in the location)") },
                Field::new("Location", "", "server:/export/path for NFS; :/local/path with fstype=bind"),
                Field::new("Options", "rw,soft", "mount options, comma-separated: rw or ro, soft, fstype=nfs4, sec=krb5p..."),
            ],
        }
    }

    /// Keys of the Automount tab; None for keys it leaves to the section.
    fn af_key(&mut self, k: KeyCode, sh: &Shared) -> Option<Act> {
        use crate::sys::autofs;
        let family = sh.distro.family;
        let ctx = Ctx::system(family);
        Some(match k {
            KeyCode::Enter if self.table.selected().is_some_and(|r| r.key == "missing") => Act::Prepare { title: "Install autofs".into(), job: Box::new(move || manage::install(&Ctx::system(family), "autofs")) },
            KeyCode::Char('n') if self.autofs.installed => Act::Form {
                title: "New automount directory".into(),
                tag: "af-point",
                fields: vec![
                    Field::new("Mount point", "", "a directory autofs manages, like /shares or /rhome: its shares appear under it when first used"),
                    Field::new("Map name", "", "the map is /etc/auto.NAME, like shares"),
                    Field::new("Idle timeout", "", "seconds a share stays mounted unused; empty for autofs's default (600)"),
                ],
            },
            KeyCode::Char('a') if self.autofs.installed => match self.af_selected().0 {
                Some(p) => self.af_share_form(Some(p)),
                None => Act::info("select a mount point (or one of its shares) first, or d for a direct mount"),
            },
            KeyCode::Char('d') if self.autofs.installed => self.af_share_form(None),
            KeyCode::Char('x') => match self.af_selected() {
                (_, Some(e)) => Act::plan(autofs::remove_entry_plan(&ctx, &self.autofs, &e)),
                (Some(p), None) => Act::plan(autofs::remove_point_plan(&ctx, &self.autofs, &p)),
                _ => Act::info("select a mount point or one of its shares to remove"),
            },
            KeyCode::Char('e') => match self.af_selected() {
                (_, Some(e)) => Act::Edit { path: e.map, initial: None },
                (Some(p), None) if p.source == "file" && !p.map_file.is_empty() => Act::Edit { path: p.map_file, initial: None },
                (Some(p), None) => Act::Edit { path: p.file, initial: None },
                _ => Act::Edit { path: autofs::MASTER.into(), initial: None },
            },
            KeyCode::Char('s') if self.autofs.installed => Act::plan(autofs::service_plan(&self.autofs)),
            KeyCode::Char('n' | 'a' | 'd' | 's') => Act::info("autofs isn't installed: Enter installs it"),
            _ => return None,
        })
    }

    /// Measure `dir` again in the background. The scan stays on one file system and stops
    /// counting after 400 000 entries, after which sizes are lower bounds.
    fn rescan(&mut self) {
        if self.dir.is_empty() {
            self.dir = "/".into();
        }
        let d = self.dir.clone();
        self.entries.clear();
        self.rebuild();
        self.scan.start(move || storage::scan(&d, 400_000));
    }
}

impl View for Storage {
    /// The section's name.
    fn name(&self) -> &'static str {
        "Storage"
    }

    fn busy(&self) -> bool {
        self.loader.busy() || self.disks.busy() || self.health.busy()
    }

    /// Load mounts, devices and fstab, and rescan when the disk usage browser is shown.
    /// Read everything again: the mounts and devices, and the open tab's own state (R, and
    /// after every change), so a refresh shows what is there now on every tab.
    fn activate(&mut self, sh: &Shared) {
        self.loader.start(|| (storage::mounts(false), storage::devices(), manage::fstab_now()));
        if self.sub == 2 {
            self.rescan();
        }
        self.reload_tab(sh);
    }

    /// Take in finished loads and scans.
    /// RAID, Btrfs and Backups: read again every 3 seconds while a resync, check, scrub,
    /// balance or backup runs, and for a while after a change (`btrfs scrub start` returns before the scrub's status
    /// file says running).
    fn tick(&mut self, sh: &Shared) {
        let now = crate::util::now_epoch();
        // Shares: take in a finished check of the mounted shares, and check again every 30
        // seconds while the tab is open (a server can go away under a mount at any time)
        if let Some(h) = self.share_check.poll() {
            crate::sys::shares::apply_health(&mut self.shares, &h);
            let hms = crate::util::fmt_local(now as i64);
            self.checked_at = Some((now, hms.rsplit(' ').next().unwrap_or(&hms).to_string()));
            if self.sub == SHARES {
                self.rebuild();
            }
        }
        if self.sub == SHARES && self.checked_at.as_ref().is_some_and(|(t, _)| now >= t + 30) {
            self.check_shares();
        }
        // a self-test running: read the drives again every 30 seconds to show how far it is
        if self.sub == HEALTH && self.health.testing() && now.is_multiple_of(30) {
            self.health.activate();
        }
        let busy = match self.sub {
            RAID => self.raid.arrays.iter().any(|a| !matches!(a.action.as_str(), "" | "idle" | "frozen")),
            BTRFS => self.btr.filesystems.iter().any(|f| f.scrub.status == "running" || !f.balance.is_empty()),
            BACKUPS => self.bak.jobs.iter().any(|j| j.running),
            _ => return,
        };
        // a backup can run for hours and a read of the jobs asks the journal (tens of ms on
        // this thread): every 10 seconds once the change's first seconds have passed
        let every = if self.sub == BACKUPS && now >= self.watch_until { 10 } else { 3 };
        if (busy || now < self.watch_until) && now.is_multiple_of(every) && !self.part.busy() {
            self.read_part(self.sub, sh.distro.family);
        }
    }

    fn poll(&mut self, _sh: &Shared) {
        self.disks.poll();
        if let Some(p) = self.part.poll() {
            let tab = match p {
                Part::Vols(v) => {
                    self.vols = v;
                    VOLUMES
                }
                Part::Autofs(a) => {
                    self.autofs = a;
                    AUTOMOUNT
                }
                Part::Raid(r) => {
                    self.raid = r;
                    RAID
                }
                Part::Btr(b) => {
                    self.btr = b;
                    BTRFS
                }
                Part::Bak(b) => {
                    self.bak = b;
                    BACKUPS
                }
                Part::Nd(n) => {
                    self.nd = n;
                    NETDISKS
                }
                Part::Shares(st) => {
                    self.shares = st;
                    self.check_shares();
                    SHARES
                }
            };
            self.loaded |= 1 << tab;
            if self.sub == tab {
                self.rebuild();
            }
        }
        self.health.poll();
        if let Some((m, d, e)) = self.loader.poll() {
            self.mounts = m;
            self.devices = d;
            self.fstab = e;
            if self.sub != 2 {
                self.rebuild();
            }
        }
        if let Some(e) = self.scan.poll() {
            self.entries = e;
            if self.sub == 2 {
                self.rebuild();
            }
        }
    }

    /// The sub-view tabs and the current table.
    fn draw(&mut self, f: &mut Frame, area: Rect, _sh: &Shared) {
        let body = area;
        if PART_TABS.contains(&self.sub) && self.loaded & (1 << self.sub) == 0 {
            placeholder(f, body, SUBS[self.sub], &format!("reading {} {}", SUBS[self.sub].to_lowercase(), spinner()), MUTED);
            return;
        }
        if self.sub == DISKS {
            self.disks.draw(f, body);
            return;
        }
        if self.sub == HEALTH {
            self.health.draw(f, body);
            return;
        }
        match self.sub {
            0 => self.table.render(
                f,
                body,
                "Mounted filesystems",
                &["MOUNT", "SOURCE", "TYPE", "SIZE", "FREE", "USED", "INODES", "OPTIONS"],
                &[Constraint::Length(22), Constraint::Length(22), Constraint::Length(7), Constraint::Length(10), Constraint::Length(10), Constraint::Length(16), Constraint::Length(7), Constraint::Min(16)],
                true,
            ),
            1 => self.table.render(
                f,
                body,
                "Block devices",
                &["NAME", "SIZE", "TYPE", "FSTYPE", "MOUNTED AT", "MODEL", "DISK"],
                &[Constraint::Length(20), Constraint::Length(10), Constraint::Length(6), Constraint::Length(10), Constraint::Min(16), Constraint::Length(20), Constraint::Length(12)],
                true,
            ),
            AUTOMOUNT => {
                let st = &self.autofs;
                let state = if !st.installed { "not installed".to_string() } else { format!("autofs {}{}", if st.active { "running" } else { "not running" }, if st.enabled { ", starts at boot" } else { ", not at boot" }) };
                self.table.render(
                    f,
                    body,
                    &format!("Automount ({state}): n new directory · a add a share · d direct mount · x remove · e edit · s start"),
                    &["", "MOUNT POINT / PATH", "MAP / LOCATION", "OPTIONS", "SOURCE / FILE"],
                    &[Constraint::Length(12), Constraint::Length(30), Constraint::Length(34), Constraint::Length(24), Constraint::Min(20)],
                    true,
                )
            }
            BTRFS => {
                let st = &self.btr;
                let title = if st.filesystems.is_empty() && !crate::sys::disks::kernel_mounts("btrfs") { "Btrfs (this kernel can't mount btrfs: RHEL 9 and its rebuilds leave it out)".to_string() } else if st.filesystems.is_empty() { "Btrfs".to_string() } else if st.installed { format!("Btrfs: {} file system{} (c scrub · b balance · n snapshot · x delete · z reset counters)", st.filesystems.len(), if st.filesystems.len() == 1 { "" } else { "s" }) } else { "Btrfs (btrfs-progs isn't installed: scrub, balance and snapshots need it)".to_string() };
                self.table.render(
                    f,
                    body,
                    &title,
                    &["STATE", "FILE SYSTEM / DEVICE / SUBVOLUME", "MOUNTED / KIND", "SIZE", "SPACE / ERRORS / MADE", "SCRUB"],
                    &[Constraint::Length(12), Constraint::Length(34), Constraint::Length(22), Constraint::Length(11), Constraint::Min(30), Constraint::Length(24)],
                    true,
                )
            }
            BACKUPS => {
                let st = &self.bak;
                let title = if st.jobs.is_empty() {
                    "Backups: none found (i: what was looked for)".to_string()
                } else {
                    format!("Backups: {} job{}{} (r run now · t timer on/off · l log · e edit · i details)", st.jobs.len(), if st.jobs.len() == 1 { "" } else { "s" }, if st.systemd && !st.journal { "; results need root (the journal)" } else { "" })
                };
                self.table.render(
                    f,
                    body,
                    &title,
                    &["STATE", "JOB", "TOOL", "SCHEDULE", "LAST SUCCESS", "NEXT", "WHERE TO"],
                    &[Constraint::Length(13), Constraint::Length(30), Constraint::Length(12), Constraint::Length(18), Constraint::Length(18), Constraint::Length(12), Constraint::Min(24)],
                    true,
                )
            }
            SHARES => {
                let st = &self.shares;
                let nfs = if !st.nfs { "NFS server not installed".to_string() } else { format!("NFS server {}", if st.nfs_active { "running" } else { "not running" }) };
                let smb = if !st.smb { "Samba not installed".to_string() } else { format!("Samba {}", if st.smb_active { "running" } else { "not running" }) };
                let risks = st.warnings.iter().filter(|w| w.level == crate::sys::shares::Level::Risk).count();
                let down = self.shares.mounts.iter().filter(|m| m.mounted && m.answer.as_ref().is_some_and(|a| *a != crate::sys::storage::Answer::Yes)).count();
                let checked = match (&self.checked_at, self.share_check.busy()) {
                    (_, true) => " · checking the mounts…".to_string(),
                    (Some((_, hms)), false) if self.shares.mounts.iter().any(|m| m.mounted) => format!(" · mounts checked {hms}"),
                    _ => String::new(),
                };
                let title = format!("Shares: {nfs} · {smb}{}{}{checked}", if risks > 0 { format!(" · {risks} risk{}", if risks == 1 { "" } else { "s" }) } else { String::new() }, if down > 0 { format!(" · {down} not answering") } else { String::new() });
                self.table.render(
                    f,
                    body,
                    &title,
                    &["KIND", "WHAT", "WHO", "ACCESS", "STATE", "SET IN"],
                    // STATE fits "NOT ANSWERING, server down"
                    &[Constraint::Length(11), Constraint::Min(30), Constraint::Length(24), Constraint::Length(34), Constraint::Length(26), Constraint::Length(34)],
                    true,
                )
            }
            NETDISKS => {
                let st = &self.nd;
                let title = format!("Network disks: NBD (nbd-client {}) and iSCSI (iscsiadm {})  (n NBD export · s iSCSI target · c connect now · d disconnect for now · x disconnect and forget · b at boot)", if st.nbd_client { "installed" } else { "not installed" }, if st.iscsiadm { "installed" } else { "not installed" });
                self.table.render(
                    f,
                    body,
                    &title,
                    &["KIND", "DEVICE", "STATE", "FROM", "SIZE", "AT BOOT", "MOUNTED ON"],
                    &[Constraint::Length(6), Constraint::Length(14), Constraint::Length(13), Constraint::Min(30), Constraint::Length(10), Constraint::Length(8), Constraint::Length(20)],
                    true,
                )
            }
            RAID => {
                let st = &self.raid;
                let mon = if st.monitor.is_some() { "monitored" } else { "not monitored (m)" };
                let chk = if st.scrub.is_some() { "checked on a schedule" } else { "not checked on a schedule (S)" };
                let title = if st.arrays.is_empty() { "RAID: software RAID (md) arrays".to_string() } else { format!("RAID: {mon} · {chk} · {}", st.conf) };
                self.table.render(
                    f,
                    body,
                    &title,
                    &["STATE", "ARRAY / MEMBER", "LEVEL / ROLE", "MEMBERS / SLOT", "SIZE", "DETAIL"],
                    &[Constraint::Length(22), Constraint::Length(22), Constraint::Length(12), Constraint::Length(14), Constraint::Length(11), Constraint::Min(20)],
                    true,
                )
            }
            VOLUMES => self.table.render(
                f,
                body,
                "Volumes and swap (P: physical volume · g: group · a: add to group · l: logical volume · e: extend · x: remove · n: swap file)",
                &["KIND", "NAME", "SIZE", "FREE / USED", "DETAIL"],
                &[Constraint::Length(16), Constraint::Length(30), Constraint::Length(11), Constraint::Length(16), Constraint::Min(20)],
                true,
            ),
            3 => self.table.render(
                f,
                body,
                "/etc/fstab",
                &["DEVICE", "MOUNT POINT", "TYPE", "OPTIONS", "DUMP", "PASS", "MOUNTED"],
                &[Constraint::Min(24), Constraint::Length(22), Constraint::Length(8), Constraint::Length(30), Constraint::Length(5), Constraint::Length(5), Constraint::Length(8)],
                true,
            ),
            _ => {
                let title = if self.scan.busy() { format!("{} {}  (scanning, this filesystem only)", self.dir, spinner()) } else { format!("{}  (Enter opens, Backspace goes up)", self.dir) };
                self.table.render(f, body, &title, &["NAME", "SIZE", "MODE", "OWNER", ""], &[Constraint::Min(24), Constraint::Length(11), Constraint::Length(11), Constraint::Length(20), Constraint::Length(21)], true);
            }
        }
    }

    /// v switches sub-view. On fstab: n adds, e edits the file, x removes, m mounts or unmounts.
    /// Disk usage: Enter opens a directory, Backspace goes up. Enter on a mount opens it there.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.sub == DISKS {
            return self.disks.key(k);
        }
        if self.sub == HEALTH {
            return self.health.key(k);
        }
        // g is Volumes' own (a new group) before it is the table's (its first row)
        if !(self.sub == VOLUMES && k.code == KeyCode::Char('g')) && self.table.nav(k.code) {
            return Act::None;
        }
        if self.sub == AUTOMOUNT
            && let Some(a) = self.af_key(k.code, sh)
        {
            return a;
        }
        if self.sub == RAID
            && let Some(a) = self.raid_key(k.code, sh)
        {
            return a;
        }
        if self.sub == BTRFS
            && let Some(a) = self.btrfs_key(k.code)
        {
            return a;
        }
        if self.sub == BACKUPS
            && let Some(a) = self.backup_key(k.code)
        {
            return a;
        }
        if self.sub == NETDISKS
            && let Some(a) = self.netdisk_key(k.code, sh)
        {
            return a;
        }
        if self.sub == SHARES
            && let Some(a) = self.share_key(k.code, sh)
        {
            return a;
        }
        // Mounts: M mounts the selected file system again in place (a network share reconnects)
        if self.sub == 0 && k.code == KeyCode::Char('M') {
            return match self.table.selected().and_then(|r| self.mounts.iter().find(|m| m.target == r.key)) {
                Some(m) => remount_act(&m.target, &m.fstype, &m.options, sh),
                None => Act::info("select a mounted file system to remount"),
            };
        }
        if self.sub == 3 {
            let sel = self.table.selected().and_then(|r| self.fstab.iter().find(|e| e.line.to_string() == r.key)).cloned();
            match (k.code, sel) {
                (KeyCode::Char('n'), _) => {
                    return Act::Form {
                        title: " Add to /etc/fstab ".into(),
                        tag: "fstab",
                        fields: vec![
                            Field::new("Device", "", "/dev/sdb1, UUID=..., LABEL=..., host:/export (NFS), //host/share (CIFS), tmpfs"),
                            Field::new("Mount point", "", "an absolute path (made if it's missing); none for swap"),
                            Field::new("Type", "", "ext4, xfs, btrfs, vfat, nfs, cifs, tmpfs, swap..."),
                            Field::new("Options", "defaults,nofail", "comma-separated; nofail keeps a missing disk from stopping the boot"),
                            Field::check("Mount now", true, "also mount it right away"),
                        ],
                    };
                }
                (KeyCode::Char('e'), _) => return Act::Edit { path: "/etc/fstab".into(), initial: None },
                (KeyCode::Char('x'), Some(e)) => return Act::plan(manage::fstab_remove(&Ctx::system(sh.distro.family), &e)),
                (KeyCode::Char('m'), Some(e)) => return Act::plan(manage::mount_toggle(&e)),
                _ => {}
            }
        }
        if self.sub == VOLUMES {
            let key = self.table.selected().map(|r| r.key.clone()).unwrap_or_default();
            return match k.code {
                KeyCode::Char('e') => match key.strip_prefix("lv:").and_then(|n| self.vols.1.iter().find(|l| format!("{}/{}", l.vg, l.name) == n)) {
                    Some(l) => {
                        let free = self.vols.0.iter().find(|g| g.name == l.vg).map_or(0, |g| g.free);
                        Act::Form { title: format!(" Grow {}/{} ", l.vg, l.name), tag: "grow", fields: vec![Field::new("Add", "", &format!("how much, such as 5G or 500M ({} free in {})", fmt_bytes(free), l.vg))] }
                    }
                    None => Act::info("select a logical volume to grow"),
                },
                // LVM: a physical volume, a group, more room in a group, a logical volume
                KeyCode::Char('P') => Act::Form { title: " New physical volume ".into(), tag: "lvm-pv", fields: vec![Field::new("Device", "", "an empty disk or partition, such as /dev/sdb or /dev/sdc1 (Block devices lists them)")] },
                KeyCode::Char('g') => {
                    let unused: Vec<String> = self.vols.3.iter().filter(|p| p.vg.is_empty()).map(|p| p.name.clone()).collect();
                    Act::Form { title: " New volume group ".into(), tag: "lvm-vg", fields: vec![Field::new("Name", "", "letters, digits and _ . + -"), Field::new("Physical volumes", unused.join(","), "unused ones, comma-separated (P makes one from an empty device)")] }
                }
                KeyCode::Char('a') => match self.vg_of(&key) {
                    Some(vg) => {
                        let unused: Vec<String> = self.vols.3.iter().filter(|p| p.vg.is_empty()).map(|p| p.name.clone()).collect();
                        if unused.is_empty() {
                            return Act::info("no unused physical volume: P makes one from an empty device");
                        }
                        let first = unused[0].clone();
                        Act::Form { title: format!(" Add to volume group {vg} "), tag: "lvm-extend", fields: vec![Field::choice("Physical volume", &first, &unused.iter().map(String::as_str).collect::<Vec<_>>(), "an unused physical volume")] }
                    }
                    None => Act::info("select a volume group (or one of its volumes)"),
                },
                KeyCode::Char('l') => match self.vg_of(&key).or_else(|| self.vols.0.first().map(|g| g.name.clone())) {
                    Some(vg) => {
                        let free = self.vols.0.iter().find(|g| g.name == vg).map_or(0, |g| g.free);
                        Act::Form { title: format!(" New logical volume in {vg} "), tag: "lvm-lv", fields: vec![Field::new("Name", "", "letters, digits and _ . + -"), Field::new("Size", "", &format!("such as 10G or 500M, or all ({} free)", fmt_bytes(free)))] }
                    }
                    None => Act::info("no volume group: g makes one"),
                },
                KeyCode::Char('x') => {
                    use crate::sys::volumes;
                    if let Some(n) = key.strip_prefix("lv:") {
                        return match self.vols.1.iter().find(|l| format!("{}/{}", l.vg, l.name) == n) {
                            Some(l) if l.open => Act::warn(format!("{n} is in use (mounted, swap, or open): unmount it first")),
                            Some(l) => Act::Form { title: format!(" Remove logical volume {n} "), tag: "lvm-lv-rm", fields: vec![Field::new("Type to confirm", "", &format!("type {} to go ahead: everything on it is gone, for good", l.name))] },
                            None => Act::None,
                        };
                    }
                    if let Some(n) = key.strip_prefix("vg:") {
                        return match self.vols.0.iter().find(|g| g.name == n) {
                            Some(g) => Act::plan(volumes::vg_remove_plan(g, &self.vols.3)),
                            None => Act::None,
                        };
                    }
                    if let Some(n) = key.strip_prefix("pv:") {
                        return match self.vols.3.iter().find(|p| p.name == n) {
                            Some(p) => Act::plan(volumes::pv_remove_plan(p)),
                            None => Act::None,
                        };
                    }
                    Act::info("select a logical volume, an empty volume group or an unused physical volume")
                }
                KeyCode::Char('n') => Act::Form {
                    title: " New swap file ".into(),
                    tag: "swap",
                    fields: vec![Field::new("Path", "/swapfile", "where the file goes (on ext4, XFS or btrfs)"), Field::new("Size", "2G", "such as 2G or 512M")],
                },
                _ => Act::None,
            };
        }
        match k.code {
            KeyCode::Enter if self.sub == 2 => {
                if let Some(r) = self.table.selected()
                    && r.cells[0].ends_with('/')
                {
                    self.dir = format!("{}/{}", self.dir.trim_end_matches('/'), r.key);
                    self.table = TableView::default();
                    self.rescan();
                }
            }
            // the selected file or directory: details, permissions, owner, SELinux context
            KeyCode::Char(c @ ('i' | 'p' | 'o' | 'r')) if self.sub == 2 => {
                use crate::sys::fileperm;
                let Some(name) = self.table.selected().map(|r| r.key.clone()).filter(|k| !k.starts_with('(')) else { return Act::info("select a file or directory") };
                let path = format!("{}/{name}", self.dir.trim_end_matches('/'));
                let i = match fileperm::info(&path) {
                    Ok(i) => i,
                    Err(e) => return Act::warn(e),
                };
                return match c {
                    'i' => {
                        let w = 14;
                        Act::Detail(path, fileperm::describe(&i).into_iter().map(|(k, v)| kvw(&k, v, w, FG)).collect())
                    }
                    'p' => {
                        let f = vec![Field::new("Mode", format!("{:04o}", i.mode), &format!("octal, now {} : 644 a file, 755 a program or a directory, 600 a secret, 2775 a shared directory", fileperm::mode_string(i.mode)))];
                        self.perm = Some(i.clone());
                        Act::Form { title: format!(" Permissions of {path} "), fields: f, tag: "perm" }
                    }
                    'o' => {
                        let f = vec![Field::new("Owner", i.owner.clone(), "an account name or a number"), Field::new("Group", i.group.clone(), "a group name or a number")];
                        self.perm = Some(i.clone());
                        Act::Form { title: format!(" Owner of {path} "), fields: f, tag: "owner" }
                    }
                    _ => Act::plan(fileperm::restorecon_plan(&i)),
                };
            }
            KeyCode::Backspace if self.sub == 2 => {
                // at the top of the file system already: say so rather than do nothing
                if storage::parent(&self.dir) == self.dir {
                    return Act::info(format!("{} is the top: Mounts lists the other file systems", self.dir));
                }
                let from = self.dir.rsplit('/').next().unwrap_or("").to_string();
                self.dir = storage::parent(&self.dir);
                self.table = TableView::default();
                self.rescan();
                self.table.select_key(&from);
            }
            KeyCode::Enter if self.sub == 0 => {
                if let Some(r) = self.table.selected() {
                    self.dir = r.key.clone();
                    self.sub = 2;
                    self.table = TableView::default();
                    self.rescan();
                }
            }
            _ => {}
        }
        Act::None
    }

    /// The tabs.
    fn tabs(&self) -> &'static [&'static str] {
        &SUBS
    }

    /// The tab shown.
    fn tab(&self) -> usize {
        self.sub
    }

    /// Show tab `i`.
    fn set_tab(&mut self, i: usize, _sh: &Shared) -> Act {
        self.sub = i;
        self.table = TableView::default();
        self.read_part(i, _sh.distro.family);
        if i == DISKS {
            self.disks.activate();
            return Act::None;
        }
        if i == HEALTH {
            self.health.activate();
            return Act::None;
        }
        if self.sub == 2 && self.entries.is_empty() {
            self.rescan();
        } else {
            self.rebuild();
        }
        Act::None
    }

    /// A change finished: read everything again, the volumes too when shown.
    fn applied(&mut self, sh: &Shared) {
        self.watch_until = crate::util::now_epoch() + 15;
        self.activate(sh);
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("Enter", "what uses the space"), ("M", "remount (a share reconnects)"), ("R", "read again")],
            2 if crate::sys::fileperm::selinux_on() => vec![("Enter", "open"), ("Backspace", "up"), ("i", "details"), ("p", "permissions"), ("o", "owner"), ("r", "restore SELinux context")],
            2 => vec![("Enter", "open"), ("Backspace", "up"), ("i", "details"), ("p", "permissions"), ("o", "owner")],
            3 => vec![("n", "add"), ("x", "remove"), ("e", "edit the file"), ("m", "mount/unmount"), ("R", "read again")],
            VOLUMES => vec![("P", "new physical volume"), ("g", "new group"), ("a", "add to group"), ("l", "new logical volume"), ("e", "extend volume"), ("x", "remove"), ("n", "new swap file")],
            DISKS => self.disks.hints(),
            HEALTH => self.health.hints(),
            AUTOMOUNT => vec![("n", "new automount directory"), ("a", "add a share"), ("d", "direct mount"), ("x", "remove"), ("e", "edit the file"), ("s", "start autofs")],
            BACKUPS => vec![("r", "run now"), ("t", "timer on/off"), ("l", "log"), ("e", "edit its file"), ("i", "details")],
            SHARES => vec![("n", "export over NFS"), ("s", "share with Samba"), ("m", "mount a share"), ("M", "reconnect a mount"), ("p", "Samba password"), ("x", "remove the panel's"), ("e", "edit its file"), ("R", "read again"), ("Enter", "details")],
            NETDISKS => vec![("n", "connect an NBD export"), ("s", "log in to an iSCSI target"), ("c", "connect / log in now"), ("d", "disconnect / log out for now"), ("x", "disconnect / log out and forget"), ("b", "at boot on/off"), ("R", "read again")],
            BTRFS => vec![("c", "scrub"), ("s", "cancel the scrub"), ("b", "balance"), ("n", "new snapshot"), ("x", "delete a snapshot"), ("z", "reset error counters"), ("i", "details")],
            RAID => vec![("c", "check"), ("p", "repair"), ("s", "stop it"), ("x", "take a member out"), ("a", "add a disk"), ("w", "record in mdadm.conf"), ("m", "start the monitor"), ("S", "check on a schedule"), ("e", "edit mdadm.conf"), ("i", "details")],
            _ => vec![],
        }
    }

    /// The current table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        match self.sub {
            DISKS => Some(&mut self.disks.table),
            HEALTH => Some(&mut self.health.table),
            _ => Some(&mut self.table),
        }
    }

    /// The fstab form has /etc/fstab behind it.
    fn form_file(&self, tag: &str) -> bool {
        tag == "fstab"
    }

    /// Edit file in the fstab form: /etc/fstab in the editor.
    fn form_edit(&mut self, _tag: &str, _sh: &Shared) -> Act {
        Act::Edit { path: "/etc/fstab".into(), initial: None }
    }

    /// The fstab form: the plan that adds the entry (and mounts it, unless Mount now is no).
    fn form(&mut self, tag: &str, v: Vec<String>, sh: &Shared) -> Result<Act, String> {
        if tag == "perm" || tag == "owner" {
            let i = self.perm.clone().ok_or("the file is no longer selected")?;
            let get = |n: usize| v.get(n).map(String::as_str).unwrap_or("");
            return if tag == "perm" { crate::sys::fileperm::chmod_plan(&i, get(0)) } else { crate::sys::fileperm::chown_plan(&i, get(0), get(1)) }.map(Act::Confirm);
        }
        if tag == "af-point" || tag == "af-share" {
            use crate::sys::autofs;
            let ctx = Ctx::system(sh.distro.family);
            let g = |n: usize| v.get(n).map(String::as_str).unwrap_or("");
            return if tag == "af-point" { autofs::add_point_plan(&ctx, &self.autofs, g(0), g(1), g(2)) } else { autofs::add_entry_plan(&ctx, &self.autofs, self.af_point.as_ref(), g(0), g(2), g(1)) }.map(Act::Confirm);
        }
        if tag.starts_with("disk-") {
            return self.disks.form(tag, &v, &Ctx::system(sh.distro.family));
        }
        if tag.starts_with("nd-") {
            return self.netdisk_form(tag, &v, sh);
        }
        if tag.starts_with("sh-") {
            return self.share_form(tag, &v, sh);
        }
        if tag.starts_with("btrfs-") {
            use crate::sys::btrfs;
            let (uuid, target) = self.btr_for.clone().ok_or("the file system is no longer selected")?;
            let f = self.btr.filesystems.iter().find(|f| f.uuid == uuid).cloned().ok_or("the file system is no longer mounted")?;
            let get = |n: usize| v.get(n).map(|x| x.trim().to_string()).unwrap_or_default();
            return match tag {
                "btrfs-balance" => btrfs::balance_plan(&f, get(0).parse().map_err(|_| "a percentage".to_string())?),
                "btrfs-snapshot" => btrfs::snapshot_plan(&f, &get(0), &get(1)),
                "btrfs-delete" => {
                    let short = target.rsplit('/').next().unwrap_or("").to_string();
                    if get(0) != short {
                        return Err(format!("type {short} exactly to confirm"));
                    }
                    btrfs::delete_plan(&f, &target)
                }
                "btrfs-reset" => {
                    if get(0) != f.name() {
                        return Err(format!("type {} exactly to confirm", f.name()));
                    }
                    btrfs::reset_plan(&f)
                }
                _ => return Ok(Act::None),
            }
            .map(Act::Confirm);
        }
        if tag == "raid-add" {
            use crate::sys::mdraid;
            let ctx = Ctx::system(sh.distro.family);
            let name = self.raid_for.clone().ok_or("the array is no longer selected")?;
            let a = mdraid::find(&self.raid, &name)?.clone();
            let dev = v.first().map(|d| d.split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default();
            let typed = v.get(1).map(|t| t.trim().to_string()).unwrap_or_default();
            let short = dev.rsplit('/').next().unwrap_or("").to_string();
            if typed != short && typed != dev {
                return Err(format!("type {short} exactly to confirm"));
            }
            return mdraid::add_plan(&ctx, &self.raid, &a, &dev).map(Act::Confirm);
        }
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        use crate::sys::volumes;
        // LVM: the volume group a form is for is the selected row's
        if tag.starts_with("lvm-") {
            use crate::sys::volumes;
            let key = self.table.selected().map(|r| r.key.clone()).unwrap_or_default();
            let (vgs, lvs, _, pvs) = &self.vols;
            return match tag {
                "lvm-pv" => {
                    let dev = get(0).trim().to_string();
                    if dev.is_empty() {
                        return Err("Device: a disk or partition, such as /dev/sdb or /dev/sdb1 (Disks lists them)".into());
                    }
                    if !volumes::is_block(&dev) {
                        return Err(format!("{dev} isn't a block device here (Disks lists them)"));
                    }
                    volumes::pv_create_plan(&dev, &volumes::device_use(&dev), pvs)
                }
                "lvm-vg" => volumes::vg_create_plan(get(0).trim(), &get(1).split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>(), pvs, vgs),
                "lvm-extend" => volumes::vg_extend_plan(&self.vg_of(&key).unwrap_or_default(), get(0).trim(), pvs),
                "lvm-lv" => {
                    let vg_name = self.vg_of(&key).or_else(|| vgs.first().map(|g| g.name.clone())).unwrap_or_default();
                    let vg = vgs.iter().find(|g| g.name == vg_name).ok_or("the volume group is gone")?;
                    let size = if get(1).trim().eq_ignore_ascii_case("all") { None } else { Some(volumes::parse_size(get(1).trim()).ok_or("Size: such as 10G or 500M, or all")?) };
                    volumes::lv_create_plan(vg, get(0).trim(), size, lvs)
                }
                "lvm-lv-rm" => {
                    let n = key.strip_prefix("lv:").unwrap_or("");
                    let lv = lvs.iter().find(|l| format!("{}/{}", l.vg, l.name) == n).ok_or("the logical volume is gone")?;
                    if get(0).trim() != lv.name {
                        return Err(format!("type {} exactly to confirm", lv.name));
                    }
                    volumes::lv_remove_plan(lv, lvs)
                }
                _ => return Ok(Act::None),
            }
            .map(Act::Confirm);
        }
        if tag == "grow" {
            let key = self.table.selected().map(|r| r.key.clone()).unwrap_or_default();
            let lv = key.strip_prefix("lv:").and_then(|n| self.vols.1.iter().find(|l| format!("{}/{}", l.vg, l.name) == n)).ok_or("the volume is no longer selected")?;
            let vg = self.vols.0.iter().find(|g| g.name == lv.vg).ok_or("its volume group wasn't found")?;
            let add = volumes::parse_size(&get(0)).ok_or("Add: a size such as 5G or 500M")?;
            return volumes::grow_plan(lv, vg, add, &volumes::fs_on(lv)).map(Act::Confirm);
        }
        if tag == "swap" {
            let path = get(0).trim().to_string();
            let size = volumes::parse_size(&get(1)).ok_or("Size: such as 2G or 512M")?;
            let dir = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/").to_string();
            let fstype = crate::util::run(&["findmnt", "-no", "FSTYPE", "-T", &dir]).out.trim().to_string();
            return volumes::swapfile_plan(&Ctx::system(sh.distro.family), &path, size, &fstype).map(Act::Confirm);
        }
        let now = match get(4).to_ascii_lowercase().as_str() {
            "yes" | "y" | "" => true,
            "no" | "n" => false,
            a => return Err(format!("Mount now is yes or no, not {a:?}")),
        };
        Ok(Act::Confirm(manage::fstab_add(&Ctx::system(sh.distro.family), &get(0), &get(1), &get(2), &get(3), now)?))
    }

    /// The editor closed on /etc/fstab: the plan that writes it after checking it.
    fn edited(&mut self, path: &str, content: String, existed: bool, sh: &Shared) -> Act {
        if path != "/etc/fstab" {
            // an autofs file: written 0644 (an executable map would be run as a program), checked
            // by nothing (automount -m accepts anything), and re-read by a running autofs
            let mut p = crate::sys::confedit::plan(path, &content, existed);
            if let Some(crate::engine::Step::Write { mode, .. }) = p.steps.first_mut() {
                *mode = 0o644;
            }
            if self.autofs.active {
                p.after.push(crate::engine::owned(&["systemctl", "reload", "autofs"]));
            }
            p.notes.push("autofs takes lines it can't read without a word: Automount shows what it made of them afterwards".into());
            return Act::Confirm(p);
        }
        Act::Confirm(manage::fstab_edit(&Ctx::system(sh.distro.family), &content))
    }
}

/// The RAID tab's detail pane for an array (and the member selected): its state in full, what
/// it is doing, each member, and what watches and checks it.
fn raid_detail(a: &crate::sys::mdraid::Array, member: Option<&str>, st: &crate::sys::mdraid::State) -> Vec<ratatui::text::Line<'static>> {
    use ratatui::text::Line;
    let mut v = vec![
        Line::from(format!("{} ({}), {}: {}", a.dev, a.level, fmt_bytes(a.size), a.health())),
        Line::from(format!("Name {} · UUID {} · metadata {}", if a.label.is_empty() { "-" } else { &a.label }, if a.uuid.is_empty() { "-" } else { &a.uuid }, if a.metadata.is_empty() { "-" } else { &a.metadata })),
        Line::from(format!("Kernel state {} · {} of {} members · can lose {} · action {}", a.state, a.raid_disks.saturating_sub(a.degraded), a.raid_disks, a.tolerates(), if a.action.is_empty() { "-" } else { &a.action })),
    ];
    if a.mismatch > 0 {
        v.push(Line::from(format!("The last check found {} sectors whose copies differ (p repairs them: one copy wins)", a.mismatch)));
    }
    v.push(Line::from(""));
    for m in &a.members {
        let mark = if Some(m.name.as_str()) == member { "▸" } else { " " };
        v.push(Line::from(format!("{mark} {:<14} {:<11} {:<8} {}{}", m.dev, m.role(), m.slot.map(|s| format!("slot {s}")).unwrap_or_default(), m.state, if m.errors > 0 { format!(" · {} read errors corrected", m.errors) } else { String::new() })));
    }
    v.push(Line::from(""));
    v.push(Line::from(format!("{} {}", st.conf, if a.in_conf { "names it" } else if st.conf_exists { "doesn't name it (w records it)" } else { "doesn't exist (w writes it)" })));
    v.push(Line::from(format!("Monitor: {}", st.monitor.as_deref().unwrap_or("none runs (m starts mdadm's monitor)"))));
    v.push(Line::from(format!("Scheduled check: {}", st.scrub.as_deref().unwrap_or("none (S sets one up)"))));
    v.push(Line::from(""));
    v.push(Line::from("Every change is previewed and can be rolled back: a member taken out is added back, a disk added is taken out again, a check is stopped."));
    v
}

/// The Btrfs tab's detail pane: space in full, each device with its counters, the last scrub,
/// and the selected subvolume.
/// What was looked for, when no backup job was found.
fn backup_detail_none() -> Vec<ratatui::text::Line<'static>> {
    use ratatui::text::Line;
    let mut v = vec![Line::from("No backup job was found. Looked for:"), Line::from("")];
    v.push(Line::from("  systemd services (in /etc/systemd/system, /run, /usr/local/lib, /usr/lib and /lib) whose command, or the script it runs, calls"));
    v.push(Line::from(format!("  {},", crate::sys::backups::TOOLS.iter().map(|t| t.bin).collect::<Vec<_>>().join(", "))));
    v.push(Line::from("  or whose name says backup; and their timers"));
    v.push(Line::from("  cron lines in /etc/crontab, /etc/cron.d and users' crontabs, and scripts in /etc/cron.hourly, daily, weekly and monthly, that do"));
    v.push(Line::from(""));
    v.push(Line::from("A machine can still be backed up from outside: a hypervisor's backups, or a backup server that pulls over SSH."));
    v.push(Line::from("Services › Scheduled makes a timer for a backup command (restic, borg...)."));
    v
}

/// A backup job's details.
fn backup_detail(j: &crate::sys::backups::Job, st: &crate::sys::backups::State) -> Vec<ratatui::text::Line<'static>> {
    use crate::sys::backups::Kind;
    use ratatui::text::Line;
    let now = crate::util::now_epoch();
    let when = |t: Option<u64>| t.map(|t| format!("{} ({} ago)", crate::util::fmt_local(t as i64), crate::util::fmt_duration(now.saturating_sub(t)))).unwrap_or_else(|| "none on record".into());
    let mut v = Vec::new();
    let (_, why) = j.health(now);
    v.push(Line::from(format!("{}: {why}", j.name)));
    v.push(Line::from(format!("Tool: {} ({})", j.tool, match j.kind {
        Kind::Backup => "copies the data",
        Kind::Snapshot => "snapshots on this machine: not a backup by itself",
        Kind::Agent => "an agent: a backup server schedules and runs the backups",
    })));
    v.push(Line::from(""));
    if !j.service.is_empty() {
        v.push(Line::from(format!("Service: {} ({})", j.service, j.file)));
        v.push(Line::from(if j.timer.is_empty() { "Timer: none".to_string() } else { format!("Timer: {}{}", j.timer, if j.scheduled { ", on" } else { ", off" }) }));
    } else {
        v.push(Line::from(format!("Cron: {}{}", j.file, if j.user.is_empty() { String::new() } else { format!(", as {}", j.user) })));
    }
    v.push(Line::from(format!("Command: {}", j.command)));
    v.push(Line::from(format!("Schedule: {}{}", if j.schedule.is_empty() { "-" } else { &j.schedule }, j.every.map(|e| format!(" (every {})", crate::util::fmt_duration(e))).unwrap_or_default())));
    if !j.off.is_empty() {
        v.push(Line::from(format!("Not running by itself: {}", j.off)));
    }
    if !j.note.is_empty() {
        v.push(Line::from(format!("Note: {}", j.note)));
    }
    v.push(Line::from(""));
    v.push(Line::from(format!("Last success: {}", when(j.last_ok))));
    if j.last_fail.is_some() {
        v.push(Line::from(format!("Last failure: {}{}", when(j.last_fail), if j.fail_result.is_empty() { String::new() } else { format!(" ({})", j.fail_result) })));
    }
    if j.last_start.is_some() {
        v.push(Line::from(format!("Last start: {}", when(j.last_start))));
    }
    if let Some(n) = j.next {
        v.push(Line::from(format!("Next run: {}", crate::util::fmt_local(n as i64))));
    }
    v.push(Line::from(""));
    if j.dests.is_empty() {
        v.push(Line::from(format!("Where to: {}", j.where_to())));
    }
    for d in &j.dests {
        v.push(Line::from(format!("Where to: {} ({})", d.target, d.place.text())));
    }
    for c in &j.configs {
        v.push(Line::from(format!("Configuration: {c}")));
    }
    v.push(Line::from(""));
    v.push(Line::from(if !j.service.is_empty() {
        if st.journal { "Results: systemd's journal (its success and failure messages for the unit)".to_string() } else { "Results: systemd's journal, which needs root".to_string() }
    } else if j.tool == "rsnapshot" {
        "Results: cron keeps none; the last success is the time of rsnapshot's newest snapshot directory".to_string()
    } else {
        "Results: cron keeps none; the last start is cron's own log line".to_string()
    }));
    v
}

fn btrfs_detail(f: &crate::sys::btrfs::Fs, sub: Option<&crate::sys::btrfs::Subvol>) -> Vec<ratatui::text::Line<'static>> {
    use ratatui::text::Line;
    let sp = |n: &str, s: &crate::sys::btrfs::Space| format!("{n:<9} {} used of {} allocated ({:.0}%), {} on disk", fmt_bytes(s.used), fmt_bytes(s.total), s.fill() * 100.0, fmt_bytes(s.disk_total));
    let mut v = vec![
        Line::from(format!("{} · UUID {}", f.name(), f.uuid)),
        Line::from(format!("Mounted: {}", f.mounts.iter().map(|(m, s)| format!("{m} (subvolume {s})")).collect::<Vec<_>>().join(", "))),
        Line::from(""),
        Line::from(format!("Size {} · allocated {} · unallocated {} · global reserve {}", fmt_bytes(f.size), fmt_bytes(f.allocated), fmt_bytes(f.unallocated), fmt_bytes(f.global_rsv))),
        Line::from(sp("Data", &f.data)),
        Line::from(sp("Metadata", &f.metadata)),
        Line::from(sp("System", &f.system)),
    ];
    if let Some((_, what)) = f.space_trouble() {
        v.push(Line::from(format!("! {what}")));
    }
    v.push(Line::from(""));
    for d in &f.devices {
        let errs: Vec<String> = d.errors.iter().map(|(k, n)| format!("{k} {n}")).collect();
        v.push(Line::from(format!("Device {} {} {}{}: {}", d.devid, if d.path.is_empty() { "?" } else { &d.path }, fmt_bytes(d.size), if d.missing { " MISSING" } else { "" }, errs.join(", "))));
    }
    v.push(Line::from(""));
    v.push(Line::from(match f.scrub.status.as_str() {
        "" => "Scrub: unknown (btrfs scrub status needs root)".to_string(),
        "never" => "Scrub: never (c starts one; btrfs-scrub(8) recommends a month between scrubs)".to_string(),
        s => format!("Scrub: {s}, started {}: {}{}", f.scrub.started, f.scrub.summary, if f.scrub.corrected + f.scrub.uncorrectable > 0 { format!(" (corrected {}, uncorrectable {})", f.scrub.corrected, f.scrub.uncorrectable) } else { String::new() }),
    }));
    if !f.balance.is_empty() {
        v.push(Line::from(f.balance.clone()));
    }
    if let Some(s) = sub {
        v.push(Line::from(""));
        v.push(Line::from(format!("{} {} (id {}){}{}", if s.snapshot { "Snapshot" } else { "Subvolume" }, s.path, s.id, if s.readonly { ", read-only" } else { "" }, if s.created.is_empty() { String::new() } else { format!(", made {}", s.created) })));
        v.push(Line::from(if s.at.is_empty() { "not reachable through what is mounted".to_string() } else { format!("at {}", s.at) }));
    }
    v
}

/// The plan that mounts a mounted file system again in place: a network share is reconnected
/// (unmounted and mounted from /etc/fstab, [`crate::sys::shares::remount_plan`]), a local one
/// remounted with /etc/fstab's options ([`manage::remount_plan`]).
pub fn remount_act(target: &str, fstype: &str, options: &str, sh: &Shared) -> Act {
    let ctx = Ctx::system(sh.distro.family);
    if crate::sys::storage::is_network(fstype) {
        let st = crate::sys::shares::read(&ctx);
        if st.mounts.iter().any(|m| m.target == target) {
            return Act::plan(crate::sys::shares::remount_plan(&st, target));
        }
        return Act::warn(format!("{target} ({fstype}) is a network file system the panel doesn't manage: unmount and mount it again yourself"));
    }
    Act::plan(manage::remount_plan(target, fstype, options, &manage::fstab_now()))
}
