// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Storage > Disks: each disk drawn as a bar of its partitions and free space, coloured by file
//! system, with a list below to pick from; and the changes on a disk that isn't in use (see
//! sys::disks): a partition table, a partition in free space, a file system, deleting a
//! partition, mounting and unmounting.

use std::collections::HashMap;

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::{Act, Field, Loader};
use crate::security::Ctx;
use crate::sys::disks::{self, Snapshot};
use crate::ui::*;
use crate::util::fmt_bytes;

/// What a row of the list is.
#[derive(Clone, Debug, PartialEq)]
enum Item {
    /// A whole disk (its index in `devs`).
    Disk(usize),
    /// A partition: the disk, the partition's place in the disk's children, its number.
    Part(usize, usize, u32),
    /// Free space on a disk: the disk, the start and length in sectors.
    Free(usize, u64, u64),
}

/// What was read: the disks, their tables, and what is in use on each.
#[derive(Default)]
pub struct Disks {
    /// The latest snapshot.
    snap: Snapshot,
    /// Reads it in the background (lsblk, sfdisk and blkid per disk).
    loader: Loader<Snapshot>,
    /// The list under the map.
    pub table: TableView,
    /// What each row of the list is, by its key.
    items: HashMap<String, Item>,
    /// The row a form was opened for.
    target: Option<Item>,
}

/// A file system's colour on the map.
fn fs_color(fs: &str) -> Color {
    match fs {
        "ext4" | "ext3" | "ext2" => GREEN,
        "xfs" => CYAN,
        "btrfs" => PURPLE,
        "vfat" | "exfat" | "ntfs" => YELLOW,
        "swap" => RED,
        "" => DIM,
        _ => ACCENT,
    }
}

impl Disks {
    /// Read the disks again, in the background.
    pub fn activate(&mut self) {
        if self.loader.fresh() {
            return;
        }
        self.loader.start(disks::snapshot);
    }

    /// Whether something is being read or tested.
    pub fn busy(&self) -> bool {
        self.loader.busy()
    }

    /// Take in what was read and rebuild the list.
    pub fn poll(&mut self) {
        if let Some(s) = self.loader.poll() {
            self.snap = s;
            self.rebuild();
        }
    }

    /// One row per disk, then its partitions and free stretches in disk order.
    fn rebuild(&mut self) {
        let mut rows = Vec::new();
        self.items.clear();
        for (di, d) in self.snap.devs.iter().enumerate() {
            let t = self.snap.tables.get(di).cloned().flatten();
            let in_use = !self.snap.busy[di].is_empty();
            let k = format!("disk:{}", d.path);
            self.items.insert(k.clone(), Item::Disk(di));
            rows.push(
                TRow::new(k, vec![d.name.clone(), "disk".into(), fmt_bytes(d.size), t.as_ref().map_or_else(|| if !self.snap.sfdisk { "unknown: no sfdisk (the fdisk package)".into() } else if d.fstype.is_empty() { "no table".into() } else { format!("{} (whole disk)", d.fstype) }, |t| t.label.clone()), d.model.clone(), d.mounts.join(", "), if in_use { self.snap.busy[di].iter().map(|(_, w)| w.join("; ")).next().unwrap_or_default() } else { "free to change".into() }])
                    .color(0, ACCENT)
                    .color(6, if in_use { YELLOW } else { GREEN }),
            );
            // partitions and free space by their start on the disk
            let mut segs: Vec<(u64, Item)> = Vec::new();
            if let Some(t) = &t {
                for p in &t.parts {
                    let ci = d.children.iter().position(|c| c.path == p.node);
                    let num = disks::part_number(&p.node);
                    if let Some(ci) = ci {
                        segs.push((p.start, Item::Part(di, ci, num)));
                    }
                }
                for (s, l) in disks::free_space(t) {
                    segs.push((s, Item::Free(di, s, l)));
                }
            }
            segs.sort_by_key(|(s, _)| *s);
            for (_, it) in segs {
                match &it {
                    Item::Part(_, ci, num) => {
                        let c = &d.children[*ci];
                        let busy = self.snap.busy[di].iter().find(|(p, _)| *p == c.path).map(|(_, w)| w.join("; ")).unwrap_or_default();
                        let k = format!("part:{}", c.path);
                        self.items.insert(k.clone(), it.clone());
                        rows.push(
                            TRow::new(k, vec![format!("  {} ({num})", c.name), "partition".into(), fmt_bytes(c.size), if c.fstype.is_empty() { "-".into() } else { c.fstype.clone() }, c.label.clone(), c.mounts.join(", "), busy])
                                .color(3, fs_color(&c.fstype))
                                .color(6, YELLOW),
                        );
                    }
                    Item::Free(_, s, l) => {
                        let sector = t.as_ref().map_or(512, |t| t.sector);
                        let k = format!("free:{}:{s}", d.path);
                        self.items.insert(k.clone(), it.clone());
                        rows.push(TRow::new(k, vec!["  free space".into(), "unallocated".into(), fmt_bytes(l * sector), String::new(), String::new(), String::new(), "n: new partition".into()]).color(0, DIM).color(6, DIM));
                    }
                    Item::Disk(_) => {}
                }
            }
        }
        self.table.set_rows(rows);
    }

    /// The selected row's item.
    fn selected(&self) -> Option<Item> {
        self.table.selected().and_then(|r| self.items.get(&r.key).cloned())
    }

    /// The map above the list: per disk a name line and a bar of its partitions and free space,
    /// the selected one bright; then the list.
    pub fn draw(&mut self, f: &mut Frame, area: Rect) {
        if self.snap.devs.is_empty() {
            placeholder(f, area, "Disks", &if self.loader.busy() { format!("{} reading the disks…", spinner()) } else { "no disks found (lsblk lists none)".into() }, MUTED);
            return;
        }
        let map_h = (self.snap.devs.len() as u16 * 3 + 1).min(area.height / 2);
        let [map, list] = Layout::vertical([Constraint::Length(map_h), Constraint::Min(5)]).areas(area);
        let sel = self.selected();
        let w = map.width.saturating_sub(4) as u64;
        let mut lines: Vec<Line> = Vec::new();
        for (di, d) in self.snap.devs.iter().enumerate() {
            let t = self.snap.tables.get(di).cloned().flatten();
            lines.push(Line::from(vec![Span::styled(format!("  {} ", d.name), bold(ACCENT)), Span::styled(format!("{}  {}  {}", fmt_bytes(d.size), t.as_ref().map_or("no partition table", |t| t.label.as_str()), d.model), fg(MUTED))]));
            // segments in disk order, each at least one column wide
            let sector = t.as_ref().map_or(512, |t| t.sector);
            let total = (d.size / sector).max(1);
            let mut segs: Vec<(u64, u64, Color, String, bool)> = Vec::new();
            if let Some(t) = &t {
                for p in &t.parts {
                    let c = d.children.iter().find(|c| c.path == p.node);
                    let is_sel = matches!(&sel, Some(Item::Part(sd, ci, _)) if *sd == di && d.children.get(*ci).is_some_and(|x| x.path == p.node));
                    let label = c.map(|c| format!("{} {}", c.name, if c.mounts.is_empty() { c.fstype.clone() } else { c.mounts.join(",") })).unwrap_or_default();
                    segs.push((p.start, p.size, c.map_or(DIM, |c| fs_color(&c.fstype)), label, is_sel));
                }
                for (s, l) in disks::free_space(t) {
                    let is_sel = matches!(&sel, Some(Item::Free(sd, fs, _)) if *sd == di && *fs == s);
                    segs.push((s, l, BORDER, "free".into(), is_sel));
                }
            } else {
                // no table: blank, or a file system (or LVM, swap...) on the whole disk
                let (color, label) = if d.fstype.is_empty() { (BORDER, "unpartitioned".to_string()) } else { (fs_color(&d.fstype), format!("{} {}", d.fstype, d.mounts.join(","))) };
                segs.push((0, total, color, label, matches!(&sel, Some(Item::Disk(sd)) if *sd == di)));
            }
            segs.sort_by_key(|s| s.0);
            let mut spans = vec![Span::raw("  ")];
            for (_, len, color, label, is_sel) in segs {
                let cols = ((len as u128 * w as u128 / total as u128) as usize).max(1);
                let text: String = format!(" {label}").chars().take(cols).collect();
                let pad = cols.saturating_sub(text.chars().count());
                let style = if is_sel { Style::new().fg(BG).bg(FG) } else { Style::new().fg(BG).bg(color) };
                spans.push(Span::styled(format!("{text}{}", " ".repeat(pad)), style));
                spans.push(Span::styled("▏", fg(BG)));
            }
            lines.push(Line::from(spans));
            lines.push(Line::from(""));
        }
        f.render_widget(Paragraph::new(lines).block(block("Disks", false)), map);
        self.table.render(
            f,
            list,
            "Disks and partitions (t: new table · n: new partition · f: format · d: delete · m/u: mount, unmount)",
            &["DEVICE", "KIND", "SIZE", "FS / TABLE", "LABEL / MODEL", "MOUNTED AT", "IN USE"],
            &[Constraint::Length(22), Constraint::Length(12), Constraint::Length(10), self.table.widest(3, 12, 20), Constraint::Length(20), Constraint::Length(22), Constraint::Min(20)],
            true,
        );
    }

    /// The keys: t, n, f, d, m, u, r.
    pub fn key(&mut self, k: KeyEvent) -> Act {
        if self.table.nav(k.code) {
            return Act::None;
        }
        let Some(it) = self.selected() else { return Act::None };
        let s = &self.snap;
        let confirm = |name: &str| Field::new("Type to confirm", "", &format!("type {name} to go ahead"));
        match (k.code, &it) {
            (KeyCode::Char('t' | 'n' | 'd'), _) if !s.sfdisk => Act::warn(disks::NO_SFDISK),
            (KeyCode::Char('r'), _) => {
                self.activate();
                Act::work("reading the disks again")
            }
            (KeyCode::Char('t'), Item::Disk(di)) => {
                let d = &s.devs[*di];
                if let Some((p, why)) = s.busy[*di].first() {
                    return Act::warn(format!("{p} is in use ({}): a new table on {} is refused", why.join("; "), d.path));
                }
                self.target = Some(it.clone());
                Act::Form { title: format!(" New partition table on {} ", d.path), tag: "disk-table", fields: vec![Field::choice("Table", "gpt", &["gpt", "dos"], "gpt for anything new; dos (MBR) only for old firmware"), confirm(&d.name)] }
            }
            (KeyCode::Char('n'), Item::Free(di, _, len)) => {
                let d = &s.devs[*di];
                let sector = s.tables[*di].as_ref().map_or(512, |t| t.sector);
                self.target = Some(it.clone());
                Act::Form {
                    title: format!(" New partition on {} ", d.path),
                    tag: "disk-part",
                    fields: vec![Field::new("Size", "", &format!("such as 20G or 500M; empty for all of it ({})", fmt_bytes(len * sector))), Field::choice("Kind", "linux", &["linux", "swap", "efi"], "linux for any Linux file system; efi for an EFI system partition")],
                }
            }
            (KeyCode::Char('n'), Item::Disk(di)) if s.tables[*di].is_none() => Act::info("this disk has no partition table yet: t makes one"),
            (KeyCode::Char('f'), Item::Part(di, ci, _)) => {
                let p = &s.devs[*di].children[*ci];
                self.target = Some(it.clone());
                let fs: Vec<&str> = disks::FILESYSTEMS.iter().copied().filter(|f| crate::util::which(&if *f == "swap" { "mkswap".to_string() } else { format!("mkfs.{f}") }) && disks::kernel_mounts(f)).collect();
                Act::Form { title: format!(" Make a file system on {} ", p.path), tag: "disk-format", fields: vec![Field::choice("File system", "ext4", &fs, "ext4: the usual; xfs: large files; btrfs: snapshots; vfat: shared with other systems"), Field::new("Label", "", "optional"), confirm(&p.name)] }
            }
            (KeyCode::Char('d'), Item::Part(di, ci, _)) => {
                let p = &s.devs[*di].children[*ci];
                self.target = Some(it.clone());
                Act::Form { title: format!(" Delete partition {} ", p.path), tag: "disk-delete", fields: vec![confirm(&p.name)] }
            }
            (KeyCode::Char('m'), Item::Part(di, ci, _)) => {
                let p = &s.devs[*di].children[*ci];
                if p.fstype.is_empty() || p.fstype == "swap" {
                    return Act::info("format it first (f): there is no file system to mount");
                }
                self.target = Some(it.clone());
                Act::Form {
                    title: format!(" Mount {} ", p.path),
                    tag: "disk-mount",
                    fields: vec![Field::new("Mount point", format!("/mnt/{}", if p.label.is_empty() { &p.name } else { &p.label }), "an absolute path (made if missing)"), Field::new("Options", "defaults,nofail", "comma-separated"), Field::check("At boot too", true, "add it to /etc/fstab (by UUID)")],
                }
            }
            (KeyCode::Char('M'), Item::Part(di, ci, _)) => {
                let p = &s.devs[*di].children[*ci];
                match p.mounts.first() {
                    // its options as mounted now (a local file system: no network wait)
                    Some(t) => {
                        let mounts = crate::sys::storage::parse_mountinfo(&crate::util::read("/proc/self/mountinfo"), false);
                        let opts = mounts.into_iter().find(|m| m.target == *t).map(|m| m.options).unwrap_or_default();
                        Act::plan(crate::sys::manage::remount_plan(t, &p.fstype, &opts, &crate::sys::manage::fstab_now()))
                    }
                    None => Act::info("it isn't mounted: m mounts it"),
                }
            }
            (KeyCode::Char('u'), Item::Part(di, ci, _)) => match disks::umount_plan(&s.devs[*di].children[*ci]) {
                Ok(p) => Act::Confirm(p),
                Err(e) if e.ends_with("isn't mounted") => Act::info("it isn't mounted"),
                Err(e) => Act::warn(e),
            },
            _ => Act::None,
        }
    }

    /// The forms' answers.
    pub fn form(&mut self, tag: &str, v: &[String], ctx: &Ctx) -> Result<Act, String> {
        let get = |i: usize| v.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
        let s = &self.snap;
        let need = |typed: String, name: &str| if typed == name { Ok(()) } else { Err(format!("type {name} exactly to confirm")) };
        match (tag, self.target.clone()) {
            ("disk-table", Some(Item::Disk(di))) => {
                let d = &s.devs[di];
                need(get(1), &d.name)?;
                disks::new_table_plan(d, &get(0), &s.busy[di], s.tables[di].is_some()).map(Act::Confirm)
            }
            ("disk-part", Some(Item::Free(di, start, _))) => {
                let t = s.tables[di].as_ref().ok_or("no partition table")?;
                let size = if get(0).is_empty() { 0 } else { crate::sys::volumes::parse_size(&get(0)).ok_or("Size: such as 20G or 500M")? };
                disks::new_part_plan(&s.devs[di], t, start, size, &get(1), &s.busy[di]).map(Act::Confirm)
            }
            ("disk-format", Some(Item::Part(di, ci, _))) => {
                let p = &s.devs[di].children[ci];
                need(get(2), &p.name)?;
                disks::format_plan(p, &get(0), &get(1), &s.busy_of(di, &p.path)).map(Act::Confirm)
            }
            ("disk-delete", Some(Item::Part(di, ci, num))) => {
                let p = &s.devs[di].children[ci];
                need(get(0), &p.name)?;
                disks::delete_part_plan(&s.devs[di], p, num, &s.busy_of(di, &p.path)).map(Act::Confirm)
            }
            ("disk-mount", Some(Item::Part(di, ci, _))) => disks::mount_plan(ctx, &s.devs[di].children[ci], &get(0), &get(1), get(2) == "yes").map(Act::Confirm),
            _ => Ok(Act::None),
        }
    }

    /// The keys, for the bar.
    pub fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.selected() {
            Some(Item::Disk(_)) => vec![("t", "new partition table"), ("r", "read again")],
            Some(Item::Free(..)) => vec![("n", "new partition")],
            Some(Item::Part(..)) => vec![("f", "format"), ("m", "mount"), ("M", "remount"), ("u", "unmount"), ("d", "delete"), ("r", "read again")],
            None => vec![("r", "read again")],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read under way when a partition is made (or any change applied) is read again: its answer
    /// showed the disks as they were before.
    #[test]
    fn a_change_during_a_read_reads_again() {
        let mut d = Disks::default();
        d.loader.start(|| {
            std::thread::sleep(std::time::Duration::from_millis(400));
            Snapshot { sfdisk: true, devs: vec![disks::Dev { name: "before".into(), ..Default::default() }], tables: vec![None], busy: vec![vec![]] }
        });
        crate::app::note_change();
        d.activate();
        while d.loader.busy() {
            std::thread::sleep(std::time::Duration::from_millis(10));
            d.poll();
        }
        assert!(!d.snap.devs.iter().any(|x| x.name == "before"));
    }
}
