// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! Storage: mounts with usage and options, block devices, and a "what uses the space"
//! browser that stays on one filesystem.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};

use crate::app::{Act, Field, Loader, Shared, View};
use crate::security::Ctx;
use crate::sys::manage::{self, Entry};
use crate::sys::storage::{self, Device, Mount};
use crate::ui::*;
use crate::util::fmt_bytes;

/// Mounts, block devices (or why lsblk failed) and the fstab entries, loaded together.
type Snapshot = (Vec<Mount>, Result<Vec<Device>, String>, Vec<Entry>);

/// The sub-views, cycled with v.
const SUBS: [&str; 6] = ["Mounts", "Block devices", "Disk usage", "fstab", "Volumes and swap", "Disks"];
/// LVM and swap.
const VOLUMES: usize = 4;
/// The disk map and partitioning.
const DISKS: usize = 5;

/// The Storage section.
pub struct Storage {
    /// Which sub-view is shown (an index into SUBS).
    sub: usize,
    /// The table of the current sub-view.
    table: TableView,
    /// Loads mounts, devices and fstab in the background.
    loader: Loader<Snapshot>,
    /// Measures the entries of `dir` in the background (name, bytes, is a directory).
    scan: Loader<Vec<(String, u64, bool)>>,
    /// Mounted file systems with usage.
    mounts: Vec<Mount>,
    /// Block devices as a tree, or why they can't be listed.
    devices: Result<Vec<Device>, String>,
    /// The directory the disk usage browser shows.
    dir: String,
    /// Its entries, largest first.
    entries: Vec<(String, u64, bool)>,
    /// /etc/fstab's entries, with whether each is mounted.
    fstab: Vec<Entry>,
    /// Volume groups, logical volumes and swap areas, read when shown.
    vols: (Vec<crate::sys::volumes::Vg>, Vec<crate::sys::volumes::Lv>, Vec<crate::sys::volumes::Swap>),
    /// The Disks tab: the map and the partitioning.
    disks: crate::views::disks::Disks,
}

impl Default for Storage {
    /// Start on Mounts, with the disk usage browser at /.
    fn default() -> Self {
        Storage { sub: 0, table: TableView::default(), loader: Loader::default(), scan: Loader::default(), mounts: vec![], devices: Ok(vec![]), dir: "/".into(), entries: vec![], fstab: vec![], vols: Default::default(), disks: Default::default() }
    }
}

impl Storage {
    /// Refill the table of the current sub-view.
    fn rebuild(&mut self) {
        let rows = match self.sub {
            VOLUMES => {
                let (vgs, lvs, swaps) = &self.vols;
                let mut v: Vec<TRow> = Vec::new();
                for g in vgs {
                    v.push(TRow::new(format!("vg:{}", g.name), vec!["volume group".into(), g.name.clone(), fmt_bytes(g.size), format!("{} free", fmt_bytes(g.free)), String::new()]).color(0, ACCENT).color(3, if g.free > 0 { GREEN } else { DIM }));
                }
                for l in lvs {
                    v.push(TRow::new(format!("lv:{}/{}", l.vg, l.name), vec!["logical volume".into(), format!("{}/{}", l.vg, l.name), fmt_bytes(l.size), String::new(), if l.origin.is_empty() { l.path.clone() } else { format!("snapshot of {}", l.origin) }]).color(0, CYAN));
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
                    TRow::new(m.target.clone(), vec![m.target.clone(), m.source.clone(), m.fstype.clone(), fmt_bytes(m.size), fmt_bytes(m.avail), format!("{} {p:>3.0}%", bar(p / 100.0, 10)), format!("{ip:.0}%"), m.options.clone()])
                        .color(5, pct_color(p))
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
                    TRow::new(e.line.to_string(), vec![e.spec.clone(), e.target.clone(), e.fstype.clone(), e.options.clone(), e.dump.clone(), e.pass.clone(), if e.mounted { "yes".into() } else { "no".into() }])
                        .color(6, if e.mounted { GREEN } else { DIM })
                })
                .collect(),
            _ => {
                let max = self.entries.iter().map(|e| e.1).max().unwrap_or(1).max(1);
                self.entries
                    .iter()
                    .map(|(n, s, d)| TRow::new(n.clone(), vec![format!("{n}{}", if *d { "/" } else { "" }), fmt_bytes(*s), bar(*s as f64 / max as f64, 20)]).color(0, if *d { ACCENT } else { FG }).color(2, PURPLE))
                    .collect()
            }
        };
        self.table.set_rows(rows);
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

    /// Load mounts, devices and fstab, and rescan when the disk usage browser is shown.
    fn activate(&mut self, _sh: &Shared) {
        self.loader.start(|| (storage::mounts(false), storage::devices(), manage::fstab_now()));
        if self.sub == 2 {
            self.rescan();
        }
    }

    /// Take in finished loads and scans.
    fn poll(&mut self, _sh: &Shared) {
        self.disks.poll();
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
        if self.sub == DISKS {
            self.disks.draw(f, body);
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
            VOLUMES => self.table.render(
                f,
                body,
                "Volumes and swap (e: extend a logical volume · n: new swap file)",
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
                self.table.render(f, body, &title, &["NAME", "SIZE", ""], &[Constraint::Min(30), Constraint::Length(11), Constraint::Length(21)], true);
            }
        }
    }

    /// v switches sub-view. On fstab: n adds, e edits the file, x removes, m mounts or unmounts.
    /// Disk usage: Enter opens a directory, Backspace goes up. Enter on a mount opens it there.
    fn key(&mut self, k: KeyEvent, sh: &Shared) -> Act {
        if self.sub == DISKS {
            return self.disks.key(k);
        }
        if self.table.nav(k.code) {
            return Act::None;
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
        if i == VOLUMES {
            self.vols = crate::sys::volumes::read();
        }
        if i == DISKS {
            self.disks.activate();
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
        if self.sub == DISKS {
            self.disks.activate();
        }
        if self.sub == VOLUMES {
            self.vols = crate::sys::volumes::read();
            self.rebuild();
        }
        self.activate(sh);
    }

    /// The keys of the current sub-view.
    fn hints(&self) -> Vec<(&'static str, &'static str)> {
        match self.sub {
            0 => vec![("Enter", "what uses the space")],
            2 => vec![("Enter", "open"), ("Backspace", "up")],
            3 => vec![("n", "add"), ("x", "remove"), ("e", "edit the file"), ("m", "mount/unmount")],
            VOLUMES => vec![("e", "extend volume"), ("n", "new swap file")],
            DISKS => self.disks.hints(),
            _ => vec![],
        }
    }

    /// The current table, for the / filter.
    fn table(&mut self) -> Option<&mut TableView> {
        if self.sub == DISKS { Some(&mut self.disks.table) } else { Some(&mut self.table) }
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
        if tag.starts_with("disk-") {
            return self.disks.form(tag, &v, &Ctx::system(sh.distro.family));
        }
        let get = |i: usize| v.get(i).cloned().unwrap_or_default();
        use crate::sys::volumes;
        if tag == "grow" {
            let key = self.table.selected().map(|r| r.key.clone()).unwrap_or_default();
            let lv = key.strip_prefix("lv:").and_then(|n| self.vols.1.iter().find(|l| format!("{}/{}", l.vg, l.name) == n)).ok_or("the volume is no longer selected")?;
            let vg = self.vols.0.iter().find(|g| g.name == lv.vg).ok_or("its volume group wasn't found")?;
            let add = volumes::parse_size(&get(0)).ok_or("Add: a size such as 5G or 500M")?;
            return volumes::grow_plan(lv, vg, add).map(Act::Confirm);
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
    fn edited(&mut self, _path: &str, content: String, _existed: bool, sh: &Shared) -> Act {
        Act::Confirm(manage::fstab_edit(&Ctx::system(sh.distro.family), &content))
    }
}
