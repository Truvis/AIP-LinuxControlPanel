// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Btrfs: each mounted file system's space as btrfs allocates it (df shows space btrfs may not
//! be able to use), its devices' error counters, its last scrub, its subvolumes and snapshots;
//! a scrub started or cancelled, a filtered balance, a read-only snapshot made or one deleted,
//! and the error counters reset once their cause is dealt with.
//!
//! | What | Read from | Change with | Reference |
//! |---|---|---|---|
//! | space | /sys/fs/btrfs/UUID/allocation/{data,metadata,system}/{total_bytes,bytes_used,disk_total,disk_used}; the devices' sizes from /sys/class/block/NODE/size | | btrfs-progs' sysfs chapter (since 3.14) |
//! | devices and their errors | /sys/fs/btrfs/UUID/devices/, devinfo/DEVID/{error_stats,missing}; `btrfs filesystem show --raw UUID` for each devid's path and size | `btrfs device stats -z` (reset, one-way) | btrfs-device(8) DEVICE STATS: "a persistent record"; error_stats since 5.14 |
//! | scrub | `btrfs scrub status MOUNT` (no stats available: never) | `btrfs scrub start` (in the background; undone by `cancel`), `btrfs scrub cancel` (undone by `resume`) | btrfs-scrub(8): "the recommended period is a month" |
//! | balance | `btrfs balance status MOUNT` | `btrfs balance start -dusage=N`, waited for so that a failure shows (--bg reports success whatever happens next) (one-way: chunks relocated) | btrfs-balance(8): usage filters, ENOSPC |
//! | subvolumes, snapshots | `btrfs subvolume list -a` (all, each path from the top: without -a, one below the mounted subvolume is printed relative to it), `-s` (snapshots, with their time), `-r` (read-only) | `btrfs subvolume snapshot -r` (undone by `delete`), `btrfs subvolume delete` (one-way) | btrfs-subvolume(8) |
//!
//! Space: running out of metadata space fails writes ("cannot track new data extents") while df
//! shows room, and a balance needs unallocated space to work in (btrfs-progs' troubleshooting
//! index, ENOSPC). The thresholds the checks use are rules of thumb and say so.

use serde::Serialize;

use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;

/// Space for one block group type (data, metadata, system).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Space {
    /// Space allocated to it, as the file system sees it (before redundancy).
    pub total: u64,
    /// Of that, used.
    pub used: u64,
    /// Raw space it takes on the devices (a DUP or RAID1 profile doubles it).
    pub disk_total: u64,
}

impl Space {
    /// Used as a fraction of what is allocated (0 when nothing is).
    pub fn fill(&self) -> f64 {
        if self.total == 0 { 0.0 } else { self.used as f64 / self.total as f64 }
    }
}

/// One device of a file system.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Dev {
    /// btrfs's device id.
    pub devid: u64,
    /// Its path (/dev/vdb); empty when unknown.
    pub path: String,
    /// Its size for the file system, bytes.
    pub size: u64,
    /// Of that, allocated to chunks.
    pub allocated: u64,
    /// The error counters: write, read, flush, corruption, generation.
    pub errors: Vec<(String, u64)>,
    /// The kernel considers it missing.
    pub missing: bool,
}

impl Dev {
    /// The sum of its error counters.
    pub fn error_count(&self) -> u64 {
        self.errors.iter().map(|(_, n)| n).sum()
    }
}

/// The last scrub, as `btrfs scrub status` gives it.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Scrub {
    /// running, finished, aborted (cancelled), interrupted; "never" when there are no stats;
    /// empty when it couldn't be read (needs root).
    pub status: String,
    /// When it started, as printed (local time).
    pub started: String,
    /// Its start in seconds since 1970, when the date could be read.
    pub when: Option<u64>,
    /// How far a running one is, percent.
    pub percent: Option<f64>,
    /// The error summary: "no errors found", or the kinds and counts (csum=72).
    pub summary: String,
    /// Bad blocks repaired from another copy.
    pub corrected: u64,
    /// Errors it couldn't repair.
    pub uncorrectable: u64,
}

/// A subvolume (a snapshot is one too).
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Subvol {
    /// Its id.
    pub id: u64,
    /// Its path from the top of the file system.
    pub path: String,
    /// It is a snapshot (`subvolume list -s`).
    pub snapshot: bool,
    /// It is read-only.
    pub readonly: bool,
    /// When a snapshot was made.
    pub created: String,
    /// Where it can be reached through what is mounted (empty: it can't).
    pub at: String,
}

/// One mounted btrfs file system.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Fs {
    /// Its UUID.
    pub uuid: String,
    /// Its label.
    pub label: String,
    /// Where it is mounted, with the subvolume each mount shows (/root).
    pub mounts: Vec<(String, String)>,
    /// Its devices.
    pub devices: Vec<Dev>,
    /// Space by block group type.
    pub data: Space,
    pub metadata: Space,
    pub system: Space,
    /// The devices' size, bytes.
    pub size: u64,
    /// Raw space allocated to chunks.
    pub allocated: u64,
    /// Raw space not allocated to any chunk: what new chunks (and a balance) come from.
    pub unallocated: u64,
    /// The global reserve (metadata kept for emergencies such as deleting on a full disk).
    pub global_rsv: u64,
    /// The last scrub.
    pub scrub: Scrub,
    /// A balance running, as `btrfs balance status` says it; empty when none.
    pub balance: String,
    /// Its subvolumes and snapshots (empty without root).
    pub subvols: Vec<Subvol>,
}

impl Fs {
    /// The mount point commands use: the first one.
    pub fn mount(&self) -> &str {
        self.mounts.first().map(|m| m.0.as_str()).unwrap_or("")
    }

    /// Its name for lists: the label, else the first mount point.
    pub fn name(&self) -> String {
        if self.label.is_empty() { self.mount().to_string() } else { self.label.clone() }
    }

    /// The error counters that aren't zero, by device.
    pub fn errors(&self) -> Vec<String> {
        let mut v = Vec::new();
        for d in &self.devices {
            let dev = if d.path.is_empty() { format!("devid {}", d.devid) } else { d.path.clone() };
            if d.missing {
                v.push(format!("{dev} is missing"));
            }
            let bad: Vec<String> = d.errors.iter().filter(|(_, n)| *n > 0).map(|(k, n)| format!("{k} {n}")).collect();
            if !bad.is_empty() {
                v.push(format!("{dev}: {}", bad.join(", ")));
            }
        }
        v
    }

    /// Space trouble, as a rule of thumb: (critical, what). Little unallocated is under 1 GiB,
    /// or under a tenth of a smaller file system. Metadata nearly full with no room for another
    /// chunk fails writes while df shows space; data chunks full with nothing unallocated is a
    /// full disk; on a file system of 16 GiB or more, half-empty data chunks with little
    /// unallocated leave a balance (and new metadata chunks) no room. On a smaller one a chunk
    /// is a large share of it, and that is normal.
    pub fn space_trouble(&self) -> Option<(bool, String)> {
        const GIB: u64 = 1 << 30;
        let low = self.unallocated < GIB.min(self.size / 10);
        let un = crate::util::fmt_bytes(self.unallocated);
        if low && self.metadata.fill() >= 0.9 {
            return Some((true, format!("metadata {:.0}% used with {un} unallocated: writes can fail with \"No space left on device\" while df shows space", self.metadata.fill() * 100.0)));
        }
        if low && self.data.fill() >= 0.95 {
            return Some((true, format!("full: data {:.0}% used with {un} unallocated", self.data.fill() * 100.0)));
        }
        if low && self.data.fill() < 0.75 && self.size >= 16 * GIB {
            return Some((false, format!("{un} unallocated while data chunks are {:.0}% used: a balance (-dusage=50) gives the half-empty ones back", self.data.fill() * 100.0)));
        }
        None
    }

    /// Days since the last scrub started (None: never, or unknown).
    pub fn scrub_age_days(&self, now: u64) -> Option<u64> {
        self.scrub.when.map(|w| now.saturating_sub(w) / 86400)
    }
}

/// Btrfs here.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// The btrfs command is installed.
    pub installed: bool,
    /// The mounted btrfs file systems.
    pub filesystems: Vec<Fs>,
}

/// A path from /proc/self/mounts, with its octal escapes (\040 for a space) decoded.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The btrfs mounts in /proc/self/mounts: (device node name, mount point, subvolume).
pub fn parse_mounts(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() < 4 || w[2] != "btrfs" {
                return None;
            }
            let sub = w[3].split(',').find_map(|o| o.strip_prefix("subvol=")).unwrap_or("/").to_string();
            Some((unescape(w[0]).rsplit('/').next().unwrap_or("").to_string(), unescape(w[1]), sub))
        })
        .collect()
}

/// `btrfs filesystem show --raw`: (devid, size, used, path) per device.
pub fn parse_show(text: &str) -> Vec<(u64, u64, u64, String)> {
    text.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let at = |k: &str| w.iter().position(|x| *x == k).and_then(|i| w.get(i + 1)).copied();
            if w.first() != Some(&"devid") {
                return None;
            }
            Some((at("devid")?.parse().ok()?, at("size")?.parse().ok()?, at("used")?.parse().ok()?, at("path").unwrap_or("").to_string()))
        })
        .collect()
}

/// error_stats: name and count per line.
fn parse_errors(text: &str) -> Vec<(String, u64)> {
    text.lines().filter_map(|l| l.split_once(' ')).map(|(k, v)| (k.trim().to_string(), v.trim().parse().unwrap_or(0))).collect()
}

/// Seconds since 1970 of a date as `btrfs scrub status` prints it (Thu Dec 10 14:22:53 2026,
/// local time read as UTC: hours off at most, which a check counting days doesn't feel).
pub fn parse_ctime(s: &str) -> Option<u64> {
    let w: Vec<&str> = s.split_whitespace().collect();
    let [_, mon, day, time, year] = w[..] else { return None };
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| *x == mon)? as i64 + 1;
    let (d, y): (i64, i64) = (day.parse().ok()?, year.parse().ok()?);
    let t: Vec<i64> = time.split(':').filter_map(|x| x.parse().ok()).collect();
    let [hh, mm, ss] = t[..] else { return None };
    crate::util::epoch_of(y, m, d, hh, mm, ss)
}

/// `btrfs scrub status`.
pub fn parse_scrub(text: &str) -> Scrub {
    let mut s = Scrub::default();
    if !text.contains("UUID:") {
        return s;
    }
    let get = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_default();
    if text.contains("no stats available") {
        s.status = "never".into();
        return s;
    }
    s.status = get("Status:");
    s.started = get("Scrub started:");
    s.when = parse_ctime(&s.started);
    s.percent = get("Bytes scrubbed:").split('(').nth(1).and_then(|p| p.trim_end_matches(')').trim_end_matches('%').parse().ok());
    s.summary = get("Error summary:");
    s.corrected = get("Corrected:").parse().unwrap_or(0);
    s.uncorrectable = get("Uncorrectable:").parse().unwrap_or(0);
    s
}

/// `btrfs subvolume list` lines: id, path, and (with -s) the time it was made. With -a, the
/// paths outside the subvolume listed from carry `<FS_TREE>/`, which is dropped: every path is
/// then from the top of the file system.
pub fn parse_subvols(text: &str) -> Vec<(u64, String, String)> {
    text.lines()
        .filter_map(|l| {
            let id = l.strip_prefix("ID ")?.split_whitespace().next()?.parse().ok()?;
            let path = l.split(" path ").nth(1)?;
            let path = path.strip_prefix("<FS_TREE>/").unwrap_or(path).to_string();
            let created = l.split(" otime ").nth(1).and_then(|r| r.split(" path ").next()).unwrap_or("").to_string();
            Some((id, path, created))
        })
        .collect()
}

/// Where subvolume `path` (from the top of the file system) can be reached through `mounts`
/// (mount point, the subvolume it shows): empty when no mount shows it.
pub fn reach(path: &str, mounts: &[(String, String)]) -> String {
    for (mp, sub) in mounts {
        let sub = sub.trim_matches('/');
        let rest = if sub.is_empty() { Some(path) } else if path == sub { Some("") } else { path.strip_prefix(&format!("{sub}/")) };
        if let Some(r) = rest {
            return if r.is_empty() { mp.clone() } else { format!("{}/{r}", mp.trim_end_matches('/')) };
        }
    }
    String::new()
}

/// Btrfs here.
pub fn read(ctx: &Ctx) -> State {
    let mounts = parse_mounts(&ctx.file("/proc/self/mounts").unwrap_or_default());
    let installed = ctx.have("btrfs");
    let mut out = Vec::new();
    for uuid in ctx.list("/sys/fs/btrfs") {
        let base = format!("/sys/fs/btrfs/{uuid}");
        if uuid == "features" || !ctx.exists(&format!("{base}/allocation")) {
            continue;
        }
        let num = |p: &str| ctx.file(&format!("{base}/{p}")).and_then(|t| t.trim().parse::<u64>().ok()).unwrap_or(0);
        let space = |t: &str| Space { total: num(&format!("allocation/{t}/total_bytes")), used: num(&format!("allocation/{t}/bytes_used")), disk_total: num(&format!("allocation/{t}/disk_total")) };
        let nodes = ctx.list(&format!("{base}/devices"));
        // a LUKS or LVM device is dm-0 there and /dev/mapper/NAME in the mounts
        let named: Vec<String> = nodes.iter().filter_map(|n| ctx.file(&format!("/sys/class/block/{n}/dm/name"))).map(|t| t.trim().to_string()).collect();
        let fs_mounts: Vec<(String, String)> = mounts.iter().filter(|(n, _, _)| nodes.contains(n) || named.contains(n)).map(|(_, mp, sub)| (mp.clone(), sub.clone())).collect();
        let show = if installed { parse_show(&ctx.cmd(&["btrfs", "filesystem", "show", "--raw", &uuid]).out) } else { Vec::new() };
        let mut devices: Vec<Dev> = ctx
            .list(&format!("{base}/devinfo"))
            .into_iter()
            .filter_map(|id| id.parse::<u64>().ok())
            .map(|devid| {
                let d = format!("{base}/devinfo/{devid}");
                let shown = show.iter().find(|x| x.0 == devid);
                // without `filesystem show`, a single device is the one node listed
                let path = shown.map(|x| x.3.clone()).unwrap_or_else(|| if nodes.len() == 1 { format!("/dev/{}", nodes[0]) } else { String::new() });
                let node_size = || path.strip_prefix("/dev/").and_then(|n| ctx.file(&format!("/sys/class/block/{n}/size"))).and_then(|t| t.trim().parse::<u64>().ok()).map(|s| s * 512).unwrap_or(0);
                Dev {
                    devid,
                    size: shown.map(|x| x.1).unwrap_or_else(node_size),
                    allocated: shown.map(|x| x.2).unwrap_or(0),
                    errors: parse_errors(&ctx.file(&format!("{d}/error_stats")).unwrap_or_default()),
                    missing: ctx.file(&format!("{d}/missing")).is_some_and(|t| t.trim() == "1"),
                    path,
                }
            })
            .collect();
        devices.sort_by_key(|d| d.devid);
        let (data, metadata, system) = (space("data"), space("metadata"), space("system"));
        let allocated = data.disk_total + metadata.disk_total + system.disk_total;
        let size: u64 = devices.iter().map(|d| d.size).sum();
        let mount = fs_mounts.first().map(|m| m.0.clone()).unwrap_or_default();
        let (mut scrub, mut balance, mut subvols) = (Scrub::default(), String::new(), Vec::new());
        if installed && !mount.is_empty() {
            scrub = parse_scrub(&ctx.cmd(&["btrfs", "scrub", "status", &mount]).out);
            let b = ctx.cmd(&["btrfs", "balance", "status", &mount]).out;
            if b.contains("is running") || b.contains("is paused") {
                balance = b.lines().next().unwrap_or("").trim().to_string();
            }
            let all = ctx.cmd(&["btrfs", "subvolume", "list", "-a", &mount]);
            if all.code == 0 {
                let snaps = parse_subvols(&ctx.cmd(&["btrfs", "subvolume", "list", "-s", &mount]).out);
                let ro: Vec<u64> = parse_subvols(&ctx.cmd(&["btrfs", "subvolume", "list", "-r", &mount]).out).into_iter().map(|x| x.0).collect();
                subvols = parse_subvols(&all.out)
                    .into_iter()
                    .map(|(id, path, _)| {
                        let snap = snaps.iter().find(|s| s.0 == id);
                        Subvol { id, at: reach(&path, &fs_mounts), snapshot: snap.is_some(), readonly: ro.contains(&id), created: snap.map(|s| s.2.clone()).unwrap_or_default(), path }
                    })
                    .collect();
            }
        }
        out.push(Fs {
            label: ctx.file(&format!("{base}/label")).map(|t| t.trim().to_string()).unwrap_or_default(),
            mounts: fs_mounts,
            devices,
            data,
            metadata,
            system,
            size,
            allocated,
            unallocated: size.saturating_sub(allocated),
            global_rsv: num("allocation/global_rsv_size"),
            scrub,
            balance,
            subvols,
            uuid,
        });
    }
    out.sort_by(|a, b| a.mount().cmp(b.mount()));
    State { installed, filesystems: out }
}

/// The file system mounted at `mount` (or named by its label or UUID).
pub fn find<'a>(st: &'a State, which: &str) -> Result<&'a Fs, String> {
    let w = which.trim_end_matches('/');
    st.filesystems
        .iter()
        .find(|f| f.uuid == which || (!f.label.is_empty() && f.label == which) || f.mounts.iter().any(|(m, _)| m.trim_end_matches('/') == w || (m == "/" && which == "/")))
        .ok_or_else(|| format!("no mounted btrfs file system at {which} ({})", if st.filesystems.is_empty() { "there are none".to_string() } else { st.filesystems.iter().map(|f| f.mount().to_string()).collect::<Vec<_>>().join(", ") }))
}

/// `argv` for a btrfs command that goes on in a background process of its own (`scrub start`,
/// `scrub resume`, `balance start --bg`): run with its output in a temporary file, printed once
/// it returns. That process would otherwise inherit the pipes ctrlpanel reads to the end, so the
/// step would last as long as the scrub or the balance. The arguments go to sh as arguments.
pub fn detached(argv: &[&str]) -> Vec<String> {
    let mut v = owned(&["sh", "-c", "f=$(mktemp) || exit 1; \"$@\" </dev/null >\"$f\" 2>&1; rc=$?; cat \"$f\"; rm -f \"$f\"; exit $rc", "sh"]);
    v.extend(argv.iter().map(|a| a.to_string()));
    v
}

/// The plan that starts a scrub of `fs` in the background (a rollback cancels it), or cancels
/// the one running (a rollback resumes it).
pub fn scrub_plan(fs: &Fs, start: bool) -> Result<Plan, String> {
    let m = fs.mount();
    if m.is_empty() {
        return Err(format!("{} isn't mounted", fs.name()));
    }
    let running = fs.scrub.status == "running";
    if start {
        if running {
            return Err(format!("{} is being scrubbed already ({:.0}%)", fs.name(), fs.scrub.percent.unwrap_or(0.0)));
        }
        let mut p = Plan::new(format!("Scrub {} ({m})", fs.name()), "storage").step(Step::Run { argv: detached(&["btrfs", "scrub", "start", m]), undo: Some(owned(&["btrfs", "scrub", "cancel", m])) });
        p.notes.push(format!("reads every block of {} and checks its checksum; a bad copy is rewritten from a good one where the profile keeps two (DUP, RAID1...)", crate::util::fmt_bytes(fs.data.used + fs.metadata.used)));
        p.notes.push("runs in the background at low I/O priority; Storage › Btrfs shows how far it is".into());
        Ok(p)
    } else {
        if !running {
            return Err(format!("no scrub runs on {}", fs.name()));
        }
        Ok(Plan::new(format!("Cancel the scrub of {} ({m})", fs.name()), "storage").step(Step::Run { argv: owned(&["btrfs", "scrub", "cancel", m]), undo: Some(detached(&["btrfs", "scrub", "resume", m])) }).note("its progress is kept: a rollback (btrfs scrub resume) carries on from there"))
    }
}

/// The plan that relocates the data chunks of `fs` at most `usage` percent full, giving their
/// space back as unallocated (`balance start -dusage=N`), waited for: with --bg it reports
/// success and fails later unseen (it did, on a full file system in the Fedora VM). One-way:
/// chunks moved stay moved (no data changes).
pub fn balance_plan(fs: &Fs, usage: u32) -> Result<Plan, String> {
    let m = fs.mount();
    if m.is_empty() {
        return Err(format!("{} isn't mounted", fs.name()));
    }
    if !fs.balance.is_empty() {
        return Err(format!("{}: {}", fs.name(), fs.balance));
    }
    if usage > 100 {
        return Err("Usage: a percentage, 0 to 100".into());
    }
    let filter = format!("-dusage={usage}");
    let mut p = Plan::new(format!("Balance {} ({m}): data chunks up to {usage}% used", fs.name()), "storage").step(Step::run(&["btrfs", "balance", "start", &filter, m]));
    p.notes.push(if usage == 0 { "frees the data chunks with nothing in them (btrfs also removes empty chunks by itself, within a minute or so of the files going)".to_string() } else { format!("moves what the data chunks up to {usage}% used hold into others, giving their space back as unallocated: room for new metadata chunks, and for later balances") });
    p.notes.push(format!("needs unallocated space to work in ({} here): with none at all it fails with \"No space left on device\", even at 0; delete files first", crate::util::fmt_bytes(fs.unallocated)));
    p.notes.push("one-way: relocated chunks aren't moved back (no data changes); ctrlpanel waits for it to finish, and makes no other change meanwhile, which takes longer the higher the percentage and the bigger the file system".into());
    Ok(p)
}

/// A snapshot name: letters, digits and . _ - (no slash, not . or ..).
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 200 && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// The plan that makes a read-only snapshot of the subvolume mounted at `source` as
/// SOURCE/.snapshots/NAME (the folder made if missing); a rollback deletes it.
pub fn snapshot_plan(fs: &Fs, source: &str, name: &str) -> Result<Plan, String> {
    if !valid_name(name) {
        return Err("Name: letters, digits and . _ - (it goes under .snapshots)".into());
    }
    let src = source.trim_end_matches('/');
    let src = if src.is_empty() { "/" } else { src };
    let Some((_, sub)) = fs.mounts.iter().find(|(m, _)| m.trim_end_matches('/') == src.trim_end_matches('/') || (m == "/" && src == "/")) else {
        return Err(format!("{source} isn't where {} is mounted ({})", fs.name(), fs.mounts.iter().map(|m| m.0.as_str()).collect::<Vec<_>>().join(", ")));
    };
    let dir = format!("{}/.snapshots", src.trim_end_matches('/'));
    let dest = format!("{dir}/{name}");
    if fs.subvols.iter().any(|s| s.at == dest) {
        return Err(format!("{dest} exists already"));
    }
    let mut p = Plan::new(format!("Snapshot {src} as {dest}"), "storage");
    p.steps.push(Step::Mkdir { path: dir, mode: 0o750 });
    p.steps.push(Step::run_undo(&["btrfs", "subvolume", "snapshot", "-r", src, &dest], &["btrfs", "subvolume", "delete", &dest]));
    p.notes.push(format!("read-only, of the subvolume {sub}: it shares the blocks it was made from, so it takes space only as the two differ"));
    p.notes.push("subvolumes inside it aren't part of it (a snapshot stops at a subvolume boundary)".into());
    Ok(p)
}

/// The plan that deletes snapshot `which` (its path as reached, its path from the top, or its
/// id). One-way: what only it held is gone. Subvolumes that aren't snapshots are refused.
pub fn delete_plan(fs: &Fs, which: &str) -> Result<Plan, String> {
    let s = fs.subvols.iter().find(|s| s.at == which || s.path == which || s.id.to_string() == which).ok_or_else(|| format!("{which} isn't a subvolume of {}", fs.name()))?;
    if !s.snapshot {
        return Err(format!("{} is a subvolume, not a snapshot: ctrlpanel deletes snapshots only", s.path));
    }
    if s.at.is_empty() {
        return Err(format!("{} isn't reachable through a mount of {} (mount its parent first)", s.path, fs.name()));
    }
    let mut p = Plan::new(format!("Delete the snapshot {}", s.at), "storage").step(Step::run(&["btrfs", "subvolume", "delete", &s.at]));
    p.notes.push(format!("one-way: what only the snapshot holds is gone{}", if s.created.is_empty() { String::new() } else { format!(" (made {})", s.created) }));
    p.notes.push("the space comes back gradually, as btrfs cleans the snapshot up in the background".into());
    Ok(p)
}

/// The plan that resets the device error counters of `fs` (`btrfs device stats -z`), once
/// their cause is dealt with (a disk replaced, a scrub that repaired everything). One-way: the
/// counts are gone, so the preview lists them.
pub fn reset_plan(fs: &Fs) -> Result<Plan, String> {
    let errs = fs.errors();
    if errs.iter().all(|e| e.ends_with(" is missing")) {
        return Err(format!("{}'s error counters are all zero", fs.name()));
    }
    let m = fs.mount();
    let mut p = Plan::new(format!("Reset the device error counters of {} ({m})", fs.name()), "storage").step(Step::run(&["btrfs", "device", "stats", "-z", m]));
    p.notes.push(format!("one-way: the counters now are {}", errs.join("; ")));
    p.notes.push("they are a persistent record (btrfs-device(8)): reset them once the cause is dealt with, so that new errors show".into());
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    /// On LUKS or LVM, /proc/self/mounts names the volume (/dev/mapper/luks-0a1b) and sysfs the kernel's
    /// device (dm-0): one file system, mounted.
    #[test]
    fn an_encrypted_file_system_is_mounted() {
        let u = "/sys/fs/btrfs/0a1b2c3d-1111-2222-3333-444455556666";
        let files: Vec<(String, &str)> = [("allocation/data/total_bytes", "1"), ("devices/dm-0/dev", "253:0"), ("devinfo/1/missing", "0")].map(|(f, t)| (format!("{u}/{f}"), t)).into();
        let mut files: Vec<(&str, &str)> = files.iter().map(|(f, t)| (f.as_str(), *t)).collect();
        files.extend([("/sys/class/block/dm-0/dm/name", "luks-0a1b\n"), ("/proc/self/mounts", "/dev/mapper/luks-0a1b / btrfs rw,subvol=/root 0 0\n/dev/mapper/luks-0a1b /home btrfs rw,subvol=/home 0 0\n/dev/mapper/other /x btrfs rw 0 0\n")]);
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-btrfs-luks-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for (f, t) in files {
            root.write_atomic(f, t.as_bytes(), 0o644, None).unwrap();
        }
        let st = read(&Ctx::fake(root.clone(), Family::Rhel, &[]));
        assert_eq!(st.filesystems[0].mounts, [("/".to_string(), "/root".to_string()), ("/home".into(), "/home".into())]);
        assert!(scrub_plan(find(&st, "/").unwrap(), true).is_ok());
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A fake root holding the fixture `case` (tests/fixtures/btrfs/CASE: proc/, sys/, and
    /// cmd/ with each command's output, its name the command with / as %), plus `files` and
    /// `cmds`.
    fn fixture(case: &str, files: &[(&str, &str)], cmds: &[(&str, i32, &str)]) -> Ctx {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/btrfs").join(case);
        let dir = std::env::temp_dir().join(format!("ctrlpanel-btrfs-{case}-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir);
        fn walk(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(p).unwrap().flatten() {
                if e.path().is_dir() { walk(&e.path(), out) } else { out.push(e.path()) }
            }
        }
        let mut all = Vec::new();
        walk(&src, &mut all);
        let mut outs: Vec<(String, String)> = Vec::new();
        for f in all {
            let rel = f.strip_prefix(&src).unwrap().to_string_lossy().to_string();
            let text = std::fs::read_to_string(&f).unwrap();
            if let Some(c) = rel.strip_prefix("cmd/") {
                outs.push((c.replace('%', "/"), text));
            } else {
                root.write_atomic(&format!("/{rel}"), text.as_bytes(), 0o644, None).unwrap();
            }
        }
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        // the fixture's outputs first, so that a test's own commands override them
        let mut c: Vec<(&str, i32, &str)> = outs.iter().map(|(k, v)| (k.as_str(), 0, v.as_str())).collect();
        c.extend_from_slice(cmds);
        Ctx::fake(root, Family::Rhel, &c)
    }

    /// Fedora 44's root and a raid1 whose second copy was damaged and scrubbed: space from
    /// sysfs, devices from `filesystem show`, their error counters, the scrub's summary.
    #[test]
    fn errors_after_a_scrub() {
        let st = read(&fixture("errors", &[], &[]));
        assert_eq!(st.filesystems.len(), 2);
        let root = &st.filesystems[0];
        assert_eq!((root.label.as_str(), root.mount(), root.mounts.len()), ("fedora", "/", 4));
        assert_eq!(root.mounts[0], ("/".into(), "/root".into()));
        assert_eq!(root.scrub.status, "never");
        assert!(root.errors().is_empty());
        assert_eq!(root.subvols.iter().map(|s| (s.path.as_str(), s.at.as_str())).collect::<Vec<_>>(), vec![("root", "/"), ("boot", "/boot"), ("home", "/home"), ("var", "/var")]);
        let b = &st.filesystems[1];
        assert_eq!((b.label.as_str(), b.mount(), b.devices.len()), ("ctrltest", "/mnt/b", 2));
        assert_eq!(b.devices[1].path, "/dev/vdc");
        assert_eq!(b.devices[1].errors.iter().find(|e| e.0 == "corruption_errs").unwrap().1, 19920);
        assert_eq!(b.errors(), vec!["/dev/vdc: corruption_errs 19920".to_string()]);
        assert_eq!((b.scrub.status.as_str(), b.scrub.summary.as_str(), b.scrub.corrected, b.scrub.uncorrectable), ("finished", "csum=19920", 19920, 0));
        assert_eq!(b.scrub.when, Some(1_796_912_573), "Thu Dec 10 14:22:53 2026");
        assert_eq!((b.size, b.allocated), (2 * 536870912, b.data.disk_total + b.metadata.disk_total + b.system.disk_total));
        assert_eq!(b.data.total * 2, b.data.disk_total, "raid1 keeps two copies");
        assert!(b.space_trouble().is_none());
    }

    /// A scrub running (with its percent), snapshots (read-only and not), the full file
    /// system, and mounts with escaped paths.
    #[test]
    fn states() {
        let st = read(&fixture("running", &[], &[]));
        let b = st.filesystems.iter().find(|f| f.label == "ctrltest").unwrap();
        assert_eq!((b.scrub.status.as_str(), b.scrub.percent), ("running", Some(53.46)));
        let st = read(&fixture("snapshots", &[], &[]));
        let b = st.filesystems.iter().find(|f| f.label == "ctrltest").unwrap();
        let s: Vec<(&str, bool, bool, &str)> = b.subvols.iter().map(|s| (s.at.as_str(), s.snapshot, s.readonly, s.created.as_str())).collect();
        assert_eq!(s, vec![("/mnt/b/vol", false, false, ""), ("/mnt/b/.snapshots/vol-1", true, true, "2026-12-10 14:23:30"), ("/mnt/b/vol-rw", true, false, "2026-12-10 14:23:30")]);
        let st = read(&fixture("full", &[], &[]));
        let f = st.filesystems.iter().find(|f| f.label == "full").unwrap();
        assert_eq!((f.size, f.allocated, f.unallocated), (536870912, 535822336, 1048576), "as btrfs filesystem usage says");
        let (critical, what) = f.space_trouble().unwrap();
        assert!(critical && what.starts_with("full: data 100% used with 1.0 MiB unallocated"), "{what}");
        assert_eq!(parse_mounts("/dev/sdb1 /mnt/my\\040disk btrfs rw,subvol=/data 0 0\n/dev/sda1 / ext4 rw 0 0\n"), vec![("sdb1".into(), "/mnt/my disk".into(), "/data".into())]);
    }

    /// The space rules: metadata nearly full with no room for a chunk is critical; half-empty
    /// data chunks with little unallocated suggest a balance; room left is fine.
    #[test]
    fn space_rules() {
        let gib = 1u64 << 30;
        let mut f = Fs { size: 100 * gib, allocated: 99 * gib + gib / 2, unallocated: gib / 2, data: Space { total: 90 * gib, used: 80 * gib, disk_total: 90 * gib }, metadata: Space { total: 4 * gib, used: 3 * gib + 900 * (1 << 20), disk_total: 8 * gib }, ..Default::default() };
        let (c, w) = f.space_trouble().unwrap();
        assert!(c && w.starts_with("metadata 97% used with 512.0 MiB unallocated"), "{w}");
        f.metadata.used = gib;
        f.data.used = 40 * gib;
        let (c, w) = f.space_trouble().unwrap();
        assert!(!c && w.contains("-dusage=50"), "{w}");
        f.unallocated = 20 * gib;
        assert!(f.space_trouble().is_none());
    }

    /// Scrub: started in the background (a rollback cancels it), refused while one runs;
    /// cancelled (a rollback resumes it).
    #[test]
    fn scrub_plans() {
        let st = read(&fixture("errors", &[], &[]));
        let root = &st.filesystems[0];
        assert_eq!(scrub_plan(root, true).unwrap().steps, vec![Step::Run { argv: detached(&["btrfs", "scrub", "start", "/"]), undo: Some(owned(&["btrfs", "scrub", "cancel", "/"])) }]);
        assert_eq!(detached(&["btrfs", "scrub", "start", "/"])[4..], ["btrfs", "scrub", "start", "/"], "the command goes to sh as arguments");
        assert!(scrub_plan(root, false).unwrap_err().contains("no scrub runs"));
        let st = read(&fixture("running", &[], &[]));
        let b = st.filesystems.iter().find(|f| f.label == "ctrltest").unwrap();
        assert!(scrub_plan(b, true).unwrap_err().contains("being scrubbed already (53%)"));
        assert_eq!(scrub_plan(b, false).unwrap().steps, vec![Step::Run { argv: owned(&["btrfs", "scrub", "cancel", "/mnt/b"]), undo: Some(detached(&["btrfs", "scrub", "resume", "/mnt/b"])) }]);
    }

    /// Balance, snapshots, deletion and the counters' reset: what each runs, and what is
    /// refused.
    #[test]
    fn plans() {
        let st = read(&fixture("snapshots", &[], &[]));
        let b = st.filesystems.iter().find(|f| f.label == "ctrltest").unwrap();
        assert_eq!(balance_plan(b, 50).unwrap().steps, vec![Step::run(&["btrfs", "balance", "start", "-dusage=50", "/mnt/b"])], "waited for, so that a failure shows");
        assert!(balance_plan(b, 0).unwrap().notes[1].contains("even at 0"));
        assert!(balance_plan(b, 101).is_err());
        let mut busy = b.clone();
        busy.balance = "Balance on '/mnt/b' is running".into();
        assert!(balance_plan(&busy, 50).unwrap_err().contains("is running"));

        let p = snapshot_plan(b, "/mnt/b", "before-upgrade").unwrap();
        assert_eq!(p.steps, vec![Step::Mkdir { path: "/mnt/b/.snapshots".into(), mode: 0o750 }, Step::run_undo(&["btrfs", "subvolume", "snapshot", "-r", "/mnt/b", "/mnt/b/.snapshots/before-upgrade"], &["btrfs", "subvolume", "delete", "/mnt/b/.snapshots/before-upgrade"])]);
        assert!(snapshot_plan(b, "/mnt/b", "vol-1").unwrap_err().contains("exists already"));
        assert!(snapshot_plan(b, "/mnt/b", "../x").is_err());
        assert!(snapshot_plan(b, "/elsewhere", "x").unwrap_err().contains("isn't where"));
        let root = st.filesystems.iter().find(|f| f.label == "fedora").unwrap();
        assert_eq!(snapshot_plan(root, "/", "x").unwrap().steps[1], Step::run_undo(&["btrfs", "subvolume", "snapshot", "-r", "/", "/.snapshots/x"], &["btrfs", "subvolume", "delete", "/.snapshots/x"]));

        assert_eq!(delete_plan(b, "/mnt/b/.snapshots/vol-1").unwrap().steps, vec![Step::run(&["btrfs", "subvolume", "delete", "/mnt/b/.snapshots/vol-1"])]);
        assert_eq!(delete_plan(b, "258").unwrap().steps, vec![Step::run(&["btrfs", "subvolume", "delete", "/mnt/b/vol-rw"])], "by id");
        assert!(delete_plan(b, "vol").unwrap_err().contains("not a snapshot"));
        assert!(delete_plan(root, "home").unwrap_err().contains("not a snapshot"));

        let st = read(&fixture("errors", &[], &[]));
        let e = &st.filesystems[1];
        let p = reset_plan(e).unwrap();
        assert_eq!(p.steps, vec![Step::run(&["btrfs", "device", "stats", "-z", "/mnt/b"])]);
        assert!(p.notes[0].contains("corruption_errs 19920"));
        assert!(reset_plan(&st.filesystems[0]).unwrap_err().contains("all zero"));
    }

    /// The audit's checks and Troubleshooting on the fixtures: a corrupted copy repaired is a
    /// warning (counters stay until reset), a missing device is a failure; the full file
    /// system fails the space check; a never-scrubbed one is due, and the fix starts scrubs.
    #[test]
    fn checks_and_troubleshooting() {
        use crate::security::{catalog, extra, Status};
        use crate::sys::troubleshoot::{btrfs as tb, Sev};
        let c = |id: &str| catalog::all().into_iter().find(|c| c.id == id).unwrap();
        let ctx = fixture("errors", &[], &[]);
        let f = extra::btrfs_errors_detect(&ctx, &c("stor-btrfs-errors"));
        assert_eq!(f.status, Status::Warn, "{f:?}");
        assert!(f.items.join(" ").contains("/dev/vdc: corruption_errs 19920"), "{:?}", f.items);
        let t = tb(&ctx);
        assert_eq!((t.len(), t[0].sev, t[0].next.label), (1, Sev::Warn, "Storage › Btrfs"));
        let missing = fixture("errors", &[("/sys/fs/btrfs/0fbf628d-93eb-4e63-bb9d-ee9ab002d38f/devinfo/2/missing", "1\n")], &[]);
        assert_eq!(extra::btrfs_errors_detect(&missing, &c("stor-btrfs-errors")).status, Status::Fail);
        assert_eq!(tb(&missing)[0].sev, Sev::Critical);
        let s = extra::btrfs_scrub_detect(&ctx, &c("stor-btrfs-scrub"));
        assert_eq!(s.status, Status::Warn);
        assert!(s.items.join(" ").contains("fedora (/): never scrubbed"), "{:?}", s.items);
        let p = extra::btrfs_scrub_fix(&ctx, &c("stor-btrfs-scrub"), &s).unwrap();
        assert!(p.steps.contains(&Step::Run { argv: detached(&["btrfs", "scrub", "start", "/"]), undo: Some(owned(&["btrfs", "scrub", "cancel", "/"])) }), "{:?}", p.steps);
        let full = fixture("full", &[], &[]);
        assert_eq!(extra::btrfs_space_detect(&full, &c("stor-btrfs-space")).status, Status::Fail);
        assert!(tb(&full).iter().any(|x| x.sev == Sev::Critical && x.what.contains("full: data 100% used")));
        assert_eq!(extra::btrfs_space_detect(&ctx, &c("stor-btrfs-space")).status, Status::Pass);
        let none = Ctx::fake(Root(std::env::temp_dir().join(format!("ctrlpanel-btrfs-none-{}", std::process::id()))), Family::Rhel, &[]);
        assert_eq!(extra::btrfs_errors_detect(&none, &c("stor-btrfs-errors")).status, Status::Na);
    }

    /// A snapshot nested in a mounted subvolume (Fedora's /, subvolume root): `list -a` gives
    /// root/.snapshots/x (without -a it would be .snapshots/x, relative to the mount), reached
    /// at /.snapshots/x, and deleted there.
    #[test]
    fn nested_snapshot() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/btrfs/nested");
        let read_f = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap();
        let (a, s, r) = (read_f("list-a"), read_f("list-s"), read_f("list-r"));
        let ctx = fixture("errors", &[], &[("btrfs subvolume list -a /", 0, &a), ("btrfs subvolume list -s /", 0, &s), ("btrfs subvolume list -r /", 0, &r)]);
        let st = read(&ctx);
        let root = &st.filesystems[0];
        let snap = root.subvols.iter().find(|x| x.snapshot).unwrap();
        assert_eq!((snap.path.as_str(), snap.at.as_str(), snap.readonly, snap.created.as_str()), ("root/.snapshots/nested", "/.snapshots/nested", true, "2026-12-10 14:49:45"));
        assert_eq!(root.subvols.iter().find(|x| x.id == 259).unwrap().at, "/var", "<FS_TREE>/var");
        assert_eq!(delete_plan(root, "/.snapshots/nested").unwrap().steps, vec![Step::run(&["btrfs", "subvolume", "delete", "/.snapshots/nested"])]);
        assert!(snapshot_plan(root, "/", "nested").unwrap_err().contains("exists already"));
    }

    /// The scrub's date read as btrfs-progs prints it.
    #[test]
    fn ctime() {
        assert_eq!(parse_ctime("Thu Jan  1 00:00:00 1970"), Some(0));
        assert_eq!(parse_ctime("Wed Apr 10 12:34:56 2023"), Some(1_681_130_096));
        assert_eq!(parse_ctime("yesterday"), None);
    }
}
