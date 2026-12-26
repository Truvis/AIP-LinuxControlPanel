// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network block devices: disks served by another machine and used here as local block devices.
//!
//! - NBD (nbd-client): /dev/nbdN, connected while /sys/block/nbdN/pid exists (the kernel's nbd
//!   driver makes it on connect). The panel keeps each device's server in /etc/nbdtab
//!   (nbdtab(5): `nbdN HOST EXPORT [options]`), connects with `nbd-client nbdN`, and at boot
//!   through Debian's nbd@nbdN.service, which doesn't load the nbd module itself: so
//!   /etc/modules-load.d/ctrlpanel-nbd.conf loads it.
//! - iSCSI (iscsiadm, open-iscsi / iscsi-initiator-utils): targets found on a portal with
//!   sendtargets discovery, a node record made for the chosen one, then a login; node.startup
//!   automatic logs in at boot (open-iscsi.service on Debian and Ubuntu, iscsi.service on RHEL).
//!   The disk appears as /dev/sdX.
//!
//! A file system on either goes in fstab with _netdev (systemd.mount(5)), so it is mounted after
//! the network is up. A device that is in use (mounted, or under LVM, LUKS or RAID) isn't
//! disconnected from here.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;

/// Where nbd-client's devices are described.
pub const NBDTAB: &str = "/etc/nbdtab";
/// Loads the nbd module at boot (nbd@.service doesn't).
const NBD_MODULES: &str = "/etc/modules-load.d/ctrlpanel-nbd.conf";
/// The NBD port (nbd-client(8)).
const NBD_PORT: u16 = 10809;

/// One NBD device: configured in /etc/nbdtab, connected, or both.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Nbd {
    /// nbd0, nbd1...
    pub dev: String,
    /// The server, from nbdtab.
    pub host: String,
    /// The export's name, from nbdtab.
    pub export: String,
    /// nbdtab's options (port=, timeout=...).
    pub opts: String,
    /// /sys/block/nbdN/pid exists.
    pub connected: bool,
    /// Its size in bytes, when connected.
    pub size: u64,
    /// nbd@nbdN.service is enabled.
    pub boot: bool,
    /// Where it (or a partition of it, or a volume on it) is mounted.
    pub mounted: Vec<String>,
    /// What else uses it: LVM volumes, LUKS devices and RAID arrays on it, swap.
    pub held: Vec<String>,
    /// Why it couldn't be told whether anything uses it that isn't in those lists.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unsure: Vec<String>,
}

/// One iSCSI target: a node record, logged in or not.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Iscsi {
    /// The target's IQN.
    pub target: String,
    /// IP:port.
    pub portal: String,
    /// There is a session.
    pub logged_in: bool,
    /// The SCSI disks of the session (sdb...).
    pub disks: Vec<String>,
    /// Their size in bytes, together.
    pub size: u64,
    /// node.startup automatic.
    pub boot: bool,
    /// Where its disks (or their partitions, or volumes on them) are mounted.
    pub mounted: Vec<String>,
    /// What else uses them: LVM volumes, LUKS devices and RAID arrays on them, swap.
    pub held: Vec<String>,
    /// Why it couldn't be told whether anything uses them that isn't in those lists.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unsure: Vec<String>,
}

/// Network block devices.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// nbd-client is installed.
    pub nbd_client: bool,
    /// The nbd module is loaded.
    pub nbd_module: bool,
    /// udevadm is installed (to wait for udev after loading the module).
    pub udevadm: bool,
    /// The NBD devices configured or connected.
    pub nbd: Vec<Nbd>,
    /// iscsiadm is installed.
    pub iscsiadm: bool,
    /// This machine's initiator name.
    pub initiator: String,
    /// The iSCSI targets known (node records) and logged in.
    pub iscsi: Vec<Iscsi>,
}

/// nbdtab's lines: (device, host, export, options); comments and blank lines left out.
pub fn nbdtab(text: &str) -> Vec<(String, String, String, String)> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            (w.len() >= 3).then(|| (w[0].trim_start_matches("/dev/").to_string(), w[1].to_string(), w[2].to_string(), w.get(3).map(|s| s.to_string()).unwrap_or_default()))
        })
        .collect()
}

/// Mount points of a device and its partitions, from /proc/self/mounts.
fn mounted_on(mounts: &str, dev: &str) -> Vec<String> {
    mounts
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let src = w.next()?;
            let at = w.next()?;
            let name = src.strip_prefix("/dev/")?;
            // nbd0 and its partitions nbd0p1...; sdb and sdb1...: a name that ends in a digit
            // marks its partitions with p (so nbd10 isn't a partition of nbd1)
            let part = |r: &str| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit());
            let is_part = name.strip_prefix(dev).is_some_and(|r| if dev.ends_with(|c: char| c.is_ascii_digit()) { r.strip_prefix('p').is_some_and(part) } else { part(r) });
            (name == dev || is_part).then(|| at.to_string())
        })
        .collect()
}

/// The block devices made of `dev`, by the kernel's names, itself first: its partitions, and what
/// LVM, LUKS, RAID or multipath built on any of them (sysfs holders).
fn stacked(ctx: &Ctx, dev: &str) -> Vec<String> {
    let mut v = vec![dev.to_string()];
    let mut i = 0;
    while i < v.len() && v.len() < 256 {
        let dir = format!("/sys/class/block/{}", v[i]);
        let parts = ctx.list(&dir).into_iter().filter(|n| n.starts_with(&v[i]) && ctx.exists(&format!("{dir}/{n}/partition")));
        let more: Vec<String> = parts.chain(ctx.list(&format!("{dir}/holders"))).filter(|n| !v.contains(n)).collect();
        v.extend(more);
        i += 1;
    }
    v
}

/// What uses `dev`: where it and everything made of it is mounted (`mounts`: /proc/self/mounts),
/// and the names of the volumes, LUKS devices and arrays on it, with swap areas (`swaps`:
/// /proc/swaps). A mounted LVM volume is /dev/mapper/VG-LV there, which says nothing of the disk
/// under it.
fn uses(ctx: &Ctx, mounts: &str, swaps: &str, dev: &str) -> (Vec<String>, Vec<String>) {
    let (mut mounted, mut held) = (mounted_on(mounts, dev), Vec::new());
    for n in stacked(ctx, dev) {
        let dm = ctx.file(&format!("/sys/class/block/{n}/dm/name")).map(|t| t.trim().to_string()).unwrap_or_default();
        let nodes = [format!("/dev/{n}"), format!("/dev/mapper/{dm}")];
        let on = |text: &str| -> Vec<Vec<String>> { text.lines().map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>()).filter(|w| w.first().is_some_and(|s| nodes.contains(s))).collect() };
        for at in on(mounts).into_iter().filter_map(|w| w.get(1).cloned()) {
            if !mounted.contains(&at) {
                mounted.push(at);
            }
        }
        if n != dev && !ctx.exists(&format!("/sys/class/block/{n}/partition")) {
            held.push(if dm.is_empty() { n.clone() } else { dm.clone() });
        }
        if !on(swaps).is_empty() {
            held.push(format!("swap on {n}"));
        }
    }
    (mounted, held)
}

/// Whether something has the disk `path` to itself, which is how the kernel keeps a file system, a
/// volume or an array and everybody else apart: O_EXCL on a block device is refused with EBUSY then
/// (open(2)), also when it is a partition that is used. The mounts name one device of a btrfs that
/// spans several and none of a ZFS pool's, and neither is a holder in sysfs. Err: it can't be told.
///
/// Read-only and closed at once: udev looks at a disk again only when one opened for writing is
/// closed. With a time limit, as opening a disk waits while its session is being recovered.
fn claimed(path: &str) -> Result<bool, String> {
    fn open(path: &str) -> std::io::Result<bool> {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_EXCL).open(path) {
            Ok(f) if f.metadata()?.file_type().is_block_device() => Ok(false),
            Ok(_) => Err(std::io::Error::other("not a block device")),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => Ok(true),
            Err(e) => Err(e),
        }
    }
    match crate::sys::storage::within(path, crate::sys::storage::NET_LIMIT, open) {
        Ok(Some(r)) => r.map_err(|e| crate::util::plain_io(&e.to_string())),
        Ok(None) => Err("it doesn't answer".into()),
        Err(e) => Err(e),
    }
}

/// [`uses`] of `dev`, and where that finds nothing, whether the kernel says it is in use all the
/// same (`claimed`: see there): (mounted, held, why it can't be told).
fn used(ctx: &Ctx, mounts: &str, swaps: &str, dev: &str, claimed: fn(&str) -> Result<bool, String>) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mounted, mut held) = uses(ctx, mounts, swaps, dev);
    let mut unsure = Vec::new();
    if mounted.is_empty() && held.is_empty() {
        match claimed(&format!("/dev/{dev}")) {
            Ok(true) => held.push(format!("something that has /dev/{dev} to itself (a btrfs of several disks, a ZFS pool)")),
            Ok(false) => {}
            Err(e) => unsure.push(format!("/dev/{dev}: {e}")),
        }
    }
    (mounted, held, unsure)
}

/// The preview's word on a disk that may be in use (see [`claimed`]). Not a refusal: the disk of a
/// server that is gone can't be opened, and disconnecting is what is left to do with it.
fn unsure_note(plan: &mut Plan, unsure: &[String]) {
    if !unsure.is_empty() {
        plan.notes.push(format!("couldn't tell whether a btrfs of several disks or a ZFS pool uses it ({}): check before you go on", unsure.join("; ")));
    }
}

/// Err when `what` is in use: disconnecting it would break what is mounted from it, or what runs on
/// a volume made of it (a virtual machine's disk).
fn refuse_used(what: &str, mounted: &[String], held: &[String]) -> Result<(), String> {
    if !mounted.is_empty() {
        return Err(format!("{what} is mounted on {}: unmount it first", mounted.join(", ")));
    }
    if !held.is_empty() {
        return Err(format!("{what} is in use by {}: stop that first (vgchange -an, cryptsetup close, mdadm --stop, swapoff, umount, zpool export)", held.join(", ")));
    }
    Ok(())
}

/// `iscsiadm -m session -P 3`: (target, portal, disks) per session.
pub fn sessions(text: &str) -> Vec<(String, String, Vec<String>)> {
    let mut out: Vec<(String, String, Vec<String>)> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if let Some(iqn) = t.strip_prefix("Target:") {
            // "Target: iqn... (non-flash)"
            out.push((iqn.split_whitespace().next().unwrap_or("").to_string(), String::new(), Vec::new()));
        } else if let Some(p) = t.strip_prefix("Current Portal:") {
            if let Some(s) = out.last_mut() {
                s.1 = p.trim().split(',').next().unwrap_or("").to_string();
            }
        } else if let Some(r) = t.strip_prefix("Attached scsi disk")
            && let Some(s) = out.last_mut()
            && let Some(d) = r.split_whitespace().next()
        {
            s.2.push(d.to_string());
        }
    }
    out
}

/// `iscsiadm -m node`: (portal, target) per node record ("IP:port,tpgt IQN").
pub fn nodes(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let portal = w.next()?.split(',').next()?.to_string();
            let target = w.next()?.to_string();
            (target.starts_with("iqn.") || target.starts_with("eui.")).then_some((portal, target))
        })
        .collect()
}

/// The drop-in that makes nbd@DEV.service fit for boot.
fn dropin_path(dev: &str) -> String {
    format!("/etc/systemd/system/nbd@{dev}.service.d/ctrlpanel.conf")
}

/// nbd@.service is only ordered after network-online.target, which nothing pulls in, and gives up
/// at the first refusal: the drop-in pulls the network in and, where systemd can restart a oneshot
/// unit (244 and later; before, Restart= other than no makes the unit fail to load), retries every
/// 10 seconds for about 5 minutes (a server that is still coming up, or rebooted with this
/// machine). Nothing waits for the unit (it has no default dependencies and the link from
/// remote-fs-pre.target adds no ordering), so retrying doesn't hold the boot up.
fn dropin(systemd: u32) -> String {
    let retry = systemd >= 244;
    let mut d = format!("# written by ctrlpanel: connect once the network is up{}\n[Unit]\nWants=network-online.target\nAfter=network-online.target\n", if retry { ", and retry while the server comes up" } else { "" });
    if retry {
        d.push_str("StartLimitIntervalSec=600\nStartLimitBurst=30\n");
    }
    // Something can start the unit while the device is connected already (iscsid wants
    // remote-fs-pre.target, which wants this unit, so an iSCSI login starts it): nbd-client then
    // fails on the busy device, and with Restart= it would loop. ExecCondition (systemd 243)
    // skips the unit without failing it when the device is connected.
    if systemd >= 243 {
        d.push_str("\n[Service]\nExecCondition=/bin/sh -c 'test ! -e /sys/block/%i/pid'\n");
        if retry {
            d.push_str("Restart=on-failure\nRestartSec=10\n");
        }
    }
    d
}

/// systemd's version (the number `systemctl --version` starts with), 0 when unknown.
pub(crate) fn systemd_version(ctx: &Ctx) -> u32 {
    ctx.cmd(&["systemctl", "--version"]).out.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// The steps that connect DEV at boot: the drop-in and the link from remote-fs-pre.target.
fn boot_on_steps(ctx: &Ctx, dev: &str, plan: &mut Plan) {
    if !ctx.exists(NBD_MODULES) {
        plan.steps.push(Step::Write { path: NBD_MODULES.into(), content: "# loaded at boot for nbd@.service, which doesn't load it (written by ctrlpanel)\nnbd\n".into(), mode: 0o644 });
    }
    plan.steps.push(Step::Mkdir { path: format!("/etc/systemd/system/nbd@{dev}.service.d"), mode: 0o755 });
    let v = systemd_version(ctx);
    plan.steps.push(Step::Write { path: dropin_path(dev), content: dropin(v), mode: 0o644 });
    if v < 244 {
        plan.notes.push(format!("systemd {} can't restart nbd@{dev} (a oneshot unit; 244 and later can): it tries once at boot, so the server has to be up by then", if v == 0 { "here".to_string() } else { v.to_string() }));
    }
    if !nbd_wanted(ctx, dev) {
        plan.steps.push(Step::Run { argv: want(dev), undo: Some(unwant(dev)) });
    }
    plan.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
}

/// The steps that stop DEV connecting at boot.
fn boot_off_steps(ctx: &Ctx, dev: &str, plan: &mut Plan) {
    let unit = format!("nbd@{dev}.service");
    if nbd_wanted(ctx, dev) {
        plan.steps.push(Step::Run { argv: unwant(dev), undo: Some(want(dev)) });
    }
    if nbd_enabled(ctx, dev) {
        plan.steps.push(Step::run_undo(&["systemctl", "disable", &unit], &["systemctl", "enable", &unit]));
    }
    if ctx.exists(&dropin_path(dev)) {
        plan.steps.push(Step::Remove { path: dropin_path(dev) });
        plan.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
    }
}

/// Undo `systemctl add-wants remote-fs-pre.target nbd@DEV.service`: its link goes (systemd before
/// 256 has no remove-wants verb).
fn unwant(dev: &str) -> Vec<String> {
    vec!["sh".into(), "-c".into(), format!("rm -f /etc/systemd/system/remote-fs-pre.target.wants/nbd@{dev}.service && systemctl daemon-reload")]
}

/// `systemctl add-wants remote-fs-pre.target nbd@DEV.service`.
fn want(dev: &str) -> Vec<String> {
    vec!["systemctl".into(), "add-wants".into(), "remote-fs-pre.target".into(), format!("nbd@{dev}.service")]
}

/// nbd@nbdN.service is wanted by remote-fs-pre.target (how the panel connects it at boot).
fn nbd_wanted(ctx: &Ctx, dev: &str) -> bool {
    ctx.exists(&format!("/etc/systemd/system/remote-fs-pre.target.wants/nbd@{dev}.service"))
}

/// nbd@nbdN.service is enabled the package's way (tied to the device).
fn nbd_enabled(ctx: &Ctx, dev: &str) -> bool {
    ctx.cmd(&["systemctl", "is-enabled", &format!("nbd@{dev}.service")]).out.trim() == "enabled" && !nbd_wanted(ctx, dev)
}

/// Read the network block devices.
pub fn read(ctx: &Ctx) -> State {
    let mut st = State { nbd_client: ctx.have("nbd-client"), nbd_module: ctx.exists("/sys/module/nbd"), udevadm: ctx.have("udevadm"), iscsiadm: ctx.have("iscsiadm"), ..Default::default() };
    let mounts = ctx.file("/proc/self/mounts").unwrap_or_default();
    let swaps = ctx.file("/proc/swaps").unwrap_or_default();
    // a test's devices aren't this machine's
    let claimed = if ctx.is_fake() { |_: &str| Ok(false) } else { claimed };
    let mut by_dev: BTreeMap<String, Nbd> = BTreeMap::new();
    for (dev, host, export, opts) in nbdtab(&ctx.file(NBDTAB).unwrap_or_default()) {
        by_dev.insert(dev.clone(), Nbd { dev, host, export, opts, ..Default::default() });
    }
    for name in ctx.list("/sys/block").into_iter().filter(|n| n.starts_with("nbd")) {
        let connected = ctx.exists(&format!("/sys/block/{name}/pid"));
        if !connected && !by_dev.contains_key(&name) {
            continue;
        }
        let e = by_dev.entry(name.clone()).or_insert_with(|| Nbd { dev: name.clone(), ..Default::default() });
        e.connected = connected;
        e.size = disk_size(ctx, &name);
    }
    for n in by_dev.values_mut() {
        n.boot = nbd_wanted(ctx, &n.dev) || nbd_enabled(ctx, &n.dev);
        // (one that isn't connected is only looked up: nothing has it to itself any more)
        (n.mounted, n.held, n.unsure) = used(ctx, &mounts, &swaps, &n.dev, if n.connected { claimed } else { |_| Ok(false) });
    }
    st.nbd = by_dev.into_values().collect();
    if st.iscsiadm {
        st.initiator = ctx.file("/etc/iscsi/initiatorname.iscsi").unwrap_or_default().lines().find_map(|l| l.trim().strip_prefix("InitiatorName=").map(str::to_string)).unwrap_or_default();
        let sess = sessions(&ctx.cmd(&["iscsiadm", "-m", "session", "-P", "3"]).out);
        let mut list: Vec<Iscsi> = Vec::new();
        for (portal, target) in nodes(&ctx.cmd(&["iscsiadm", "-m", "node"]).out) {
            let startup = ctx.cmd(&["iscsiadm", "-m", "node", "-T", &target, "-p", &portal]).out;
            let boot = startup.lines().any(|l| l.trim().replace(' ', "") == "node.startup=automatic");
            list.push(Iscsi { target, portal, boot, ..Default::default() });
        }
        for (target, portal, disks) in sess {
            match list.iter_mut().find(|i| i.target == target && (i.portal == portal || portal.is_empty())) {
                Some(i) => {
                    i.logged_in = true;
                    i.disks = disks;
                }
                None => list.push(Iscsi { target, portal, logged_in: true, disks, ..Default::default() }),
            }
        }
        for i in list.iter_mut() {
            i.size = i.disks.iter().map(|d| disk_size(ctx, d)).sum();
            for d in &i.disks {
                let (m, h, u) = used(ctx, &mounts, &swaps, d, claimed);
                i.mounted.extend(m);
                i.held.extend(h);
                i.unsure.extend(u);
            }
            // an array over two of its disks is one thing in the way
            i.held.sort();
            i.held.dedup();
        }
        st.iscsi = list;
    }
    st
}

/// A disk's size in bytes; 0 when it has none. The kernel counts in sectors of 512 bytes whatever the
/// disk's own are (Documentation/ABI/stable/sysfs-block).
fn disk_size(ctx: &Ctx, name: &str) -> u64 {
    ctx.file(&format!("/sys/block/{name}/size")).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) * 512
}

/// A host name or address with an optional :port, nothing a shell or a file would read otherwise.
fn valid_host(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

/// An export name: printable, no spaces (it is a word in nbdtab).
fn valid_export(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.chars().all(|c| c.is_ascii_graphic() && c != '#' && c != ',')
}

/// An iSCSI name: iqn.YYYY-MM.reverse.domain[:id], or eui.16-hex (RFC 3720 section 3.2.6).
pub fn valid_iqn(s: &str) -> bool {
    (s.starts_with("iqn.") && s.len() > 12 && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))) || (s.starts_with("eui.") && s.len() == 20 && s[4..].chars().all(|c| c.is_ascii_hexdigit()))
}

/// The packages a family needs for a kind of network disk.
fn package(family: Family, nbd: bool) -> Option<&'static str> {
    match (family, nbd) {
        (Family::Debian, true) => Some("nbd-client"),
        (Family::Rhel, true) => Some("nbd"),
        (Family::Debian, false) => Some("open-iscsi"),
        (Family::Rhel, false) => Some("iscsi-initiator-utils"),
        _ => None,
    }
}

/// An install step for the client when it isn't installed (undone by removing it).
fn install_step(ctx: &Ctx, nbd: bool, have: bool, plan: &mut Plan) -> Result<(), String> {
    if have {
        return Ok(());
    }
    let pkg = package(ctx.family, nbd).ok_or_else(|| format!("install {} first", if nbd { "nbd-client" } else { "open-iscsi (iscsiadm)" }))?;
    let inst = crate::sys::packages::install_argv(ctx.family, &[pkg]).ok_or("no supported package manager")?;
    let rm = crate::sys::packages::remove_argv(ctx.family, &[pkg]).ok_or("no supported package manager")?;
    plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
    plan.notes.push(format!("installs {pkg}{}", if ctx.family == Family::Rhel && nbd { " (from EPEL on RHEL and its rebuilds)" } else { "" }));
    Ok(())
}

/// The first NBD device that is neither connected nor in nbdtab.
pub fn free_nbd(st: &State, ctx: &Ctx) -> String {
    (0..128).map(|n| format!("nbd{n}")).find(|d| !st.nbd.iter().any(|x| &x.dev == d) && (!ctx.exists(&format!("/sys/block/{d}")) || !ctx.exists(&format!("/sys/block/{d}/pid")))).unwrap_or_else(|| "nbd0".into())
}

/// Connect an NBD export: the device's line in /etc/nbdtab, the module loaded (and at boot),
/// `nbd-client nbdN`, and nbd@nbdN.service enabled when it should connect at boot.
pub fn nbd_connect_plan(ctx: &Ctx, st: &State, host: &str, export: &str, port: &str, dev: &str, boot: bool) -> Result<Plan, String> {
    let host = host.trim();
    if !valid_host(host) {
        return Err("Server: a host name or address".into());
    }
    let export = export.trim();
    if !valid_export(export) {
        return Err("Export: the export's name on the server (no spaces, # or commas)".into());
    }
    let port: u16 = match port.trim() {
        "" => NBD_PORT,
        p => p.parse().ok().filter(|p| *p > 0).ok_or("Port: a number from 1 to 65535")?,
    };
    let dev = match dev.trim().trim_start_matches("/dev/") {
        "" => free_nbd(st, ctx),
        d if d.starts_with("nbd") && d[3..].parse::<u32>().is_ok() => d.to_string(),
        d => return Err(format!("{}: a device such as nbd0", crate::util::sanitize(d))),
    };
    if st.nbd.iter().any(|n| n.dev == dev && (n.connected || !n.host.is_empty())) {
        return Err(format!("{dev} is in use (connected or in {NBDTAB})"));
    }
    let mut plan = Plan::new(format!("Connect the NBD export {export} on {host}{} as /dev/{dev}", if port == NBD_PORT { String::new() } else { format!(":{port}") }), "netdisk");
    install_step(ctx, true, st.nbd_client, &mut plan)?;
    load_module(st, &mut plan);
    let old = ctx.file(NBDTAB).unwrap_or_default();
    let mut text = old.clone();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    if text.is_empty() {
        text.push_str("# nbdtab(5): DEVICE HOST EXPORT [OPTIONS]\n");
    }
    let opts = if port == NBD_PORT { "timeout=30".to_string() } else { format!("port={port},timeout=30") };
    text.push_str(&format!("{dev} {host} {export} {opts}\n"));
    plan.steps.push(Step::Write { path: NBDTAB.into(), content: text, mode: 0o644 });
    plan.steps.push(Step::run_undo(&["nbd-client", &dev], &["nbd-client", "-d", &format!("/dev/{dev}")]));
    if boot {
        // its [Install] section only ties it to the device: wanted by remote-fs-pre.target, it
        // runs at every boot before network file systems mount
        boot_on_steps(ctx, &dev, &mut plan);
    }
    plan.notes.push(format!("/dev/{dev} is a disk like any other: format it and mount it (Storage › Disks, fstab with _netdev)"));
    Ok(plan)
}

/// Disconnect an NBD device: `nbd-client -d`, its nbdtab line and its boot unit taken away.
pub fn nbd_disconnect_plan(ctx: &Ctx, st: &State, dev: &str) -> Result<Plan, String> {
    let dev = dev.trim().trim_start_matches("/dev/");
    let n = st.nbd.iter().find(|n| n.dev == dev).ok_or_else(|| format!("no NBD device {}", crate::util::sanitize(dev)))?;
    refuse_used(&format!("/dev/{dev}"), &n.mounted, &n.held)?;
    let mut plan = Plan::new(format!("Disconnect /dev/{dev}{}", if n.host.is_empty() { String::new() } else { format!(" ({} on {})", n.export, n.host) }), "netdisk");
    unsure_note(&mut plan, &n.unsure);
    if n.connected {
        let undo = if n.host.is_empty() { vec!["true".to_string()] } else { vec!["nbd-client".to_string(), dev.to_string()] };
        plan.steps.push(Step::Run { argv: vec!["nbd-client".into(), "-d".into(), format!("/dev/{dev}")], undo: Some(undo) });
    }
    boot_off_steps(ctx, dev, &mut plan);
    if !n.host.is_empty() {
        let text = ctx.file(NBDTAB).unwrap_or_default();
        let left: Vec<&str> = text.lines().filter(|l| l.split('#').next().unwrap_or("").split_whitespace().next().map(|d| d.trim_start_matches("/dev/")) != Some(dev)).collect();
        plan.steps.push(Step::Write { path: NBDTAB.into(), content: left.join("\n") + "\n", mode: 0o644 });
    }
    if plan.steps.is_empty() {
        return Err(format!("/dev/{dev} is neither connected nor configured"));
    }
    Ok(plan)
}

/// NBD at boot on or off for a configured device.
pub fn nbd_boot_plan(ctx: &Ctx, st: &State, dev: &str, on: bool) -> Result<Plan, String> {
    let n = st.nbd.iter().find(|n| n.dev == dev).ok_or_else(|| format!("no NBD device {}", crate::util::sanitize(dev)))?;
    if n.host.is_empty() {
        return Err(format!("/dev/{dev} isn't in {NBDTAB}: nothing to connect at boot"));
    }
    let mut plan = Plan::new(format!("{} /dev/{dev} at boot", if on { "Connect" } else { "Don't connect" }), "netdisk");
    // on again: a drop-in an older ctrlpanel wrote (before the ExecCondition that stops a restart
    // loop when an iSCSI login starts remote-fs-pre.target) is brought up to date
    if on && n.boot {
        let current = dropin(systemd_version(ctx));
        if let Some(old) = ctx.file(&dropin_path(dev))
            && old.starts_with("# written by ctrlpanel")
            && old != current
        {
            let mut p = Plan::new(format!("Update /dev/{dev}'s boot drop-in (written by an older ctrlpanel)"), "netdisk").step(Step::Write { path: dropin_path(dev), content: current, mode: 0o644 });
            p.after.push(vec!["systemctl".into(), "daemon-reload".into()]);
            return Ok(p);
        }
    }
    if on == n.boot {
        return Err(format!("/dev/{dev} is {} at boot already", if on { "connected" } else { "not connected" }));
    }
    if on {
        boot_on_steps(ctx, dev, &mut plan);
    } else {
        boot_off_steps(ctx, dev, &mut plan);
    }
    if plan.steps.is_empty() {
        return Err(format!("/dev/{dev} is {} at boot already", if on { "connected" } else { "not connected" }));
    }
    Ok(plan)
}

/// IP or host with the iSCSI port when none is given.
fn portal(p: &str) -> Result<String, String> {
    let p = p.trim();
    if !valid_host(p) {
        return Err("Portal: the target's address, IP[:port]".into());
    }
    // an IPv6 address goes in brackets; a bare host or IPv4 gets :3260
    let has_port = if p.starts_with('[') { p.contains("]:") } else { p.matches(':').count() == 1 };
    Ok(if has_port { p.to_string() } else { format!("{p}:3260") })
}

/// sendtargets discovery without saving node records: (portal, target) found.
pub fn discover(ctx: &Ctx, p: &str) -> Result<Vec<(String, String)>, String> {
    if !ctx.have("iscsiadm") {
        // its package: iscsi-initiator-utils on the RHEL family, open-iscsi elsewhere
        let pkg = if ctx.family == crate::distro::Family::Rhel { "iscsi-initiator-utils" } else { "open-iscsi" };
        return Err(format!("iscsiadm isn't installed (the {pkg} package)"));
    }
    let p = portal(p)?;
    let o = ctx.cmd(&["iscsiadm", "-m", "discovery", "-t", "sendtargets", "-p", &p, "-o", "nonpersistent"]);
    if !o.ok() {
        return Err(format!("discovery on {p}: {}", o.reason()));
    }
    let found = nodes(&o.out);
    if found.is_empty() {
        return Err(format!("{p} offers no target to this initiator"));
    }
    Ok(found)
}

/// The unit that logs in to the automatic nodes at boot: iscsi-starter.service on Fedora and RHEL
/// 9 and later (wanted by sysinit.target, it starts iscsi.service, whose own [Install] is only
/// Also=iscsi-starter.service: so `systemctl is-enabled iscsi` says "indirect" whether or not
/// anything starts it), open-iscsi.service on Debian and Ubuntu, iscsi.service before either.
fn iscsi_boot_unit(ctx: &Ctx) -> Option<&'static str> {
    ["iscsi-starter.service", "open-iscsi.service", "iscsi.service"].into_iter().find(|u| unit_exists(ctx, u))
}

fn unit_exists(ctx: &Ctx, unit: &str) -> bool {
    ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"].iter().any(|d| ctx.exists(&format!("{d}/{unit}")))
}

/// Steps that make sure the automatic nodes are logged in at boot: the unit that does it, and
/// iscsid's socket (which the login asks iscsid through), each enabled when it isn't. The
/// distributions' presets enable both, so this is usually nothing. Each undo disables only the
/// unit it enabled: never iscsi.service or iscsid.service, whose Also= would disable the starter
/// or the socket with them.
fn iscsi_boot_steps(ctx: &Ctx, plan: &mut Plan) {
    let enabled = |u: &str| matches!(ctx.cmd(&["systemctl", "is-enabled", u]).out.trim(), "enabled" | "static" | "alias");
    let mut units: Vec<&str> = iscsi_boot_unit(ctx).into_iter().collect();
    if unit_exists(ctx, "iscsid.socket") && !enabled("iscsid.service") {
        units.push("iscsid.socket");
    }
    for u in units {
        if !enabled(u) {
            plan.steps.push(Step::run_undo(&["systemctl", "enable", u], &["systemctl", "disable", u]));
        }
    }
}

/// Log in to an iSCSI target: its node record, node.startup, the login (and the units that log in
/// at boot, if they're off).
pub fn iscsi_login_plan(ctx: &Ctx, st: &State, p: &str, target: &str, boot: bool) -> Result<Plan, String> {
    let p = portal(p)?;
    let target = target.trim();
    if !valid_iqn(target) {
        return Err("Target: an iSCSI name (iqn.YYYY-MM.domain:name)".into());
    }
    if st.iscsi.iter().any(|i| i.target == target && i.logged_in) {
        return Err(format!("{target} is logged in already"));
    }
    let known = st.iscsi.iter().find(|i| i.target == target && i.portal == p);
    let was = if known.is_some_and(|i| i.boot) { "automatic" } else { "manual" };
    let mut plan = Plan::new(format!("Log in to the iSCSI target {target} at {p}"), "netdisk");
    install_step(ctx, false, st.iscsiadm, &mut plan)?;
    let node = |op: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = ["iscsiadm", "-m", "node", "-T", target, "-p", &p].iter().map(|s| s.to_string()).collect();
        v.extend(op.iter().map(|s| s.to_string()));
        v
    };
    if known.is_none() {
        plan.steps.push(Step::Run { argv: node(&["-o", "new"]), undo: Some(node(&["-o", "delete"])) });
    }
    let startup = if boot { "automatic" } else { "manual" };
    plan.steps.push(Step::Run { argv: node(&["-o", "update", "-n", "node.startup", "-v", startup]), undo: Some(node(&["-o", "update", "-n", "node.startup", "-v", was])) });
    plan.steps.push(Step::Run { argv: node(&["--login"]), undo: Some(node(&["--logout"])) });
    if boot {
        iscsi_boot_steps(ctx, &mut plan);
    }
    plan.notes.push("the target's disk appears as a new /dev/sdX: format it and mount it (Storage › Disks, fstab with _netdev)".into());
    Ok(plan)
}

/// Connect or log in now, as configured, leaving what happens at boot alone: an NBD device
/// from its nbdtab line, an iSCSI target from its node record. For one that is configured but
/// not connected: after a reboot with boot off, after `down`, or after a server went away.
/// Load the nbd module when it isn't, then wait for udev: loading it adds /dev/nbd0 to nbd15,
/// and udev probing a new device holds it open, so nbd-client right away can find it busy
/// ("nbd0 already in use"; seen once in a Fedora 44 VM, a retry connected).
fn load_module(st: &State, plan: &mut Plan) {
    if !st.nbd_module {
        plan.steps.push(Step::Run { argv: vec!["modprobe".into(), "nbd".into()], undo: Some(vec!["true".into()]) });
        if st.udevadm {
            plan.steps.push(Step::Run { argv: vec!["udevadm".into(), "settle".into(), "--timeout=30".into()], undo: Some(vec!["true".into()]) });
        }
    }
}

pub fn up_plan(st: &State, what: &str) -> Result<Plan, String> {
    let w = what.trim().trim_start_matches("/dev/");
    if let Some(n) = st.nbd.iter().find(|n| n.dev == w) {
        if n.connected {
            return Err(format!("/dev/{w} is connected already"));
        }
        if n.host.is_empty() {
            return Err(format!("/dev/{w} has no line in {NBDTAB} to connect from: add it with n"));
        }
        let mut plan = Plan::new(format!("Connect /dev/{w} ({} on {})", n.export, n.host), "netdisk");
        load_module(st, &mut plan);
        plan.steps.push(Step::Run { argv: vec!["nbd-client".into(), w.into()], undo: Some(vec!["nbd-client".into(), "-d".into(), format!("/dev/{w}")]) });
        return Ok(plan);
    }
    if let Some(i) = st.iscsi.iter().find(|i| i.target == what.trim()) {
        if i.logged_in {
            return Err(format!("{} is logged in already", i.target));
        }
        let node = |op: &str| -> Vec<String> { ["iscsiadm", "-m", "node", "-T", &i.target, "-p", &i.portal, op].iter().map(|s| s.to_string()).collect() };
        return Ok(Plan::new(format!("Log in to the iSCSI target {} at {}", i.target, i.portal), "netdisk").step(Step::Run { argv: node("--login"), undo: Some(node("--logout")) }));
    }
    Err(format!("no NBD device or iSCSI target {}", crate::util::sanitize(what)))
}

/// Disconnect or log out now, keeping the configuration (nbdtab, the node record, boot), so `up`
/// brings it back. Refused while its disk is in use.
pub fn down_plan(st: &State, what: &str) -> Result<Plan, String> {
    let w = what.trim().trim_start_matches("/dev/");
    if let Some(n) = st.nbd.iter().find(|n| n.dev == w) {
        if !n.connected {
            return Err(format!("/dev/{w} isn't connected"));
        }
        refuse_used(&format!("/dev/{w}"), &n.mounted, &n.held)?;
        if n.host.is_empty() {
            return Err(format!("/dev/{w} isn't in {NBDTAB}, so it couldn't be brought back: disconnect it with x"));
        }
        let mut plan = Plan::new(format!("Disconnect /dev/{w} for now ({} on {}; its configuration stays)", n.export, n.host), "netdisk")
            .step(Step::Run { argv: vec!["nbd-client".into(), "-d".into(), format!("/dev/{w}")], undo: Some(vec!["nbd-client".into(), w.into()]) });
        unsure_note(&mut plan, &n.unsure);
        return Ok(plan);
    }
    if let Some(i) = st.iscsi.iter().find(|i| i.target == what.trim()) {
        if !i.logged_in {
            return Err(format!("{} isn't logged in", i.target));
        }
        refuse_used("its disk", &i.mounted, &i.held)?;
        let node = |op: &str| -> Vec<String> { ["iscsiadm", "-m", "node", "-T", &i.target, "-p", &i.portal, op].iter().map(|s| s.to_string()).collect() };
        let mut plan = Plan::new(format!("Log out of the iSCSI target {} for now (its node record stays)", i.target), "netdisk").step(Step::Run { argv: node("--logout"), undo: Some(node("--login")) });
        unsure_note(&mut plan, &i.unsure);
        return Ok(plan);
    }
    Err(format!("no NBD device or iSCSI target {}", crate::util::sanitize(what)))
}

/// Log out of an iSCSI target and forget it (its node record).
pub fn iscsi_logout_plan(st: &State, target: &str) -> Result<Plan, String> {
    let i = st.iscsi.iter().find(|i| i.target == target).ok_or_else(|| format!("no iSCSI target {}", crate::util::sanitize(target)))?;
    refuse_used("its disk", &i.mounted, &i.held)?;
    let node = |op: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = ["iscsiadm", "-m", "node", "-T", &i.target, "-p", &i.portal].iter().map(|s| s.to_string()).collect();
        v.extend(op.iter().map(|s| s.to_string()));
        v
    };
    let mut plan = Plan::new(format!("Log out of the iSCSI target {} at {}{}", i.target, i.portal, if i.disks.is_empty() { String::new() } else { format!(" (/dev/{})", i.disks.join(", /dev/")) }), "netdisk");
    unsure_note(&mut plan, &i.unsure);
    if i.logged_in {
        plan.steps.push(Step::Run { argv: node(&["--logout"]), undo: Some(node(&["--login"])) });
    }
    let startup = if i.boot { "automatic" } else { "manual" };
    // the names are the script's arguments, never part of its text: the target's comes from the
    // server's discovery answer, and iscsiadm checks no more than its length
    let back = "iscsiadm -m node -o new -T \"$1\" -p \"$2\" && iscsiadm -m node -T \"$1\" -p \"$2\" -o update -n node.startup -v \"$3\"";
    plan.steps.push(Step::Run { argv: node(&["-o", "delete"]), undo: Some(crate::engine::owned(&["sh", "-c", back, "sh", &i.target, &i.portal, startup])) });
    Ok(plan)
}

/// iSCSI at boot on or off (node.startup).
pub fn iscsi_boot_plan(ctx: &Ctx, st: &State, target: &str, on: bool) -> Result<Plan, String> {
    let i = st.iscsi.iter().find(|i| i.target == target).ok_or_else(|| format!("no iSCSI target {}", crate::util::sanitize(target)))?;
    if i.boot == on {
        return Err(format!("{target} is {} at boot already", if on { "logged in" } else { "not logged in" }));
    }
    let v = |s: &str| -> Vec<String> { ["iscsiadm", "-m", "node", "-T", &i.target, "-p", &i.portal, "-o", "update", "-n", "node.startup", "-v", s].iter().map(|x| x.to_string()).collect() };
    let mut plan = Plan::new(format!("{} {target} at boot", if on { "Log in to" } else { "Don't log in to" }), "netdisk").step(Step::Run { argv: v(if on { "automatic" } else { "manual" }), undo: Some(v(if on { "manual" } else { "automatic" })) });
    if on {
        iscsi_boot_steps(ctx, &mut plan);
    }
    Ok(plan)
}

/// The state as lines, for the command line.
pub fn describe(st: &State) -> Vec<String> {
    let mut v = Vec::new();
    v.push(format!("NBD: nbd-client {}, module {}", if st.nbd_client { "installed" } else { "not installed" }, if st.nbd_module { "loaded" } else { "not loaded" }));
    if st.nbd.is_empty() {
        v.push("  none".into());
    }
    for n in &st.nbd {
        v.push(format!(
            "  /dev/{:<7} {:<13} {}{}{}{}",
            n.dev,
            if n.connected { "connected" } else { "disconnected" },
            if n.host.is_empty() { "(not in /etc/nbdtab)".to_string() } else { format!("{} on {}", n.export, n.host) },
            if n.connected { format!("  {}", crate::util::fmt_bytes(n.size)) } else { String::new() },
            if n.boot { "  at boot" } else { "" },
            if n.mounted.is_empty() { String::new() } else { format!("  mounted on {}", n.mounted.join(", ")) }
        ));
    }
    v.push(String::new());
    v.push(format!("iSCSI: iscsiadm {}{}", if st.iscsiadm { "installed" } else { "not installed" }, if st.initiator.is_empty() { String::new() } else { format!(", initiator {}", st.initiator) }));
    if st.iscsi.is_empty() {
        v.push("  none".into());
    }
    for i in &st.iscsi {
        v.push(format!(
            "  {} at {}  {}{}{}{}",
            i.target,
            i.portal,
            if i.logged_in { "logged in" } else { "logged out" },
            if i.disks.is_empty() { String::new() } else { format!("  /dev/{}", i.disks.join(", /dev/")) },
            if i.boot { "  at boot" } else { "" },
            if i.mounted.is_empty() { String::new() } else { format!("  mounted on {}", i.mounted.join(", ")) }
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Logging in to a known target that logged in at boot, without that this time: the rollback puts its
    /// node.startup back to what it was.
    #[test]
    fn a_login_puts_node_startup_back() {
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-netdisk-startup-{}", std::process::id())));
        let ctx = Ctx::fake(root, Family::Debian, &[]);
        for was in [true, false] {
            let st = State { iscsiadm: true, iscsi: vec![Iscsi { target: "iqn.2024-01.org.example:disk1".into(), portal: "192.0.2.10:3260".into(), boot: was, ..Default::default() }], ..Default::default() };
            for boot in [true, false] {
                let p = iscsi_login_plan(&ctx, &st, "192.0.2.10", "iqn.2024-01.org.example:disk1", boot).unwrap();
                let Step::Run { argv, undo: Some(u) } = &p.steps[0] else { panic!("{:?}", p.steps) };
                let word = |b: bool| if b { "automatic" } else { "manual" };
                assert_eq!((argv.last().unwrap().as_str(), u.last().unwrap().as_str()), (word(boot), word(was)));
            }
        }
    }
    use crate::fsys::Root;

    /// The boot drop-in retries only where systemd can restart a oneshot unit (244 and later): before,
    /// Restart= other than no makes the unit fail to load.
    #[test]
    fn nbd_dropin_by_systemd() {
        let st = State { nbd_client: true, nbd_module: true, ..Default::default() };
        let dropin_of = |version: &str| -> (String, Vec<String>) {
            let ctx = Ctx::fake(Root::default(), Family::Rhel, &[("systemctl --version", 0, version)]);
            let p = nbd_connect_plan(&ctx, &st, "10.0.0.5", "data", "10809", "nbd0", true).unwrap();
            let d = p.steps.iter().find_map(|s| match s {
                Step::Write { path, content, .. } if path.ends_with("ctrlpanel.conf") => Some(content.clone()),
                _ => None,
            });
            (d.unwrap(), p.notes)
        };
        let (new, notes) = dropin_of("systemd 252 (252.39-1~deb12u1)\n+PAM +AUDIT\n");
        assert!(new.contains("Wants=network-online.target") && new.contains("Restart=on-failure") && new.contains("StartLimitBurst=30"), "{new}");
        assert!(new.contains("ExecCondition=/bin/sh -c 'test ! -e /sys/block/%i/pid'"), "skips when connected already: {new}");
        assert!(!notes.iter().any(|n| n.contains("tries once")));
        let (old, notes) = dropin_of("systemd 239 (239-82.el8_10.5)\n+PAM +AUDIT\n");
        assert!(old.contains("After=network-online.target") && !old.contains("Restart") && !old.contains("StartLimit") && !old.contains("ExecCondition"), "{old}");
        let (v243, _) = dropin_of("systemd 243 (243)\n");
        assert!(v243.contains("ExecCondition") && !v243.contains("Restart"), "243: the condition, no retries: {v243}");
        assert!(notes.iter().any(|n| n.contains("systemd 239") && n.contains("tries once")), "{notes:?}");
        assert!(!dropin_of("").0.contains("Restart"), "unknown: no Restart= (the unit stays loadable)");
        // boot on again: an older ctrlpanel's drop-in is brought up to date; a current one is left
        let older = "# written by ctrlpanel: connect once the network is up, and retry while the server comes up\n[Unit]\nWants=network-online.target\nAfter=network-online.target\nStartLimitIntervalSec=600\nStartLimitBurst=30\n\n[Service]\nRestart=on-failure\nRestartSec=10\n";
        let on = State { nbd_client: true, nbd_module: true, nbd: vec![Nbd { dev: "nbd0".into(), host: "10.0.0.5".into(), export: "data".into(), boot: true, ..Default::default() }], ..Default::default() };
        let with = |content: &str| {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let root = Root(std::env::temp_dir().join(format!("ctrlpanel-nd-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst))));
            root.write_atomic(&dropin_path("nbd0"), content.as_bytes(), 0o644, None).unwrap();
            let dir = root.0.clone();
            let r = nbd_boot_plan(&Ctx::fake(root, Family::Rhel, &[("systemctl --version", 0, "systemd 252 (252.39-1~deb12u1)\n")]), &on, "nbd0", true);
            let _ = std::fs::remove_dir_all(dir);
            r
        };
        let p = with(older).unwrap();
        assert!(p.title.contains("Update") && matches!(&p.steps[..], [Step::Write { content, .. }] if content.contains("ExecCondition")), "{}", p.title);
        assert!(with(&dropin(252)).unwrap_err().contains("already"), "a current drop-in: nothing to do");
        assert!(with("[Service]\nRestart=always\n").unwrap_err().contains("already"), "someone else's drop-in is left alone");
    }

    /// up and down: what each runs and undoes, and what they refuse.
    #[test]
    fn up_and_down() {
        let nbd = |connected: bool, host: &str, mounted: &[&str]| Nbd { dev: "nbd0".into(), host: host.into(), export: "data".into(), connected, mounted: mounted.iter().map(|m| m.to_string()).collect(), ..Default::default() };
        let iscsi = |logged_in: bool| Iscsi { target: "iqn.2026-12.test:d1".into(), portal: "10.0.0.5:3260".into(), logged_in, ..Default::default() };
        let st = |n: Nbd, i: Iscsi, module: bool| State { nbd_client: true, nbd_module: module, nbd: vec![n], iscsiadm: true, iscsi: vec![i], ..Default::default() };
        let argvs = |p: &Plan| p.steps.iter().filter_map(|s| match s { Step::Run { argv, undo } => Some((argv.join(" "), undo.clone().unwrap_or_default().join(" "))), _ => None }).collect::<Vec<_>>();
        // up: from nbdtab, loading the module when it isn't
        let p = up_plan(&st(nbd(false, "10.0.0.5", &[]), iscsi(false), false), "/dev/nbd0").unwrap();
        assert_eq!(argvs(&p), [("modprobe nbd".to_string(), "true".to_string()), ("nbd-client nbd0".into(), "nbd-client -d /dev/nbd0".into())]);
        // with udevadm, udev's probing of the new devices is waited for before connecting
        let p = up_plan(&State { udevadm: true, ..st(nbd(false, "10.0.0.5", &[]), iscsi(false), false) }, "nbd0").unwrap();
        assert_eq!(argvs(&p)[..2], [("modprobe nbd".to_string(), "true".to_string()), ("udevadm settle --timeout=30".into(), "true".into())]);
        assert!(up_plan(&st(nbd(true, "10.0.0.5", &[]), iscsi(false), true), "nbd0").unwrap_err().contains("already"));
        assert!(up_plan(&st(nbd(false, "", &[]), iscsi(false), true), "nbd0").unwrap_err().contains("nbdtab"));
        let p = up_plan(&st(nbd(false, "h", &[]), iscsi(false), true), "iqn.2026-12.test:d1").unwrap();
        assert_eq!(argvs(&p), [("iscsiadm -m node -T iqn.2026-12.test:d1 -p 10.0.0.5:3260 --login".to_string(), "iscsiadm -m node -T iqn.2026-12.test:d1 -p 10.0.0.5:3260 --logout".to_string())]);
        // down: keeps the configuration, refuses mounted disks and unconfigured devices
        let p = down_plan(&st(nbd(true, "10.0.0.5", &[]), iscsi(true), true), "nbd0").unwrap();
        assert_eq!(argvs(&p), [("nbd-client -d /dev/nbd0".to_string(), "nbd-client nbd0".to_string())]);
        assert_eq!(p.steps.len(), 1, "no nbdtab or boot change");
        assert!(down_plan(&st(nbd(true, "h", &["/mnt/nbd"]), iscsi(true), true), "nbd0").unwrap_err().contains("mounted on /mnt/nbd"));
        assert!(down_plan(&st(nbd(true, "", &[]), iscsi(true), true), "nbd0").unwrap_err().contains("x"));
        assert!(down_plan(&st(nbd(false, "h", &[]), iscsi(true), true), "nbd0").unwrap_err().contains("isn't connected"));
        let p = down_plan(&st(nbd(false, "h", &[]), iscsi(true), true), "iqn.2026-12.test:d1").unwrap();
        assert!(argvs(&p)[0].0.ends_with("--logout") && argvs(&p)[0].1.ends_with("--login"));
        assert!(down_plan(&st(nbd(false, "h", &[]), iscsi(false), true), "iqn.2026-12.test:d1").unwrap_err().contains("isn't logged in"));
        assert!(up_plan(&st(nbd(false, "h", &[]), iscsi(false), true), "nbd9").unwrap_err().contains("no NBD device"));
    }

    /// Which units a login at boot enables: Fedora and RHEL's iscsi-starter.service (never
    /// iscsi.service, whose `is-enabled` is "indirect" either way and whose disable would take the
    /// starter with it), Debian's open-iscsi.service, iscsid.socket; nothing when they're on.
    #[test]
    fn iscsi_boot_units() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-netdisk-{}", std::process::id()));
        let fedora = Root(dir.join("fedora"));
        for u in ["iscsi.service", "iscsi-starter.service", "iscsid.service", "iscsid.socket"] {
            fedora.write_atomic(&format!("/usr/lib/systemd/system/{u}"), b"[Unit]\n", 0o644, None).unwrap();
        }
        let st = State { iscsiadm: true, ..Default::default() };
        let enables = |ctx: &Ctx| -> Vec<String> {
            let p = iscsi_login_plan(ctx, &st, "127.0.0.1", "iqn.2026-12.test:d1", true).unwrap();
            p.steps.iter().filter_map(|s| match s {
                Step::Run { argv, undo } if argv[..2] == ["systemctl", "enable"] => {
                    assert_eq!(undo.as_ref().unwrap()[..], ["systemctl", "disable", argv[2].as_str()], "the undo disables only what it enabled");
                    Some(argv[2].clone())
                }
                _ => None,
            }).collect()
        };
        // the presets: the starter and the socket on, iscsi.service "indirect", iscsid.service off
        let on = Ctx::fake(fedora.clone(), Family::Rhel, &[("systemctl is-enabled iscsi-starter.service", 0, "enabled\n"), ("systemctl is-enabled iscsi.service", 0, "indirect\n"), ("systemctl is-enabled iscsid.socket", 0, "enabled\n"), ("systemctl is-enabled iscsid.service", 1, "disabled\n")]);
        assert!(enables(&on).is_empty(), "{:?}", enables(&on));
        let off = Ctx::fake(fedora, Family::Rhel, &[("systemctl is-enabled iscsi-starter.service", 1, "disabled\n"), ("systemctl is-enabled iscsi.service", 0, "indirect\n"), ("systemctl is-enabled iscsid.socket", 1, "disabled\n"), ("systemctl is-enabled iscsid.service", 1, "disabled\n")]);
        assert_eq!(enables(&off), ["iscsi-starter.service", "iscsid.socket"]);
        let debian = Root(dir.join("debian"));
        for u in ["open-iscsi.service", "iscsid.service", "iscsid.socket"] {
            debian.write_atomic(&format!("/lib/systemd/system/{u}"), b"[Unit]\n", 0o644, None).unwrap();
        }
        let deb = Ctx::fake(debian, Family::Debian, &[("systemctl is-enabled open-iscsi.service", 1, "disabled\n"), ("systemctl is-enabled iscsid.socket", 0, "enabled\n"), ("systemctl is-enabled iscsid.service", 1, "disabled\n")]);
        assert_eq!(enables(&deb), ["open-iscsi.service"]);
        // not at boot: nothing enabled
        assert!(!iscsi_login_plan(&off, &st, "127.0.0.1", "iqn.2026-12.test:d1", false).unwrap().steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv[0] == "systemctl")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// nbdtab: device (with or without /dev/), host, export, options; comments skipped.
    #[test]
    fn nbdtab_lines() {
        let t = "# nbdtab\nnbd0 srv data timeout=30\n/dev/nbd1 10.0.0.2 backup port=10810 # second\n\nbad line\n";
        assert_eq!(nbdtab(t), vec![("nbd0".to_string(), "srv".into(), "data".into(), "timeout=30".into()), ("nbd1".into(), "10.0.0.2".into(), "backup".into(), "port=10810".into())]);
    }

    /// iscsiadm's session and node listings: target, portal, the attached disks.
    #[test]
    fn iscsiadm_output() {
        let s = "iSCSI Transport Class version 2.0-870\nTarget: iqn.2024-01.test:disk1 (non-flash)\n\tCurrent Portal: 127.0.0.1:3260,1\n\tPersistent Portal: 127.0.0.1:3260,1\n\t\t************************\n\t\tAttached SCSI devices:\n\t\t************************\n\t\tHost Number: 2\tState: running\n\t\tscsi2 Channel 00 Id 0 Lun: 0\n\t\tscsi2 Channel 00 Id 0 Lun: 1\n\t\t\tAttached scsi disk sdb\t\tState: running\n";
        assert_eq!(sessions(s), vec![("iqn.2024-01.test:disk1".to_string(), "127.0.0.1:3260".to_string(), vec!["sdb".to_string()])]);
        assert_eq!(nodes("127.0.0.1:3260,1 iqn.2024-01.test:disk1\n10.0.0.5:3260,1 iqn.2024-01.test:disk2\n"), vec![("127.0.0.1:3260".to_string(), "iqn.2024-01.test:disk1".to_string()), ("10.0.0.5:3260".into(), "iqn.2024-01.test:disk2".into())]);
    }

    /// What a target gives: the size of its disks, in the kernel's sectors of 512 bytes; none while it is
    /// logged out.
    #[test]
    fn a_target_has_the_size_of_its_disks() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-netdisk-size-{}", std::process::id())));
        for (d, t) in [("sdb", "2097152\n"), ("sdc", "4194304\n"), ("sdd", "8388608\n")] {
            root.write_atomic(&format!("/sys/block/{d}/size"), t.as_bytes(), 0o644, None).unwrap();
        }
        let session = "Target: iqn.2024-01.test:a (non-flash)\n\tCurrent Portal: 127.0.0.1:3260,1\n\t\t\tAttached scsi disk sdb\t\tState: running\n\t\t\tAttached scsi disk sdc\t\tState: running\n";
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[("iscsiadm -m session -P 3", 0, session), ("iscsiadm -m node", 0, "127.0.0.1:3260,1 iqn.2024-01.test:a\n127.0.0.1:3260,1 iqn.2024-01.test:b\n")]);
        let st = read(&ctx);
        let _ = std::fs::remove_dir_all(&root.0);
        assert_eq!(st.iscsi.iter().map(|i| (i.target.as_str(), i.logged_in, i.size)).collect::<Vec<_>>(), [("iqn.2024-01.test:a", true, 3 << 30), ("iqn.2024-01.test:b", false, 0)]);
    }

    /// Mounts of a device and its partitions, not of a longer name that starts the same.
    #[test]
    fn mounts_of() {
        let m = "/dev/nbd0p1 /mnt/a ext4 rw 0 0\n/dev/nbd10 /mnt/b ext4 rw 0 0\n/dev/sdb /srv xfs rw 0 0\n/dev/sdb1 /x ext4 rw 0 0\n";
        assert_eq!(mounted_on(m, "nbd0"), vec!["/mnt/a"]);
        assert_eq!(mounted_on(m, "nbd1"), Vec::<String>::new());
        assert_eq!(mounted_on(m, "sdb"), vec!["/srv", "/x"]);
    }

    /// Names, portals, the values the forms check.
    #[test]
    fn values() {
        assert!(valid_iqn("iqn.2024-01.lab.example:disk1") && valid_iqn("eui.02004567A425678D"));
        assert!(!valid_iqn("iqn.x") && !valid_iqn("disk1") && !valid_iqn("iqn.2024-01.a b"));
        assert_eq!(portal("10.0.0.5").unwrap(), "10.0.0.5:3260");
        assert_eq!(portal("10.0.0.5:3261").unwrap(), "10.0.0.5:3261");
        assert_eq!(portal("[fd00::5]").unwrap(), "[fd00::5]:3260");
        assert!(portal("a;b").is_err());
        assert!(valid_export("data") && !valid_export("two words") && !valid_export("a#b"));
    }

    /// A disk under LVM is in use though no line of the mounts names it: what is built on it is
    /// followed through sysfs holders, and logging out or disconnecting is refused.
    #[test]
    fn used_through_lvm() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-netdisk-lvm-{}", std::process::id())));
        for (p, t) in [("sdb/sdb1/partition", "1\n"), ("sdb1/partition", "1\n"), ("sdb/size", "1\n"), ("sdb1/holders/dm-3/x", ""), ("dm-3/dm/name", "vg-data\n"), ("dm-3/holders/md0/x", ""), ("nbd0/holders/dm-4/x", ""), ("dm-4/dm/name", "vg-idle\n"), ("sdc/size", "1\n")] {
            root.write_atomic(&format!("/sys/class/block/{p}"), t.as_bytes(), 0o644, None).unwrap();
        }
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        assert_eq!(uses(&ctx, "/dev/mapper/vg-data /srv xfs rw 0 0\n", "", "sdb"), (vec!["/srv".to_string()], vec!["vg-data".to_string(), "md0".into()]));
        assert_eq!(uses(&ctx, "/dev/sda1 / ext4 rw 0 0\n", "Filename Type Size Used Priority\n/dev/sdc partition 1 0 -2\n", "sdc"), (vec![], vec!["swap on sdc".to_string()]));
        let held = uses(&ctx, "", "", "nbd0").1;
        let st = State { nbd: vec![Nbd { dev: "nbd0".into(), host: "h".into(), connected: true, held, ..Default::default() }], iscsi: vec![Iscsi { target: "iqn.2026-12.test:d1".into(), logged_in: true, mounted: vec!["/srv".into()], ..Default::default() }], ..Default::default() };
        assert!(down_plan(&st, "nbd0").unwrap_err().contains("in use by vg-idle"));
        assert!(nbd_disconnect_plan(&ctx, &st, "nbd0").unwrap_err().contains("in use by vg-idle"));
        assert!(iscsi_logout_plan(&st, "iqn.2026-12.test:d1").unwrap_err().contains("mounted on /srv"));
        let _ = std::fs::remove_dir_all(&root.0);
    }

    /// A disk that is part of a ZFS pool, or of a btrfs the mounts name another disk of: only the kernel
    /// knows, and logging out is refused. One it can't be asked about isn't taken for free, nor
    /// refused: a disk whose server is gone can't be opened, and has to be let go of.
    #[test]
    fn used_by_what_no_list_names() {
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-netdisk-excl-{}", std::process::id())));
        root.write_atomic("/sys/class/block/sdb/size", b"1\n", 0o644, None).unwrap();
        let ctx = Ctx::fake(root.clone(), Family::Debian, &[]);
        let ask = |claimed: fn(&str) -> Result<bool, String>| used(&ctx, "tank /tank zfs rw 0 0\n/dev/sdc /data btrfs rw 0 0\n", "", "sdb", claimed);
        let _ = std::fs::remove_dir_all(&root.0);
        let target = "iqn.2026-12.test:d1";
        let plans = |(mounted, held, unsure): (Vec<String>, Vec<String>, Vec<String>)| {
            let nbd = Nbd { dev: "nbd0".into(), host: "h".into(), connected: true, mounted: mounted.clone(), held: held.clone(), unsure: unsure.clone(), ..Default::default() };
            let st = State { nbd: vec![nbd], iscsi: vec![Iscsi { target: target.into(), logged_in: true, mounted, held, unsure, ..Default::default() }], ..Default::default() };
            [down_plan(&st, "nbd0"), down_plan(&st, target), iscsi_logout_plan(&st, target), nbd_disconnect_plan(&ctx, &st, "nbd0")]
        };
        for p in plans(ask(|d| Ok(d == "/dev/sdb"))) {
            assert!(p.unwrap_err().contains("in use by something that has /dev/sdb to itself"));
        }
        for p in plans(ask(|_| Err("it doesn't answer".into()))) {
            assert!(p.unwrap().notes.iter().any(|n| n.contains("couldn't tell") && n.contains("/dev/sdb: it doesn't answer")));
        }
        for p in plans(ask(|_| Ok(false))) {
            assert!(!p.unwrap().notes.iter().any(|n| n.contains("couldn't tell")));
        }
        // asked of what is there: only EBUSY is an answer, and only of a block device
        assert!(claimed("/dev/null").unwrap_err().contains("not a block device") && claimed("/nonexistent/sdb").unwrap_err().contains("No such file"));
        for l in std::fs::read_to_string("/proc/self/mounts").unwrap_or_default().lines() {
            let dev = l.split(' ').next().unwrap_or("");
            // (without root, or in a container, it can't be opened)
            if let (true, Ok(busy)) = (dev.starts_with("/dev/"), claimed(dev)) {
                assert!(busy, "{l}");
            }
        }
    }

    /// The names in the undo of a logout are arguments: a server can answer discovery with any name, and
    /// one with a quote ran as root when the logout was rolled back.
    #[test]
    fn iscsi_names_are_not_shell() {
        let target = "iqn.2026-12.test:a';touch${IFS}pwned;'";
        let st = State { iscsi: vec![Iscsi { target: target.into(), portal: "10.0.0.5:3260".into(), ..Default::default() }], ..Default::default() };
        let p = iscsi_logout_plan(&st, target).unwrap();
        let Some(Step::Run { undo: Some(u), .. }) = p.steps.last() else { panic!() };
        assert!(u[..2] == ["sh", "-c"] && !u[2].contains("touch") && u[3..] == ["sh", target, "10.0.0.5:3260", "manual"], "{u:?}");
        // run by sh, with iscsiadm printing what it was given
        let o = std::process::Command::new("sh").args(["-c", &format!("iscsiadm() {{ printf '%s|' \"$@\"; }}; {}", u[2])]).args(&u[3..]).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), format!("-m|node|-o|new|-T|{target}|-p|10.0.0.5:3260|-m|node|-T|{target}|-p|10.0.0.5:3260|-o|update|-n|node.startup|-v|manual|"));
    }
}
