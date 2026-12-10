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
//! the network is up. A device that is mounted isn't disconnected from here.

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
    /// Where it (or a partition of it) is mounted.
    pub mounted: Vec<String>,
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
    /// node.startup automatic.
    pub boot: bool,
    /// Where its disks (or their partitions) are mounted.
    pub mounted: Vec<String>,
}

/// Network block devices.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// nbd-client is installed.
    pub nbd_client: bool,
    /// The nbd module is loaded.
    pub nbd_module: bool,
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
        {
            if let Some(d) = r.split_whitespace().next() {
                s.2.push(d.to_string());
            }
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
/// at the first refusal: this pulls the network in and retries a few times (a server still coming
/// up), with a limit so a server that is gone doesn't hold the boot up for long.
const DROPIN: &str = "# written by ctrlpanel: connect once the network is up, and retry while the server comes up
[Unit]
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=6

[Service]
Restart=on-failure
RestartSec=5
";

/// The steps that connect DEV at boot: the drop-in and the link from remote-fs-pre.target.
fn boot_on_steps(ctx: &Ctx, dev: &str, plan: &mut Plan) {
    if !ctx.exists(NBD_MODULES) {
        plan.steps.push(Step::Write { path: NBD_MODULES.into(), content: "# loaded at boot for nbd@.service, which doesn't load it (written by ctrlpanel)\nnbd\n".into(), mode: 0o644 });
    }
    plan.steps.push(Step::Mkdir { path: format!("/etc/systemd/system/nbd@{dev}.service.d"), mode: 0o755 });
    plan.steps.push(Step::Write { path: dropin_path(dev), content: DROPIN.into(), mode: 0o644 });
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
    let mut st = State { nbd_client: ctx.have("nbd-client"), nbd_module: ctx.exists("/sys/module/nbd"), iscsiadm: ctx.have("iscsiadm"), ..Default::default() };
    let mounts = ctx.file("/proc/self/mounts").unwrap_or_default();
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
        e.size = ctx.file(&format!("/sys/block/{name}/size")).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) * 512;
    }
    for n in by_dev.values_mut() {
        n.boot = nbd_wanted(ctx, &n.dev) || nbd_enabled(ctx, &n.dev);
        n.mounted = mounted_on(&mounts, &n.dev);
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
            i.mounted = i.disks.iter().flat_map(|d| mounted_on(&mounts, d)).collect();
        }
        st.iscsi = list;
    }
    st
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
    if !st.nbd_module {
        plan.steps.push(Step::Run { argv: vec!["modprobe".into(), "nbd".into()], undo: Some(vec!["true".into()]) });
    }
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
    if !n.mounted.is_empty() {
        return Err(format!("/dev/{dev} is mounted on {}: unmount it first", n.mounted.join(", ")));
    }
    let mut plan = Plan::new(format!("Disconnect /dev/{dev}{}", if n.host.is_empty() { String::new() } else { format!(" ({} on {})", n.export, n.host) }), "netdisk");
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
        return Err("iscsiadm isn't installed (open-iscsi; iscsi-initiator-utils on RHEL)".into());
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

/// Log in to an iSCSI target: its node record, node.startup, the login (and the services that log
/// in at boot on RHEL).
pub fn iscsi_login_plan(ctx: &Ctx, st: &State, p: &str, target: &str, boot: bool) -> Result<Plan, String> {
    let p = portal(p)?;
    let target = target.trim();
    if !valid_iqn(target) {
        return Err("Target: an iSCSI name (iqn.YYYY-MM.domain:name)".into());
    }
    if st.iscsi.iter().any(|i| i.target == target && i.logged_in) {
        return Err(format!("{target} is logged in already"));
    }
    let known = st.iscsi.iter().any(|i| i.target == target && i.portal == p);
    let mut plan = Plan::new(format!("Log in to the iSCSI target {target} at {p}"), "netdisk");
    install_step(ctx, false, st.iscsiadm, &mut plan)?;
    let node = |op: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = ["iscsiadm", "-m", "node", "-T", target, "-p", &p].iter().map(|s| s.to_string()).collect();
        v.extend(op.iter().map(|s| s.to_string()));
        v
    };
    if !known {
        plan.steps.push(Step::Run { argv: node(&["-o", "new"]), undo: Some(node(&["-o", "delete"])) });
    }
    let startup = if boot { "automatic" } else { "manual" };
    plan.steps.push(Step::Run { argv: node(&["-o", "update", "-n", "node.startup", "-v", startup]), undo: Some(node(&["-o", "update", "-n", "node.startup", "-v", "manual"])) });
    plan.steps.push(Step::Run { argv: node(&["--login"]), undo: Some(node(&["--logout"])) });
    if boot && ctx.family == Family::Rhel {
        for unit in ["iscsid", "iscsi"] {
            if ctx.cmd(&["systemctl", "is-enabled", unit]).out.trim() != "enabled" {
                plan.steps.push(Step::run_undo(&["systemctl", "enable", unit], &["systemctl", "disable", unit]));
            }
        }
    }
    plan.notes.push("the target's disk appears as a new /dev/sdX: format it and mount it (Storage › Disks, fstab with _netdev)".into());
    Ok(plan)
}

/// Log out of an iSCSI target and forget it (its node record).
pub fn iscsi_logout_plan(st: &State, target: &str) -> Result<Plan, String> {
    let i = st.iscsi.iter().find(|i| i.target == target).ok_or_else(|| format!("no iSCSI target {}", crate::util::sanitize(target)))?;
    if !i.mounted.is_empty() {
        return Err(format!("its disk is mounted on {}: unmount it first", i.mounted.join(", ")));
    }
    let node = |op: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = ["iscsiadm", "-m", "node", "-T", &i.target, "-p", &i.portal].iter().map(|s| s.to_string()).collect();
        v.extend(op.iter().map(|s| s.to_string()));
        v
    };
    let mut plan = Plan::new(format!("Log out of the iSCSI target {} at {}{}", i.target, i.portal, if i.disks.is_empty() { String::new() } else { format!(" (/dev/{})", i.disks.join(", /dev/")) }), "netdisk");
    if i.logged_in {
        plan.steps.push(Step::Run { argv: node(&["--logout"]), undo: Some(node(&["--login"])) });
    }
    let startup = if i.boot { "automatic" } else { "manual" };
    plan.steps.push(Step::Run { argv: node(&["-o", "delete"]), undo: Some(vec!["sh".into(), "-c".into(), format!("iscsiadm -m node -o new -T '{}' -p '{}' && iscsiadm -m node -T '{}' -p '{}' -o update -n node.startup -v {startup}", i.target, i.portal, i.target, i.portal)]) });
    Ok(plan)
}

/// iSCSI at boot on or off (node.startup).
pub fn iscsi_boot_plan(st: &State, target: &str, on: bool) -> Result<Plan, String> {
    let i = st.iscsi.iter().find(|i| i.target == target).ok_or_else(|| format!("no iSCSI target {}", crate::util::sanitize(target)))?;
    if i.boot == on {
        return Err(format!("{target} is {} at boot already", if on { "logged in" } else { "not logged in" }));
    }
    let v = |s: &str| -> Vec<String> { ["iscsiadm", "-m", "node", "-T", &i.target, "-p", &i.portal, "-o", "update", "-n", "node.startup", "-v", s].iter().map(|x| x.to_string()).collect() };
    Ok(Plan::new(format!("{} {target} at boot", if on { "Log in to" } else { "Don't log in to" }), "netdisk").step(Step::Run { argv: v(if on { "automatic" } else { "manual" }), undo: Some(v(if on { "manual" } else { "automatic" })) }))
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
}
