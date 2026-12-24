// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Bridges and bonds: which interfaces are ones (and their ports) from /sys/class/net, and plans
//! that make one with the host's usual tool, or remove one, the same five ways as the rest of
//! the interface code:
//! - NetworkManager: a bridge or bond profile, and a port profile for each member
//!   (`nmcli connection add type ethernet ... master UUID slave-type bridge`), activated;
//! - netplan: a `bridges:` or `bonds:` definition in a file of its own, with its members
//!   defined too (netplan wants them defined) and without addresses;
//! - systemd-networkd: a .netdev for the device, a .network for its addresses, and one for each
//!   member that sorts before the member's own (networkd uses the first file that matches);
//! - ifupdown: a stanza with `bridge_ports` (bridge-utils' hooks) or `bond-slaves` (ifenslave's),
//!   the members' own stanzas taken away;
//! - ifupdown2: the same stanza with its own option names, applied with `ifreload -a`.
//!
//! The members lose their own addresses: those belong on the bridge or bond. Bridges get STP
//! off (the kernel's default: a host bridge for VMs or containers forwards at once instead of
//! after STP's listening and learning), bonds link monitoring every 100 ms (MII monitoring,
//! off by default in every tool, without which a bond doesn't notice a dead link). Every plan
//! has the keep timer: moving an interface into a bridge or bond can cut the session.

use std::collections::BTreeMap;

use super::{add_auto, base_name, describe, ifup_remove_names, ifup_rewrite, nd_key, netplan_file_for, netplan_files, netplan_node, netplan_stage, netplan_values, nm_free_name, nm_names, nm_props_for, nm_version, owned, q, Cfg, Iface, Net, Owner, Stanza, Y, ND_DIRS};
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::sys::keep::{self, sq, Touched};

/// The kernel's bonding modes, which every tool takes by these names; the first is the form's
/// default (it needs nothing from the switch).
pub const BOND_MODES: [&str; 7] = ["active-backup", "balance-rr", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"];

/// How often a bond checks its members' links, in milliseconds.
const MIIMON_MS: u32 = 100;

/// A bridge or a bond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An Ethernet bridge: the members are its ports.
    Bridge,
    /// A bond: the members carry its traffic together, or stand by.
    Bond,
}

impl Kind {
    /// bridge or bond.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Bridge => "bridge",
            Kind::Bond => "bond",
        }
    }

    /// The default name's stem: br0, bond0.
    fn stem(self) -> &'static str {
        match self {
            Kind::Bridge => "br",
            Kind::Bond => "bond",
        }
    }
}

/// A bridge or bond to make.
#[derive(Clone, Debug)]
pub struct NewGroup {
    /// Bridge or bond.
    pub kind: Kind,
    /// The new interface's name.
    pub name: String,
    /// The interfaces that go in it.
    pub members: Vec<String>,
    /// A bond's mode; empty for a bridge.
    pub mode: String,
    /// Its own addressing (IPv4 method, addresses, gateway, DNS).
    pub cfg: Cfg,
}

/// Read which interfaces are bridges or bonds, and their ports, from /sys/class/net
/// (bridge/ and brif/ for a bridge, bonding/ for a bond: the kernel's sysfs layout).
pub(super) fn fill(ctx: &Ctx, net: &mut Net) {
    let mut of: BTreeMap<String, String> = BTreeMap::new();
    for i in net.ifaces.iter_mut() {
        let dir = format!("/sys/class/net/{}", i.name);
        if ctx.exists(&format!("{dir}/bridge")) {
            i.group = "bridge".into();
            i.ports = ctx.list(&format!("{dir}/brif"));
        } else if ctx.exists(&format!("{dir}/bonding")) {
            i.group = "bond".into();
            i.ports = ctx.file(&format!("{dir}/bonding/slaves")).unwrap_or_default().split_whitespace().map(str::to_string).collect();
            // "active-backup 1": the name, then the number
            i.bond_mode = ctx.file(&format!("{dir}/bonding/mode")).unwrap_or_default().split_whitespace().next().unwrap_or("").to_string();
            i.bond_active = ctx.file(&format!("{dir}/bonding/active_slave")).unwrap_or_default().trim().to_string();
        }
        for p in &i.ports {
            of.insert(p.clone(), i.name.clone());
        }
    }
    for i in net.ifaces.iter_mut() {
        if let Some(g) = of.get(&i.name) {
            i.port_of = g.clone();
        }
    }
}

/// The interface's configuration in a word or two, for the lists: "bridge dhcp", "bond static",
/// "in br0" for a port, else the IPv4 method.
pub fn config_text(i: &Iface) -> String {
    let own = i.cfg.as_ref().map(|c| c.summary()).unwrap_or("-");
    if !i.port_of.is_empty() {
        format!("in {}", i.port_of)
    } else if !i.group.is_empty() {
        format!("{} {}", i.group, if own == "no address" { "no addr" } else { own })
    } else {
        own.to_string()
    }
}

/// What the kernel says about a bridge or bond and its ports, for the details: ("bridge",
/// "eth1, eth2") or ("bond", "active-backup: eth1, eth2 (eth1 active)"), and ("in", "br0") for a
/// port; nothing for other interfaces.
pub fn group_rows(i: &Iface) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    match i.group.as_str() {
        "bridge" => v.push(("bridge of", members_text(&i.ports))),
        "bond" => v.push(("bond of", format!("{}{}{}", if i.bond_mode.is_empty() { String::new() } else { format!("{}: ", i.bond_mode) }, members_text(&i.ports), if i.bond_active.is_empty() { String::new() } else { format!(" ({} active)", i.bond_active) }))),
        _ => {}
    }
    if !i.port_of.is_empty() {
        v.push(("in", i.port_of.clone()));
    }
    v
}

/// Refuse addresses on a bridge port or bond member: they belong on the group.
pub(super) fn not_a_port(i: &Iface) -> Result<(), String> {
    if i.port_of.is_empty() {
        Ok(())
    } else {
        Err(format!("{} is in {}: addresses go on {}", i.name, i.port_of, i.port_of))
    }
}

/// An interface name the kernel takes (at most 15 bytes) and that is safe in every file:
/// letters, digits, - _ and ., starting with a letter or digit.
fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 15 && n.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) && n.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// The first free name for a new one: br0, br1... or bond0...
pub fn free_name(net: &Net, kind: Kind) -> String {
    (0..100).map(|n| format!("{}{n}", kind.stem())).find(|n| net.get(n).is_none()).unwrap_or_default()
}

/// Whether an interface can go in a bridge or bond: not the loopback, not one itself, not in one.
pub fn can_join(i: &Iface) -> bool {
    i.name != "lo" && i.group.is_empty() && i.port_of.is_empty()
}

/// Check what the form or the command line gives: the kind, a free name (empty: the first free
/// one), the members (comma- or space-separated), a bond's mode (empty: active-backup).
pub fn new_group(net: &Net, kind: &str, name: &str, members: &str, mode: &str, cfg: Cfg) -> Result<NewGroup, String> {
    let kind = match kind.trim() {
        "bridge" => Kind::Bridge,
        "bond" => Kind::Bond,
        k => return Err(format!("a bridge or a bond, not {}", crate::util::sanitize(k))),
    };
    let name = match name.trim() {
        "" => free_name(net, kind),
        n => n.to_string(),
    };
    if !valid_name(&name) {
        return Err(format!("{}: a name of up to 15 letters, digits, - _ or . (br0, bond0)", crate::util::sanitize(&name)));
    }
    if net.get(&name).is_some() {
        return Err(format!("there is already an interface {name}"));
    }
    let mut list: Vec<String> = Vec::new();
    for m in members.split([',', ' ']).map(str::trim).filter(|m| !m.is_empty()) {
        if list.iter().any(|x| x == m) {
            continue;
        }
        let i = net.get(m).ok_or_else(|| format!("no interface {}", crate::util::sanitize(m)))?;
        if i.name == "lo" {
            return Err("the loopback interface can't go in a bridge or bond".into());
        }
        if !i.group.is_empty() {
            return Err(format!("{m} is a {} itself: put its members in the new one instead, or edit the files by hand", i.group));
        }
        if !i.port_of.is_empty() {
            return Err(format!("{m} is in {} already", i.port_of));
        }
        list.push(m.to_string());
    }
    if kind == Kind::Bond && list.is_empty() {
        return Err("a bond needs at least one member".into());
    }
    let mode = match (kind, mode.trim()) {
        (Kind::Bridge, _) => String::new(),
        (Kind::Bond, "") => BOND_MODES[0].to_string(),
        (Kind::Bond, m) if BOND_MODES.contains(&m) => m.to_string(),
        (Kind::Bond, m) => return Err(format!("the bond mode is one of {}, not {}", BOND_MODES.join(", "), crate::util::sanitize(m))),
    };
    if cfg.v6 == "static" || cfg.routes.as_ref().is_some_and(|r| !r.is_empty()) || !cfg.mtu.is_empty() {
        return Err("a new bridge or bond takes IPv4 settings and DNS servers: set the rest on it afterwards (s)".into());
    }
    Ok(NewGroup { kind, name, members: list, mode, cfg })
}

/// "eth1, eth2", or "no ports".
fn members_text(m: &[String]) -> String {
    if m.is_empty() { "no ports".into() } else { m.join(", ") }
}

/// The addressing, for titles: DHCP, the addresses, or none.
fn addressing(c: &Cfg) -> String {
    if !c.dhcp && c.addrs.is_empty() { "no address".into() } else { describe(c) }
}

/// Make a bridge or bond with the host's usual tool (Net::default).
pub fn add_plan(ctx: &Ctx, net: &Net, g: &NewGroup, session: Option<&str>) -> Result<Plan, String> {
    let owner = net.default;
    if owner == Owner::None {
        return Err("no network configuration tool found (netplan, NetworkManager, systemd-networkd or ifupdown)".into());
    }
    let mut members: Vec<&Iface> = Vec::new();
    for m in &g.members {
        let i = net.get(m).ok_or_else(|| format!("no interface {m}"))?;
        if ctx.exists(&format!("/sys/class/net/{m}/wireless")) {
            return Err(format!("{m} is a Wi-Fi interface: an access point won't pass frames for other machines' addresses, so it can't be a bridge port"));
        }
        if !i.block.is_empty() {
            return Err(format!("{m}: {}", i.block));
        }
        if i.owner != Owner::None && i.owner != owner {
            return Err(format!("{m} is configured by {}, and new configurations go to {}: remove its configuration first (x on it)", i.owner.label(), owner.label()));
        }
        members.push(i);
    }
    let mode = if g.kind == Kind::Bond { format!(" ({})", g.mode) } else { String::new() };
    let mut plan = Plan::new(format!("Make {} {}{mode} of {}, {}", g.kind.word(), g.name, members_text(&g.members), addressing(&g.cfg)), format!("net:{}", g.name));
    match owner {
        Owner::NetworkManager => nm_add(ctx, net, g, &members, &mut plan)?,
        Owner::Netplan => netplan_add(ctx, net, g, &members, &mut plan)?,
        Owner::Networkd => networkd_add(ctx, net, g, &members, &mut plan)?,
        Owner::Ifupdown | Owner::Ifupdown2 => ifup_add(ctx, net, g, &members, &mut plan)?,
        Owner::None => unreachable!(),
    }
    let with_addrs: Vec<&str> = members.iter().filter(|m| m.cfg.as_ref().is_some_and(|c| c.dhcp || !c.addrs.is_empty())).map(|m| m.name.as_str()).collect();
    if !with_addrs.is_empty() {
        let (verb, own) = if with_addrs.len() == 1 { ("loses", "its") } else { ("lose", "their") };
        plan.notes.push(format!("{} {verb} {own} own addressing: in the {} the addresses are {}'s", with_addrs.join(", "), g.kind.word(), g.name));
    }
    if g.cfg.dhcp && matches!(owner, Owner::Netplan | Owner::Networkd) {
        plan.notes.push(format!("systemd gives {} a MAC address of its own, so a DHCP server may hand it a different address than its members had", g.name));
    }
    if let Some(s) = session.filter(|s| g.members.iter().any(|m| m == s)) {
        plan.notes.insert(0, format!("your SSH session runs over {s}: if the change cuts it, it is undone by itself in {} seconds", keep::SECS));
    }
    Ok(plan)
}

/// NetworkManager: the group's profile, a port profile for each member (named GROUP-MEMBER,
/// with an autoconnect priority above the member's own profile, so it wins at boot), then each
/// port activated (which activates the group). The members' own profiles stay as they are: a
/// rollback, or the keep timer, deletes the new profiles and activates the old ones again.
fn nm_add(ctx: &Ctx, net: &Net, g: &NewGroup, members: &[&Iface], plan: &mut Plan) -> Result<(), String> {
    // profiles are named, not given UUIDs: nmcli before 1.40 or so won't take connection.uuid in
    // `connection add`; the names are checked to be free, so the undo can use them
    let mut taken = nm_names(ctx);
    if taken.contains(&g.name) {
        return Err(format!("a NetworkManager profile named {} exists already: delete it (nmcli connection delete id {}) or choose another name", g.name, g.name));
    }
    taken.insert(g.name.clone());
    let mut argv = owned(&["nmcli", "connection", "add", "type", g.kind.word(), "ifname", &g.name, "con-name", &g.name]);
    match g.kind {
        Kind::Bridge => argv.extend(owned(&["bridge.stp", "no"])),
        Kind::Bond => argv.extend(owned(&["bond.options", &format!("mode={},miimon={MIIMON_MS}", g.mode)])),
    }
    let probe = Iface { kind: g.kind.word().into(), ..Default::default() };
    let none = !g.cfg.dhcp && g.cfg.addrs.is_empty();
    for (k, v) in nm_props_for(&probe, &g.cfg, nm_version(ctx) >= (1, 20))? {
        // no address of its own: IPv4 disabled (manual needs an address)
        let v = if none && k == "ipv4.method" { "disabled".to_string() } else { v };
        if !v.is_empty() {
            argv.push(k);
            argv.push(v);
        }
    }
    let mut revert: Vec<String> = Vec::new();
    plan.steps.push(Step::Run { argv, undo: Some(owned(&["nmcli", "connection", "delete", "id", &g.name])) });
    let mut ups: Vec<Step> = Vec::new();
    for m in members {
        let port = nm_free_name(&taken, &format!("{}-{}", g.name, m.name));
        taken.insert(port.clone());
        // above the member's own profile's priority (0 unless set), so this one wins at boot
        let own: i32 = m.raw.get("connection.autoconnect-priority").and_then(|p| p.parse().ok()).unwrap_or(0);
        let prio = (own + 1).clamp(100, 999).to_string();
        let argv = owned(&["nmcli", "connection", "add", "type", "ethernet", "ifname", &m.name, "con-name", &port, "master", &g.name, "slave-type", g.kind.word(), "connection.autoconnect-priority", &prio]);
        plan.steps.push(Step::Run { argv, undo: Some(owned(&["nmcli", "connection", "delete", "id", &port])) });
        revert.push(format!("nmcli connection delete id {} >/dev/null 2>&1", sq(&port)));
        // a rollback activates the member's own profile again, which takes it out of the group
        let undo = if m.owner == Owner::NetworkManager && m.active && m.id != m.name { owned(&["nmcli", "--wait", "30", "connection", "up", "uuid", &m.id]) } else { owned(&["true"]) };
        ups.push(Step::Run { argv: owned(&["nmcli", "--wait", "30", "connection", "up", "id", &port]), undo: Some(undo) });
    }
    revert.push(format!("nmcli connection delete id {} >/dev/null 2>&1", sq(&g.name)));
    for m in members {
        if m.owner == Owner::NetworkManager && m.active && m.id != m.name {
            revert.push(format!("nmcli --wait 30 connection up uuid {}", sq(&m.id)));
        }
    }
    if ups.is_empty() {
        ups.push(Step::run_undo(&["nmcli", "--wait", "30", "connection", "up", "id", &g.name], &["nmcli", "connection", "down", "id", &g.name]));
    }
    plan.steps.extend(ups);
    keep::commands(plan, &g.name, &revert, &format!("the new {} {}", g.kind.word(), g.name), net.systemd);
    plan.notes.push(format!("NetworkManager saves the profiles: {} and one port profile for each member", g.name));
    Ok(())
}

/// The netplan file of a group ctrlpanel makes: late in netplan's order, because netplan checks
/// a bridge's or bond's members against the definitions read before it (90-ctrlpanel- sorts
/// after the installer's, cloud-init's, ctrlpanel's own 60- files and NetworkManager's 90-NM-).
fn netplan_group_file(name: &str) -> String {
    format!("90-ctrlpanel-{}", keep::slug(name))
}

/// netplan: in /etc/netplan/90-ctrlpanel-NAME.yaml, the group with its members and addressing,
/// and the members netplan doesn't define yet (`dhcp4: false`, no addresses); members it does
/// define keep their file and lose their addressing. Applied with `netplan apply`.
fn netplan_add(ctx: &Ctx, net: &Net, g: &NewGroup, members: &[&Iface], plan: &mut Plan) -> Result<(), String> {
    let file = netplan_group_file(&g.name);
    if let Some(m) = members.iter().find(|m| m.owner == Owner::Netplan && base_name(&m.file) > format!("{file}.yaml").as_str()) {
        return Err(format!("{} is defined in {}, which netplan reads after {file}.yaml, where {} would go: move its definition to an earlier file (e)", m.name, m.file, g.name));
    }
    let f = || Y::S("false".into(), false);
    let mut sets: Vec<(Option<String>, String)> = Vec::new();
    let mut ids: Vec<Y> = Vec::new();
    for m in members {
        if m.owner == Owner::Netplan {
            let kind = if m.kind.is_empty() { "ethernets" } else { m.kind.as_str() };
            let key = format!("{kind}.{}", m.id);
            // the scalars first, so the definition never goes empty (netplan drops an empty one)
            sets.push((None, format!("{key}={}", Y::M(vec![("dhcp4".into(), f()), ("dhcp6".into(), f())]).flow())));
            let clear = Y::M(vec![("addresses".into(), Y::Null), ("routes".into(), Y::Null), ("gateway4".into(), Y::Null), ("gateway6".into(), Y::Null), ("nameservers".into(), Y::M(vec![("addresses".into(), Y::Null)]))]);
            sets.push((None, format!("{key}={}", clear.flow())));
            ids.push(q(&m.id));
        } else {
            sets.push((Some(file.clone()), format!("ethernets.{}={}", m.name, Y::M(vec![("dhcp4".into(), f())]).flow())));
            ids.push(q(&m.name));
        }
    }
    let (addrs, routes) = netplan_values(&g.cfg, None)?;
    let params = match g.kind {
        Kind::Bridge => Y::M(vec![("stp".into(), f())]),
        // a bare number is milliseconds (netplan(5), mii-monitor-interval)
        Kind::Bond => Y::M(vec![("mode".into(), q(&g.mode)), ("mii-monitor-interval".into(), Y::S(MIIMON_MS.to_string(), false))]),
    };
    let mut node = Vec::new();
    if !ids.is_empty() {
        node.push(("interfaces".to_string(), Y::L(ids)));
    }
    node.push(("parameters".into(), params));
    node.push(("dhcp4".into(), Y::S(g.cfg.dhcp.to_string(), false)));
    if !addrs.items().is_empty() {
        node.push(("addresses".into(), addrs));
    }
    if !routes.items().is_empty() {
        node.push(("routes".into(), routes));
    }
    if !g.cfg.dns.is_empty() {
        node.push(("nameservers".into(), Y::M(vec![("addresses".into(), Y::L(g.cfg.dns.iter().map(|d| q(d)).collect()))])));
    }
    let section = if g.kind == Kind::Bridge { "bridges" } else { "bonds" };
    sets.push((Some(file), format!("{section}.{}={}", g.name, Y::M(node).flow())));
    let changed = netplan_stage(ctx, &sets)?;
    netplan_apply(net, &g.name, plan, changed, &format!("the new {} {}", g.kind.word(), g.name), true);
    Ok(())
}

/// Write the files netplan staged, check them (`netplan generate`), apply (`netplan apply`).
/// netplan apply leaves a bridge or bond it no longer defines, so undoing a new one (the
/// rollback, the keep timer) deletes the device too; undoing a removal makes it again.
fn netplan_apply(net: &Net, name: &str, plan: &mut Plan, changed: Vec<(String, Option<String>, bool)>, what: &str, adding: bool) {
    let touched: Vec<Touched> = changed.iter().map(|(p, c, e)| Touched { path: p.clone(), new: c.clone(), existed: *e }).collect();
    let del = format!("ip link delete {} 2>/dev/null", sq(name));
    let mut reapply = vec!["netplan apply".to_string()];
    if adding {
        reapply.push(del.clone());
    }
    keep::files(plan, name, &touched, &reapply, what, net.systemd);
    if adding {
        // first, so its undo comes last, once the old files are back
        plan.steps.push(Step::Run { argv: owned(&["true"]), undo: Some(vec!["sh".into(), "-c".into(), format!("{del}; exit 0")]) });
    }
    for (p, c, _) in changed {
        match c {
            Some(c) => plan.steps.push(Step::Write { path: p, content: c, mode: 0o600 }),
            None => plan.steps.push(Step::Remove { path: p }),
        }
    }
    plan.steps.push(Step::check(&["netplan", "generate"]));
    plan.after.push(owned(&["netplan", "apply"]));
}

/// The [Network] key that puts a member in the group: Bridge= or Bond= (systemd.network(5)).
fn nd_member_key(kind: Kind) -> &'static str {
    match kind {
        Kind::Bridge => "Bridge",
        Kind::Bond => "Bond",
    }
}

/// The .netdev of a new bridge or bond (systemd.netdev(5)).
fn netdev_text(g: &NewGroup) -> String {
    match g.kind {
        Kind::Bridge => format!("[NetDev]\nName={}\nKind=bridge\n\n[Bridge]\nSTP=no\n", g.name),
        Kind::Bond => format!("[NetDev]\nName={}\nKind=bond\n\n[Bond]\nMode={}\nMIIMonitorSec={MIIMON_MS}ms\n", g.name, g.mode),
    }
}

/// A member's .network: it matches the member and names the group.
fn nd_member_text(kind: Kind, group: &str, member: &str) -> String {
    format!("[Match]\nName={member}\n\n[Network]\n{}={group}\n", nd_member_key(kind))
}

/// Where a member's .network goes: early, so it comes before the member's own file
/// (networkd applies the first matching file in name order, systemd.network(5)).
fn nd_member_path(group: &str, member: &str) -> String {
    format!("/etc/systemd/network/05-ctrlpanel-{}-{}.network", keep::slug(group), keep::slug(member))
}

/// systemd-networkd: 50-ctrlpanel-NAME.netdev and .network, and 05-ctrlpanel-NAME-MEMBER.network
/// for each member; `networkctl reload` makes the device, `reconfigure` moves the members. A
/// rollback and the keep timer delete the device too (networkd leaves one whose .netdev went).
fn networkd_add(ctx: &Ctx, net: &Net, g: &NewGroup, members: &[&Iface], plan: &mut Plan) -> Result<(), String> {
    let slug = keep::slug(&g.name);
    let mut files: Vec<(String, String)> = vec![
        (format!("/etc/systemd/network/50-ctrlpanel-{slug}.netdev"), netdev_text(g)),
        (format!("/etc/systemd/network/50-ctrlpanel-{slug}.network"), super::nd_rewrite(&format!("[Match]\nName={}\n", g.name), &g.cfg)?),
    ];
    for m in members {
        let path = nd_member_path(&g.name, &m.name);
        if m.owner == Owner::Networkd && base_name(&m.file) <= base_name(&path) {
            return Err(format!("{} gets its configuration from {}, which systemd-networkd reads before {}: edit it (e)", m.name, m.file, base_name(&path)));
        }
        files.push((path, nd_member_text(g.kind, &g.name, &m.name)));
    }
    let names: Vec<String> = members.iter().map(|m| sq(&m.name)).collect();
    let reconf = if names.is_empty() { String::new() } else { format!("; networkctl reconfigure {} 2>/dev/null", names.join(" ")) };
    let touched: Vec<Touched> = files.iter().map(|(p, c)| Touched { path: p.clone(), new: Some(c.clone()), existed: ctx.exists(p) }).collect();
    keep::files(plan, &g.name, &touched, &[format!("networkctl reload; ip link delete {} 2>/dev/null{reconf}", sq(&g.name))], &format!("the new {} {}", g.kind.word(), g.name), net.systemd);
    plan.steps.push(Step::Run { argv: owned(&["true"]), undo: Some(vec!["sh".into(), "-c".into(), format!("ip link delete {} 2>/dev/null; exit 0", sq(&g.name))]) });
    for (path, content) in files {
        plan.steps.push(Step::Write { path, content, mode: 0o644 });
    }
    plan.after.push(owned(&["networkctl", "reload"]));
    if !names.is_empty() {
        plan.after.push(vec!["sh".into(), "-c".into(), format!("networkctl reconfigure {} 2>/dev/null || true", names.join(" "))]);
    }
    Ok(())
}

/// The ifupdown options of a group: bridge-utils' `bridge_ports`/`bridge_stp` for ifupdown
/// (bridge-utils-interfaces(5)), ifupdown2's `bridge-ports`/`bridge-stp`, and ifenslave's (and
/// ifupdown2's) `bond-slaves`, `bond-mode`, `bond-miimon`.
fn ifup_group_opts(g: &NewGroup, two: bool) -> Vec<String> {
    let ports = if g.members.is_empty() { "none".to_string() } else { g.members.join(" ") };
    match (g.kind, two) {
        (Kind::Bridge, false) => vec![format!("bridge_ports {ports}"), "bridge_stp off".into()],
        // Debian's ifupdown2 checks bridge-ports for interface names (`none` fails `ifup -s`): a
        // bridge without ports is one by its bridge attributes
        (Kind::Bridge, true) if g.members.is_empty() => vec!["bridge-stp off".into(), "bridge-vlan-aware no".into()],
        (Kind::Bridge, true) => vec![format!("bridge-ports {ports}"), "bridge-stp off".into()],
        (Kind::Bond, _) => vec![format!("bond-slaves {ports}"), format!("bond-mode {}", g.mode), format!("bond-miimon {MIIMON_MS}")],
    }
}

/// The group's stanza in `text` (already there, from ifup_rewrite) with its options right
/// after the `iface` line, and `inet manual` when it has no address (static needs one).
fn ifup_with_opts(text: &str, g: &NewGroup, two: bool) -> String {
    let head = format!("iface {} inet ", g.name);
    let none = !g.cfg.dhcp && g.cfg.addrs.is_empty();
    let mut out = Vec::new();
    for l in text.lines() {
        if l.trim_start().starts_with(&head) {
            out.push(if none { format!("iface {} inet manual", g.name) } else { l.to_string() });
            out.extend(ifup_group_opts(g, two).into_iter().map(|o| format!("    {o}")));
        } else {
            out.push(l.to_string());
        }
    }
    out.join("\n") + "\n"
}

/// Which hook package ifupdown needs for a bridge or a bond, if it is missing.
fn ifup_missing(ctx: &Ctx, kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Bridge => (!ctx.exists("/etc/network/if-pre-up.d/bridge")).then_some("bridge-utils"),
        Kind::Bond => (!ctx.exists("/etc/network/if-pre-up.d/ifenslave")).then_some("ifenslave"),
    }
}

/// ifupdown and ifupdown2: the group's stanza (in interfaces.d/ctrlpanel-NAME when the main file
/// sources that directory, else in the main file), and the members' own stanzas taken away.
/// ifupdown takes the members down with their old stanzas first, then brings the group up;
/// ifupdown2 does both with `ifreload -a`.
fn ifup_add(ctx: &Ctx, net: &Net, g: &NewGroup, members: &[&Iface], plan: &mut Plan) -> Result<(), String> {
    let u = net.ifup.as_ref().ok_or("ifupdown isn't set up here")?;
    if !net.pending.is_empty() {
        return Err(net.pending.clone());
    }
    let two = u.two;
    if !two && let Some(pkg) = ifup_missing(ctx, g.kind) {
        return Err(format!("ifupdown makes {}s with the hooks of {pkg}: install it (apt install {pkg})", g.kind.word()));
    }
    // ifupdown runs a DHCP client for dhcp (dhclient, dhcpcd, udhcpc or pump; ifupdown2: dhclient)
    let clients: &[&str] = if two { &["dhclient"] } else { &["dhclient", "dhcpcd", "udhcpc", "pump"] };
    if g.cfg.dhcp && !clients.iter().any(|c| ctx.have(c)) {
        return Err(format!("{} runs a DHCP client for dhcp, and none is installed: install isc-dhcp-client, or give {} a static address", if two { "ifupdown2" } else { "ifupdown" }, g.name));
    }
    // file -> (text, existed)
    let mut texts: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let main = "/etc/network/interfaces";
    let names: Vec<&str> = members.iter().map(|m| m.name.as_str()).collect();
    let mine: Vec<&Stanza> = u.stanzas.iter().filter(|s| names.contains(&s.name.as_str())).collect();
    for f in mine.iter().map(|s| s.file.clone()).collect::<std::collections::BTreeSet<_>>() {
        let text = ctx.file(&f).unwrap_or_default();
        let here: Vec<Stanza> = u.stanzas.iter().filter(|s| s.file == f).cloned().collect();
        texts.insert(f, (ifup_remove_names(&text, &here, &names), true));
    }
    let path = match &u.new_dir {
        Some(d) => format!("{d}/ctrlpanel-{}", keep::slug(&g.name)),
        None => main.to_string(),
    };
    let (text, existed) = texts.get(&path).cloned().unwrap_or_else(|| match ctx.file(&path) {
        Some(t) => (t, true),
        None => (String::new(), false),
    });
    let content = ifup_with_opts(&add_auto(&ifup_rewrite(&text, &[], &g.name, &g.cfg, two)?, &g.name), g, two);
    texts.insert(path, (content, existed));
    // a sourced file left with nothing in it goes; the main file always stays
    let touched: Vec<Touched> = texts.iter().map(|(p, (c, e))| Touched { path: p.clone(), new: (p == main || super::has_content(c)).then(|| c.clone()), existed: *e }).collect();
    let n = sq(&g.name);
    let what = format!("the new {} {}", g.kind.word(), g.name);
    if two {
        // ifreload brings a group whose stanza went down, but doesn't always delete it (not one
        // without ports): undoing deletes the device
        keep::files(plan, &g.name, &touched, &["ifreload -a".into(), format!("ip link delete {n} 2>/dev/null")], &what, net.systemd);
        plan.steps.push(Step::Run { argv: owned(&["true"]), undo: Some(vec!["sh".into(), "-c".into(), format!("ip link delete {n} 2>/dev/null; exit 0")]) });
    } else {
        // the group goes down with the stanza it came up with, then the members that were up come
        // back with theirs
        let back: Vec<String> = members.iter().filter(|m| u.up.contains(&m.name)).map(|m| format!("ifup {}", sq(&m.name))).collect();
        keep::files_with(plan, &g.name, &touched, &[format!("ifdown --force {n} >/dev/null 2>&1")], &back, &what, net.systemd);
        for m in members.iter().filter(|m| u.up.contains(&m.name)) {
            plan.steps.push(Step::run_undo(&["ifdown", &m.name], &["ifup", &m.name]));
        }
    }
    for t in touched {
        match t.new {
            Some(c) => plan.steps.push(Step::Write { path: t.path, content: c, mode: 0o644 }),
            None => plan.steps.push(Step::Remove { path: t.path }),
        }
    }
    if two {
        plan.steps.push(super::ifup2_check());
        plan.after.push(owned(&["ifreload", "-a"]));
    } else {
        plan.steps.push(Step::check(&["ifquery", "--list"]));
        // a step, so a rollback takes the group down while its stanza is still there; an ifup
        // that fails half-way (the hooks made the device, then the address failed) is no step
        // to undo, so it takes down and deletes what it made itself before it fails
        plan.steps.push(Step::Run {
            argv: vec!["sh".into(), "-c".into(), format!("ifup {n} || {{ rc=$?; ifdown --force {n} >/dev/null 2>&1; ip link delete {n} >/dev/null 2>&1; exit $rc; }}")],
            undo: Some(owned(&["ifdown", "--force", &g.name])),
        });
    }
    Ok(())
}

/// Remove a bridge or bond: its configuration and its members' place in it, through the tool
/// that configures it; the device goes too. The members are left without a configuration of
/// their own (their old one, where the tool kept it, comes back: NetworkManager's profiles).
pub fn remove_plan(ctx: &Ctx, net: &Net, i: &Iface, session: Option<&str>) -> Result<Plan, String> {
    let mut plan = Plan::new(format!("Remove {} {} ({})", i.group, i.name, members_text(&i.ports)), format!("net:{}", i.name));
    match i.owner {
        Owner::NetworkManager => nm_remove(ctx, net, i, &mut plan)?,
        Owner::Netplan => {
            let y = net.netplan.as_ref().ok_or("netplan get shows nothing (run as root)")?;
            let (kind, node) = netplan_node(y, &i.id).ok_or_else(|| format!("netplan get doesn't show {}", i.id))?;
            let mut sets = vec![(None, format!("{kind}.{}=null", i.id))];
            // members defined only for this group, in its own file, go with it
            let own = format!("/etc/netplan/{}.yaml", netplan_group_file(&i.name));
            let files = netplan_files(ctx);
            for m in node.get("interfaces").map(Y::items).unwrap_or_default().iter().filter_map(Y::str) {
                if netplan_file_for(&files, &m).as_deref() == Some(own.as_str())
                    && let Some((mk, _)) = netplan_node(y, &m)
                {
                    sets.push((None, format!("{mk}.{m}=null")));
                }
            }
            let changed = netplan_stage(ctx, &sets)?;
            netplan_apply(net, &i.name, &mut plan, changed, &format!("removing {}", i.name), false);
            // netplan apply leaves the device: it goes here (a rollback's netplan apply makes it again)
            plan.steps.push(Step::Run { argv: vec!["sh".into(), "-c".into(), format!("ip link delete {} 2>/dev/null; exit 0", sq(&i.name))], undo: Some(owned(&["true"])) });
        }
        Owner::Networkd => networkd_remove(ctx, net, i, &mut plan)?,
        Owner::Ifupdown | Owner::Ifupdown2 => {
            let u = net.ifup.as_ref().ok_or("ifupdown isn't set up here")?;
            let two = i.owner == Owner::Ifupdown2;
            let mut changes: Vec<Touched> = Vec::new();
            for f in u.stanzas.iter().filter(|s| s.name == i.name).map(|s| s.file.clone()).collect::<std::collections::BTreeSet<_>>() {
                let text = ctx.file(&f).unwrap_or_default();
                let here: Vec<Stanza> = u.stanzas.iter().filter(|s| s.file == f).cloned().collect();
                let left = ifup_remove_names(&text, &here, &[&i.name]);
                let removable = f != "/etc/network/interfaces" && !super::has_content(&left);
                changes.push(Touched { path: f, new: if removable { None } else { Some(left) }, existed: true });
            }
            let what = format!("removing {}", i.name);
            if two {
                keep::files(&mut plan, &i.name, &changes, &["ifreload -a".into()], &what, net.systemd);
            } else {
                keep::files(&mut plan, &i.name, &changes, &[format!("ifup {}", sq(&i.name))], &what, net.systemd);
                if u.up.contains(&i.name) {
                    plan.steps.push(Step::run_undo(&["ifdown", &i.name], &["ifup", &i.name]));
                }
            }
            for t in changes {
                match t.new {
                    Some(c) => plan.steps.push(Step::Write { path: t.path, content: c, mode: 0o644 }),
                    None => plan.steps.push(Step::Remove { path: t.path }),
                }
            }
            if two {
                plan.steps.push(super::ifup2_check());
                // ifreload doesn't always delete a group whose stanza went (not one without
                // ports): the device goes here; a rollback's ifreload makes it again
                plan.steps.push(Step::Run { argv: vec!["sh".into(), "-c".into(), format!("ip link delete {} 2>/dev/null; exit 0", sq(&i.name))], undo: Some(owned(&["true"])) });
                plan.after.push(owned(&["ifreload", "-a"]));
            } else {
                plan.steps.push(Step::check(&["ifquery", "--list"]));
            }
        }
        Owner::None => return Err(format!("nothing configures {}: delete it with ip link delete {}", i.name, i.name)),
    }
    if !i.ports.is_empty() {
        plan.notes.push(format!("{} {} left without a configuration of {} own: give {} addresses (s) if needed", i.ports.join(", "), if i.ports.len() == 1 { "is" } else { "are" }, if i.ports.len() == 1 { "its" } else { "their" }, if i.ports.len() == 1 { "it" } else { "them" }));
    }
    if let Some(s) = session.filter(|s| *s == i.name || i.ports.iter().any(|p| p == s)) {
        plan.notes.insert(0, format!("your SSH session runs over {s}: if the change cuts it, it is undone by itself in {} seconds", keep::SECS));
    }
    Ok(plan)
}

/// NetworkManager: the group's profile file and its port profiles' files (profiles whose
/// connection.master names the group), with `nmcli connection reload`; the profiles come back
/// with a rollback, and the ports are activated again.
fn nm_remove(ctx: &Ctx, net: &Net, i: &Iface, plan: &mut Plan) -> Result<(), String> {
    if i.id == i.name || i.id.is_empty() {
        return Err(format!("NetworkManager has no saved profile for {}", i.name));
    }
    let netplan = netplan_files(ctx);
    // The entry of netplan's that a profile is made from. NetworkManager names those it keeps there
    // itself after the profile (NM-UUID), not after the interface.
    let entry_of = |f: &str| f.strip_prefix("/run/NetworkManager/system-connections/netplan-").and_then(|x| x.strip_suffix(".nmconnection")).map(str::to_string);
    // A profile's file: its keyfile or ifcfg file, or the netplan file NetworkManager keeps it in.
    let file_of = |f: &str| -> Option<String> {
        match entry_of(f).as_deref() {
            Some(id) => netplan_file_for(&netplan, id),
            None => Some(f.to_string()).filter(|f| !f.is_empty() && !f.starts_with("/run/")),
        }
    };
    let group_file = if i.file.is_empty() { None } else { Some(i.file.clone()) }.ok_or_else(|| format!("NetworkManager keeps {}'s profile in memory only", i.name))?;
    let mut files = vec![group_file];
    let mut ports: Vec<String> = Vec::new();
    // what goes, as netplan names it
    let mut going: Vec<String> = [&i.name].into_iter().chain(&i.ports).cloned().collect();
    for l in ctx.cmd(&["nmcli", "-t", "-f", "UUID,FILENAME", "connection", "show"]).out.lines() {
        let v = super::terse(l);
        let (Some(u), Some(f)) = (v.first(), v.get(1)) else { continue };
        if *u == i.id {
            going.extend(entry_of(f));
        }
        let master = ctx.cmd(&["nmcli", "-g", "connection.master", "connection", "show", "uuid", u]).out.trim().to_string();
        if master.is_empty() || !(master == i.id || master == i.name || master == i.profile) {
            continue;
        }
        let pf = file_of(f).ok_or_else(|| format!("the port profile {u} is in memory only: delete it with nmcli connection delete uuid {u}"))?;
        if !files.contains(&pf) {
            files.push(pf);
        }
        going.extend(entry_of(f));
        ports.push(u.clone());
    }
    let netplan_backed = files.iter().any(|f| f.starts_with("/etc/netplan/"));
    // the whole file goes, so it may define nothing but the group and its ports
    for f in files.iter().filter(|f| f.starts_with("/etc/netplan/")) {
        let other: Vec<String> = netplan_names(&ctx.file(f).unwrap_or_default()).into_iter().filter(|n| !going.contains(n)).collect();
        if !other.is_empty() {
            return Err(format!("{f} defines {} too: edit it (e)", other.join(", ")));
        }
    }
    let reload = if netplan_backed { "netplan generate; nmcli connection reload" } else { "nmcli connection reload" };
    // after the files go (or come back): reload, and activate the ports (or the group) again if
    // the profiles exist and the group was active
    let up: Vec<String> = if ports.is_empty() { vec![i.id.clone()] } else { ports.clone() };
    let ups: String = up.iter().map(|u| format!("nmcli --wait 30 connection up uuid {} >/dev/null 2>&1; ", sq(u))).collect();
    let script = if i.active { format!("{reload}; if nmcli -t -f UUID connection show | grep -qx {}; then {ups}fi", sq(&i.id)) } else { reload.to_string() };
    let touched: Vec<Touched> = files.iter().map(|f| Touched { path: f.clone(), new: None, existed: true }).collect();
    keep::files(plan, &i.name, &touched, std::slice::from_ref(&script), &format!("removing {}", i.name), net.systemd);
    if i.active {
        // tolerant: removing the files and reloading deactivates the profiles anyway, and right
        // after the ports were activated again NetworkManager can be between two activations
        plan.steps.push(Step::Run {
            argv: vec!["sh".into(), "-c".into(), format!("nmcli connection down uuid {} >/dev/null 2>&1; exit 0", sq(&i.id))],
            undo: Some(vec!["sh".into(), "-c".into(), format!("nmcli connection up uuid {} >/dev/null 2>&1; exit 0", sq(&i.id))]),
        });
    }
    for f in files {
        plan.steps.push(Step::Remove { path: f });
    }
    plan.after.push(vec!["sh".into(), "-c".into(), script]);
    Ok(())
}

/// The interfaces a netplan file defines.
fn netplan_names(text: &str) -> Vec<String> {
    let y = super::yaml(text);
    let net = y.get("network");
    super::NETPLAN_SECTIONS.iter().filter_map(|s| net?.get(s)).flat_map(|m| if let Y::M(v) = m { v.iter().map(|(k, _)| k.clone()).collect() } else { Vec::new() }).collect()
}

/// The [Section] of each line of a systemd unit-style file.
fn sections(text: &str) -> Vec<String> {
    let mut cur = String::new();
    text.lines()
        .map(|l| {
            let t = l.trim();
            if t.starts_with('[') && t.ends_with(']') {
                cur = t[1..t.len() - 1].to_string();
            }
            cur.clone()
        })
        .collect()
}

/// The value of `key` in `section` of a unit-style file.
fn nd_get(text: &str, section: &str, key: &str) -> Vec<String> {
    text.lines().zip(sections(text)).filter(|(_, s)| s == section).filter_map(|(l, _)| nd_key(l)).filter(|(k, _)| k == key).map(|(_, v)| v).collect()
}

/// systemd-networkd: the .netdev that makes the group, its .network (when it matches only the
/// group), and its members' place in it: their 05-ctrlpanel files go, other files lose the
/// Bridge= or Bond= line. The device is deleted (networkd leaves it); a rollback's
/// `networkctl reload` makes it again.
fn networkd_remove(ctx: &Ctx, net: &Net, i: &Iface, plan: &mut Plan) -> Result<(), String> {
    let mut touched: Vec<Touched> = Vec::new();
    for d in ND_DIRS {
        for f in ctx.glob(&format!("{d}/*.netdev")) {
            let t = ctx.file(&f).unwrap_or_default();
            if nd_get(&t, "NetDev", "Name").contains(&i.name) {
                if !f.starts_with("/etc/") {
                    return Err(format!("{f} comes with the system and makes {}: it can't be removed from here", i.name));
                }
                touched.push(Touched { path: f, new: None, existed: true });
            }
        }
    }
    if i.file.starts_with("/etc/") && nd_get(&ctx.file(&i.file).unwrap_or_default(), "Match", "Name") == [i.name.clone()] {
        touched.push(Touched { path: i.file.clone(), new: None, existed: true });
    }
    for f in ctx.glob("/etc/systemd/network/*.network") {
        let t = ctx.file(&f).unwrap_or_default();
        let secs = sections(&t);
        let joins = |l: &str, s: &String| s == "Network" && nd_key(l).is_some_and(|(k, v)| (k == "Bridge" || k == "Bond") && v == i.name);
        if !t.lines().zip(&secs).any(|(l, s)| joins(l, s)) {
            continue;
        }
        if base_name(&f).starts_with("05-ctrlpanel-") {
            touched.push(Touched { path: f, new: None, existed: true });
        } else {
            let left: Vec<&str> = t.lines().zip(&secs).filter(|(l, s)| !joins(l, s)).map(|(l, _)| l).collect();
            touched.push(Touched { path: f, new: Some(left.join("\n") + "\n"), existed: true });
        }
    }
    if touched.is_empty() {
        return Err(format!("no systemd-networkd file in /etc makes {}: edit its file (e)", i.name));
    }
    let ports: Vec<String> = i.ports.iter().map(|p| sq(p)).collect();
    let reconf = if ports.is_empty() { String::new() } else { format!("; networkctl reconfigure {} 2>/dev/null", ports.join(" ")) };
    keep::files(plan, &i.name, &touched, &[format!("networkctl reload{reconf}")], &format!("removing {}", i.name), net.systemd);
    plan.steps.push(Step::Run { argv: owned(&["ip", "link", "delete", &i.name]), undo: Some(vec!["sh".into(), "-c".into(), format!("networkctl reload{reconf}; exit 0")]) });
    for t in touched {
        match t.new {
            Some(c) => plan.steps.push(Step::Write { path: t.path, content: c, mode: 0o644 }),
            None => plan.steps.push(Step::Remove { path: t.path }),
        }
    }
    plan.after.push(owned(&["networkctl", "reload"]));
    if !ports.is_empty() {
        plan.after.push(vec!["sh".into(), "-c".into(), format!("networkctl reconfigure {} 2>/dev/null || true", ports.join(" "))]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::distro::Family;
    use crate::fsys::Root;

    /// A temporary root holding these files, unique to this test and process.
    fn root(tag: &str, files: &[(&str, &str)]) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-bridge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = Root(dir);
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    fn iface(name: &str, owner: Owner) -> Iface {
        Iface { name: name.into(), id: name.into(), owner, ..Default::default() }
    }

    fn net(default: Owner, ifaces: Vec<Iface>) -> Net {
        Net { ifaces, default, systemd: true, ..Default::default() }
    }

    fn argvs(p: &Plan) -> Vec<String> {
        p.steps
            .iter()
            .filter_map(|s| match s {
                Step::Run { argv, .. } => Some(argv.join(" ")),
                _ => None,
            })
            .collect()
    }

    fn writes(p: &Plan) -> Vec<(String, String)> {
        p.steps
            .iter()
            .filter_map(|s| match s {
                Step::Write { path, content, .. } => Some((path.clone(), content.clone())),
                _ => None,
            })
            .collect()
    }

    /// sysfs tells bridges and bonds, their ports, a bond's mode and active member, and marks
    /// the ports.
    #[test]
    fn fill_reads_sysfs() {
        let r = root("fill", &[
            ("/sys/class/net/br0/bridge/stp_state", "0\n"),
            ("/sys/class/net/br0/brif/eth1", ""),
            ("/sys/class/net/br0/brif/eth2", ""),
            ("/sys/class/net/bond0/bonding/slaves", "eth3 eth4\n"),
            ("/sys/class/net/bond0/bonding/mode", "active-backup 1\n"),
            ("/sys/class/net/bond0/bonding/active_slave", "eth3\n"),
        ]);
        let ctx = Ctx::fake(r, Family::Debian, &[]);
        let mut n = net(Owner::Networkd, ["br0", "bond0", "eth1", "eth2", "eth3", "eth4", "eth5"].iter().map(|x| iface(x, Owner::None)).collect());
        fill(&ctx, &mut n);
        let g = |x: &str| n.get(x).unwrap().clone();
        assert_eq!(g("br0").group, "bridge");
        assert_eq!(g("br0").ports, vec!["eth1", "eth2"]);
        assert_eq!(g("bond0").group, "bond");
        assert_eq!(g("bond0").ports, vec!["eth3", "eth4"]);
        assert_eq!((g("bond0").bond_mode.as_str(), g("bond0").bond_active.as_str()), ("active-backup", "eth3"));
        assert_eq!(g("eth1").port_of, "br0");
        assert_eq!(g("eth4").port_of, "bond0");
        assert_eq!(g("eth5").port_of, "");
        assert!(not_a_port(&g("eth1")).is_err() && not_a_port(&g("eth5")).is_ok());
    }

    /// The checks: a free valid name (or the first free one), real members not in a group,
    /// a bond with a member and a known mode.
    #[test]
    fn new_group_checks() {
        let mut br = iface("br0", Owner::None);
        br.group = "bridge".into();
        let mut p = iface("eth3", Owner::None);
        p.port_of = "br0".into();
        let n = net(Owner::Networkd, vec![iface("lo", Owner::None), iface("eth1", Owner::None), iface("eth2", Owner::None), br, p]);
        let c = Cfg { dhcp: true, ..Default::default() };
        let g = new_group(&n, "bridge", "", "eth1, eth2 eth1", "", c.clone()).unwrap();
        assert_eq!((g.name.as_str(), g.members.clone(), g.mode.as_str()), ("br1", vec!["eth1".to_string(), "eth2".into()], ""));
        assert_eq!(new_group(&n, "bond", "", "eth1", "", c.clone()).unwrap().mode, "active-backup");
        assert_eq!(new_group(&n, "bond", "bond7", "eth1", "802.3ad", c.clone()).unwrap().mode, "802.3ad");
        for (k, name, m, mode) in [
            ("bond", "bond0", "", ""),
            ("bond", "bond0", "eth1", "fast"),
            ("bridge", "br0", "eth1", ""),
            ("bridge", "a-name-that-is-too-long", "eth1", ""),
            ("bridge", "br 1", "eth1", ""),
            ("bridge", "br1", "lo", ""),
            ("bridge", "br1", "br0", ""),
            ("bridge", "br1", "eth3", ""),
            ("bridge", "br1", "eth9", ""),
            ("vlan", "v1", "eth1", ""),
        ] {
            assert!(new_group(&n, k, name, m, mode, c.clone()).is_err(), "{k} {name} {m} {mode}");
        }
        // an empty bridge is fine: VMs and containers join it later
        assert!(new_group(&n, "bridge", "br5", "", "", c).unwrap().members.is_empty());
    }

    /// NetworkManager: the group profile with STP off (or the bond options), a port profile
    /// per member under a free name, activations whose undo brings back the member's own
    /// profile, and a keep timer that deletes the new profiles. A taken group name is refused.
    #[test]
    fn nm_add_profiles() {
        let r = root("nm", &[]);
        let ctx = Ctx::fake(r, Family::Rhel, &[("nmcli --version", 0, "nmcli tool, version 1.36.6"), ("nmcli -t -f NAME connection show", 0, "office\nbr0-eth2\nbr9\n"), ("systemd-run", 0, "")]);
        let mut e1 = iface("eth1", Owner::NetworkManager);
        e1.id = "aaaa".into();
        e1.active = true;
        let n = net(Owner::NetworkManager, vec![e1, iface("eth2", Owner::None)]);
        let g = new_group(&n, "bridge", "br0", "eth1 eth2", "", Cfg { dhcp: true, ..Default::default() }).unwrap();
        let p = add_plan(&ctx, &n, &g, None).unwrap();
        let a = argvs(&p);
        assert!(a.iter().any(|x| x.starts_with("nmcli connection add type bridge ifname br0 con-name br0 bridge.stp no ipv4.method auto")), "{a:?}");
        assert!(a.contains(&"nmcli connection add type ethernet ifname eth1 con-name br0-eth1 master br0 slave-type bridge connection.autoconnect-priority 100".to_string()), "{a:?}");
        // br0-eth2 is taken: the next free name
        assert!(a.contains(&"nmcli --wait 30 connection up id br0-eth2-2".to_string()), "{a:?}");
        let undo_up: Vec<String> = p.steps.iter().filter_map(|s| if let Step::Run { argv, undo: Some(u) } = s { argv.contains(&"up".to_string()).then(|| u.join(" ")) } else { None }).collect();
        assert_eq!(undo_up, vec!["nmcli --wait 30 connection up uuid aaaa".to_string(), "true".into()]);
        assert!(p.keep.is_some());
        let guard = p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap();
        assert!(guard.contains("nmcli connection delete id 'br0'") && guard.contains("nmcli connection delete id 'br0-eth2-2'") && guard.contains("nmcli --wait 30 connection up uuid 'aaaa'"), "{guard}");
        // a bond: its options; no address: IPv4 disabled
        let g = new_group(&n, "bond", "bond0", "eth2", "802.3ad", Cfg::default()).unwrap();
        let a = argvs(&add_plan(&ctx, &n, &g, None).unwrap());
        assert!(a.iter().any(|x| x.contains("type bond ifname bond0") && x.contains("bond.options mode=802.3ad,miimon=100") && x.contains("ipv4.method disabled")), "{a:?}");
        // a profile named like the group exists
        let g = new_group(&n, "bridge", "br9", "eth2", "", Cfg::default()).unwrap();
        assert!(add_plan(&ctx, &n, &g, None).unwrap_err().contains("named br9"));
        // a member another tool configures is refused
        let n2 = net(Owner::NetworkManager, vec![iface("eth1", Owner::Ifupdown)]);
        let g = new_group(&n2, "bridge", "br0", "eth1", "", Cfg::default()).unwrap();
        assert!(add_plan(&ctx, &n2, &g, None).unwrap_err().contains("ifupdown"));
    }

    /// NetworkManager with netplan behind it (Ubuntu): removing a bridge removes the file it is in, so
    /// one that defines other interfaces too is refused.
    #[test]
    fn nm_remove_keeps_shared_netplan_files() {
        let own = "network:\n  version: 2\n  renderer: NetworkManager\n  ethernets:\n    eth1:\n      dhcp4: false\n  bridges:\n    br0:\n      interfaces: [eth1]\n";
        let shared = own.replace("    eth1:\n", "    eth0:\n      dhcp4: true\n    eth1:\n");
        for (tag, text, ok) in [("nm-own", own.to_string(), true), ("nm-shared", shared, false)] {
            let ctx = Ctx::fake(root(tag, &[("/etc/netplan/01-net.yaml", &text)]), Family::Debian, &[]);
            let mut br = iface("br0", Owner::NetworkManager);
            (br.id, br.file, br.group, br.ports) = ("bbbb".into(), "/etc/netplan/01-net.yaml".into(), "bridge".into(), vec!["eth1".into()]);
            let p = remove_plan(&ctx, &net(Owner::NetworkManager, vec![br.clone()]), &br, None);
            assert_eq!(p.is_ok(), ok, "{tag}: {p:?}");
            if let Err(e) = p {
                assert!(e.contains("defines eth0 too"), "{e}");
            }
        }
    }

    /// Profiles made with nmcli on Ubuntu: NetworkManager keeps each in a netplan file of its own,
    /// where an Ethernet port's entry is named NM-UUID, not after the interface. Both files go with
    /// the bridge; one that holds another profile's entry too is refused.
    #[test]
    fn nm_remove_knows_its_own_netplan_entries() {
        // as libnetplan 1.1.2 (Ubuntu 24.04) writes them
        let port = "network:\n  version: 2\n  ethernets:\n    NM-pppp:\n      renderer: NetworkManager\n      match:\n        name: \"eth1\"\n      networkmanager:\n        uuid: \"pppp\"\n        name: \"br0-eth1\"\n        passthrough:\n          connection.master: \"br0\"\n";
        let shared = format!("{port}    NM-oooo:\n      renderer: NetworkManager\n      match:\n        name: \"eth0\"\n");
        // the bridge's own entry: its name, or NM-UUID from an older libnetplan
        for (tag, id, ports, ok) in [("nm-uuid", "br0", port, true), ("nm-uuid-old", "NM-bbbb", port, true), ("nm-uuid-shared", "br0", shared.as_str(), false)] {
            let group = format!("network:\n  version: 2\n  bridges:\n    {id}:\n      renderer: NetworkManager\n      dhcp4: true\n");
            let r = root(tag, &[("/etc/netplan/90-NM-bbbb.yaml", &group), ("/etc/netplan/90-NM-pppp.yaml", ports)]);
            let list = format!("bbbb:/run/NetworkManager/system-connections/netplan-{id}.nmconnection\npppp:/run/NetworkManager/system-connections/netplan-NM-pppp.nmconnection\n");
            let ctx = Ctx::fake(r, Family::Debian, &[("nmcli -t -f UUID,FILENAME connection show", 0, &list), ("nmcli -g connection.master connection show uuid pppp", 0, "br0\n"), ("systemd-run", 0, "")]);
            let mut br = iface("br0", Owner::NetworkManager);
            (br.id, br.file, br.group, br.ports) = ("bbbb".into(), "/etc/netplan/90-NM-bbbb.yaml".into(), "bridge".into(), vec!["eth1".into()]);
            let p = remove_plan(&ctx, &net(Owner::NetworkManager, vec![br.clone()]), &br, None);
            match p {
                Ok(p) => {
                    let gone: Vec<&str> = p.steps.iter().filter_map(|s| if let Step::Remove { path } = s { Some(path.as_str()) } else { None }).collect();
                    assert!(ok && gone == ["/etc/netplan/90-NM-bbbb.yaml", "/etc/netplan/90-NM-pppp.yaml"], "{tag}: {gone:?}");
                }
                Err(e) => assert!(!ok && e.contains("90-NM-pppp.yaml defines NM-oooo too"), "{tag}: {e}"),
            }
        }
    }

    /// systemd-networkd: the .netdev, the group's .network, a member file that sorts first;
    /// reload and reconfigure after; the rollback deletes the device. A member whose own file
    /// sorts first is refused.
    #[test]
    fn networkd_add_files() {
        let ctx = Ctx::fake(root("nd", &[]), Family::Debian, &[]);
        let mut e1 = iface("eth1", Owner::Networkd);
        e1.file = "/etc/systemd/network/20-wired.network".into();
        let n = net(Owner::Networkd, vec![e1.clone(), iface("eth2", Owner::None)]);
        let g = new_group(&n, "bond", "bond0", "eth1,eth2", "balance-rr", Cfg { dhcp: false, addrs: vec!["192.0.2.10/24".into()], gateway: "192.0.2.1".into(), ..Default::default() }).unwrap();
        let p = add_plan(&ctx, &n, &g, None).unwrap();
        let w = writes(&p);
        assert_eq!(w[0], ("/etc/systemd/network/50-ctrlpanel-bond0.netdev".to_string(), "[NetDev]\nName=bond0\nKind=bond\n\n[Bond]\nMode=balance-rr\nMIIMonitorSec=100ms\n".to_string()));
        assert!(w[1].0.ends_with("50-ctrlpanel-bond0.network") && w[1].1.contains("Name=bond0") && w[1].1.contains("192.0.2.10/24"), "{:?}", w[1]);
        assert_eq!(w[2], ("/etc/systemd/network/05-ctrlpanel-bond0-eth1.network".to_string(), "[Match]\nName=eth1\n\n[Network]\nBond=bond0\n".to_string()));
        assert_eq!(p.after, vec![owned(&["networkctl", "reload"]), vec!["sh".to_string(), "-c".into(), "networkctl reconfigure 'eth1' 'eth2' 2>/dev/null || true".into()]]);
        assert!(p.steps.iter().any(|s| matches!(s, Step::Run { argv, undo: Some(u) } if argv == &owned(&["true"]) && u.last().is_some_and(|x| x.contains("ip link delete 'bond0'")))));
        let mut e0 = e1;
        e0.file = "/etc/systemd/network/00-first.network".into();
        let n = net(Owner::Networkd, vec![e0]);
        let g = new_group(&n, "bridge", "br0", "eth1", "", Cfg::default()).unwrap();
        assert!(add_plan(&ctx, &n, &g, None).unwrap_err().contains("reads before"));
    }

    /// ifupdown: the members' stanzas go, the group's comes with bridge_ports and STP off (no
    /// address: inet manual); the members that were up go down first, and the group comes up by
    /// a step. Without bridge-utils' hook, refused. ifupdown2: its own option names, ifreload.
    #[test]
    fn ifupdown_add_stanzas() {
        let main = "auto lo\niface lo inet loopback\n\nauto eth1\niface eth1 inet dhcp\n";
        let ctx = Ctx::fake(root("ifup", &[("/etc/network/interfaces", main), ("/etc/network/if-pre-up.d/bridge", "")]), Family::Debian, &[]);
        let st = Stanza { file: "/etc/network/interfaces".into(), start: 4, end: 5, name: "eth1".into(), family: "inet".into(), method: "dhcp".into(), opts: vec![] };
        let lo = Stanza { file: "/etc/network/interfaces".into(), start: 1, end: 2, name: "lo".into(), family: "inet".into(), method: "loopback".into(), opts: vec![] };
        let mut n = net(Owner::Ifupdown, vec![iface("eth1", Owner::Ifupdown), iface("eth2", Owner::None)]);
        n.ifup = Some(super::super::Ifup { two: false, stanzas: vec![lo.clone(), st.clone()], up: ["eth1".to_string()].into(), ..Default::default() });
        let g = new_group(&n, "bridge", "br0", "eth1 eth2", "", Cfg::default()).unwrap();
        let p = add_plan(&ctx, &n, &g, None).unwrap();
        let w = writes(&p);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].1, "auto lo\niface lo inet loopback\n\nauto br0\niface br0 inet manual\n    bridge_ports eth1 eth2\n    bridge_stp off\n", "{}", w[0].1);
        let a = argvs(&p);
        let down = a.iter().position(|x| x == "ifdown eth1").unwrap();
        let up = a.iter().position(|x| x.starts_with("sh -c ifup 'br0' || { rc=$?; ifdown --force 'br0'")).unwrap();
        assert!(down < up);
        let guard = p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap();
        assert!(guard.contains("{ ifdown --force 'br0' >/dev/null 2>&1; { t='/etc/network/.interfaces.ctrlpanel-undo-'$$'.tmp'; cp -p -- '/run/ctrlpanel/"), "{guard}");
        assert!(guard.contains("mv -f -- \"$t\" '/etc/network/interfaces'; }"), "{guard}");
        assert!(guard.ends_with("ifup 'eth1'; }"), "{guard}");
        // a bond without ifenslave's hook
        let g = new_group(&n, "bond", "bond0", "eth2", "", Cfg { dhcp: true, ..Default::default() }).unwrap();
        assert!(add_plan(&ctx, &n, &g, None).unwrap_err().contains("ifenslave"));
        // ifupdown2: the bond's options, DHCP (refused without dhclient), ifreload
        n.default = Owner::Ifupdown2;
        n.ifaces[0].owner = Owner::Ifupdown2;
        n.ifup.as_mut().unwrap().two = true;
        assert!(add_plan(&ctx, &n, &g, None).unwrap_err().contains("none is installed"));
        let ctx = Ctx::fake(root("ifup2", &[("/etc/network/interfaces", main)]), Family::Debian, &[("dhclient", 0, "")]);
        let p = add_plan(&ctx, &n, &g, None).unwrap();
        let w = writes(&p);
        assert!(w[0].1.ends_with("auto bond0\niface bond0 inet dhcp\n    bond-slaves eth2\n    bond-mode active-backup\n    bond-miimon 100\n"), "{}", w[0].1);
        assert_eq!(p.after, vec![owned(&["ifreload", "-a"])]);
        let g = new_group(&n, "bridge", "br0", "eth1", "", Cfg { addrs: vec!["192.0.2.5/24".into()], ..Default::default() }).unwrap();
        let w = writes(&add_plan(&ctx, &n, &g, None).unwrap());
        assert!(w[0].1.contains("iface br0 inet static\n    bridge-ports eth1\n    bridge-stp off\n    address 192.0.2.5/24\n") && !w[0].1.contains("iface eth1"), "{}", w[0].1);
    }

    /// netplan: undoing a new bridge (the keep timer, the rollback) deletes the device, which
    /// netplan apply leaves; undoing a removal must not, since netplan apply makes it again.
    #[test]
    fn netplan_undo_deletes_only_a_new_device() {
        let n = net(Owner::Netplan, vec![]);
        let changed = || vec![("/etc/netplan/90-ctrlpanel-br0.yaml".to_string(), Some("network: {}\n".to_string()), false)];
        let guard = |p: &Plan| p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last().cloned() } else { None }).unwrap();
        let mut add = Plan::new("t", "t");
        netplan_apply(&n, "br0", &mut add, changed(), "the new bridge br0", true);
        assert!(guard(&add).ends_with("netplan apply; ip link delete 'br0' 2>/dev/null; }"), "{}", guard(&add));
        assert!(add.steps.iter().any(|s| matches!(s, Step::Run { undo: Some(u), .. } if u.last().is_some_and(|x| x.contains("ip link delete")))));
        let mut rm = Plan::new("t", "t");
        netplan_apply(&n, "br0", &mut rm, changed(), "removing br0", false);
        assert!(!guard(&rm).contains("ip link delete") && guard(&rm).ends_with("netplan apply; }"), "{}", guard(&rm));
        assert!(!rm.steps.iter().any(|s| matches!(s, Step::Run { undo: Some(u), .. } if u.last().is_some_and(|x| x.contains("ip link delete")))));
        assert_eq!(rm.after, vec![owned(&["netplan", "apply"])]);
    }

    /// Removal through systemd-networkd: the .netdev, the group's .network, the 05-ctrlpanel
    /// member files; another file only loses its Bridge= line; the device is deleted.
    #[test]
    fn networkd_remove_files() {
        let r = root("ndrm", &[
            ("/etc/systemd/network/50-ctrlpanel-br0.netdev", "[NetDev]\nName=br0\nKind=bridge\n"),
            ("/etc/systemd/network/50-ctrlpanel-br0.network", "[Match]\nName=br0\n\n[Network]\nDHCP=ipv4\n"),
            ("/etc/systemd/network/05-ctrlpanel-br0-eth1.network", "[Match]\nName=eth1\n\n[Network]\nBridge=br0\n"),
            ("/etc/systemd/network/10-eth2.network", "[Match]\nName=eth2\n\n[Network]\nBridge=br0\nLLDP=yes\n"),
            ("/etc/systemd/network/20-other.netdev", "[NetDev]\nName=br9\nKind=bridge\n"),
        ]);
        let ctx = Ctx::fake(r, Family::Debian, &[]);
        let mut b = iface("br0", Owner::Networkd);
        b.group = "bridge".into();
        b.ports = vec!["eth1".into(), "eth2".into()];
        b.file = "/etc/systemd/network/50-ctrlpanel-br0.network".into();
        let n = net(Owner::Networkd, vec![b.clone()]);
        let p = super::super::remove_plan(&ctx, &n, &b, None).unwrap();
        let removed: Vec<String> = p.steps.iter().filter_map(|s| if let Step::Remove { path } = s { Some(path.clone()) } else { None }).collect();
        assert_eq!(removed, vec!["/etc/systemd/network/50-ctrlpanel-br0.netdev", "/etc/systemd/network/50-ctrlpanel-br0.network", "/etc/systemd/network/05-ctrlpanel-br0-eth1.network"]);
        assert_eq!(writes(&p), vec![("/etc/systemd/network/10-eth2.network".to_string(), "[Match]\nName=eth2\n\n[Network]\nLLDP=yes\n".to_string())]);
        assert!(argvs(&p).contains(&"ip link delete br0".to_string()));
        assert!(p.notes.iter().any(|x| x.contains("eth1, eth2 are left")));
    }

    /// Removal through ifupdown: the stanza goes; a port's own x is refused while it is in one.
    #[test]
    fn ifupdown_remove_stanza() {
        let text = "auto br0\niface br0 inet dhcp\n    bridge_ports eth1\n";
        let ctx = Ctx::fake(root("ifrm", &[("/etc/network/interfaces.d/ctrlpanel-br0", text), ("/etc/network/interfaces", "source /etc/network/interfaces.d/*\n")]), Family::Debian, &[]);
        let st = Stanza { file: "/etc/network/interfaces.d/ctrlpanel-br0".into(), start: 1, end: 3, name: "br0".into(), family: "inet".into(), method: "dhcp".into(), opts: vec![] };
        let mut b = iface("br0", Owner::Ifupdown);
        b.group = "bridge".into();
        b.ports = vec!["eth1".into()];
        let mut e1 = iface("eth1", Owner::None);
        e1.port_of = "br0".into();
        let mut n = net(Owner::Ifupdown, vec![b.clone(), e1.clone()]);
        n.ifup = Some(super::super::Ifup { stanzas: vec![st], up: ["br0".to_string()].into(), ..Default::default() });
        let p = super::super::remove_plan(&ctx, &n, &b, None).unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Remove { path } if path == "/etc/network/interfaces.d/ctrlpanel-br0")));
        assert!(argvs(&p).contains(&"ifdown br0".to_string()));
        assert!(super::super::remove_plan(&ctx, &n, &e1, None).unwrap_err().contains("is in br0"));
        assert!(super::super::set_plan(&ctx, &n, &e1, &Cfg::default(), None).unwrap_err().contains("addresses go on br0"));
    }
}
