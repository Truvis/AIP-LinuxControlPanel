// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Interface configuration: which tool owns each network interface (NetworkManager,
//! systemd-networkd, netplan in front of either, ifupdown or ifupdown2), the IPv4 settings it
//! gives the interface, and plans that change them: set the method, addresses, gateway, DNS
//! servers, MTU and static routes; edit the file behind it; add a configuration; remove one;
//! bring it up or down. A change to an interface can cut off the session making it, so every plan that can
//! take an interface down carries a keep timer ([`crate::sys::keep`]).
//!
//! Each tool is driven the way its documentation says to: NetworkManager through `nmcli`
//! (which saves to whatever storage the profile uses: keyfile, ifcfg or netplan), netplan by
//! `netplan set` on a staged copy of /etc/netplan and then `netplan apply`, systemd-networkd by
//! editing the .network file and `networkctl reload`, ifupdown by editing the stanza and
//! `ifdown`/`ifup`, ifupdown2 by editing the stanza and `ifreload -a`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::sys::keep::{self, sq, Touched};

/// The tool that configures an interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub enum Owner {
    /// NetworkManager, driven with nmcli (its profiles live in keyfiles, ifcfg files or netplan).
    NetworkManager,
    /// netplan YAML in front of systemd-networkd.
    Netplan,
    /// systemd-networkd's own .network files.
    Networkd,
    /// Debian's ifupdown and /etc/network/interfaces.
    Ifupdown,
    /// ifupdown2 (Cumulus, Proxmox VE), the same file read by a different tool.
    Ifupdown2,
    /// Nothing configures it.
    #[default]
    None,
}

impl Owner {
    /// The tool's name, for the lists.
    pub fn label(self) -> &'static str {
        match self {
            Owner::NetworkManager => "NetworkManager",
            Owner::Netplan => "netplan",
            Owner::Networkd => "systemd-networkd",
            Owner::Ifupdown => "ifupdown",
            Owner::Ifupdown2 => "ifupdown2",
            Owner::None => "-",
        }
    }
}

/// The settings the panel edits: IPv4, DNS and the MTU, and IPv6 when asked (`v6` other than
/// keep); otherwise IPv6 is left as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Cfg {
    /// DHCP for IPv4: the addresses and the gateway come from the server.
    pub dhcp: bool,
    /// IPv4 addresses with prefix length
    pub addrs: Vec<String>,
    /// The IPv4 default gateway, or empty.
    pub gateway: String,
    /// IPv4 or IPv6 name servers
    pub dns: Vec<String>,
    /// "" for the default
    pub mtu: String,
    /// IPv6: "" (keep: left exactly as it is), "auto" (router advertisements, and DHCPv6 where
    /// the network offers it), "static" (`addrs6`, `gateway6`) or "off" (no IPv6 on the link).
    pub v6: String,
    /// IPv6 addresses with prefix length, for static.
    pub addrs6: Vec<String>,
    /// The IPv6 default gateway, for static, or empty.
    pub gateway6: String,
    /// Static routes other than the default ones, IPv4 and IPv6. Read: None when the tool has
    /// routes with settings the panel doesn't model (a table, on-link, a source...), which are
    /// then left as they are. New settings: None leaves the routes as they are.
    pub routes: Option<Vec<Route>>,
}

/// A static route through an interface: a network (not the default one: that is the gateway),
/// the router it goes through, and an optional metric (lower wins).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Route {
    /// The network with its prefix length: 10.0.0.0/8, 2001:db8:5::/48.
    pub to: String,
    /// The next hop, of the same family.
    pub via: String,
    /// The metric, when set.
    pub metric: Option<u32>,
}

impl Route {
    /// An IPv6 route.
    pub fn v6(&self) -> bool {
        self.to.contains(':')
    }

    /// As the panel shows and takes it: 10.0.0.0/8 via 192.0.2.1 metric 100.
    pub fn text(&self) -> String {
        format!("{} via {}{}", self.to, self.via, self.metric.map(|m| format!(" metric {m}")).unwrap_or_default())
    }

    /// nmcli's form: DEST NEXT-HOP [METRIC] (nm-settings-nmcli(5), ipv4.routes).
    fn nm(&self) -> String {
        format!("{} {}{}", self.to, self.via, self.metric.map(|m| format!(" {m}")).unwrap_or_default())
    }

    /// `ip route` with `verb` (replace, del) for this route: ip [-6] route VERB DEST via GW
    /// [metric N].
    fn ip(&self, verb: &str) -> Vec<String> {
        let mut v = vec!["ip".to_string()];
        if self.v6() {
            v.push("-6".into());
        }
        v.extend(["route".to_string(), verb.to_string(), self.to.clone(), "via".into(), self.via.clone()]);
        if let Some(m) = self.metric {
            v.extend(["metric".to_string(), m.to_string()]);
        }
        v
    }
}

/// Routes as the form shows them: comma-separated.
pub fn routes_text(r: &[Route]) -> String {
    r.iter().map(Route::text).collect::<Vec<_>>().join(", ")
}

/// A route from words, as the tools write one: DEST [via] GW [metric] N (nmcli and ip route
/// both), with `dev NAME` allowed when NAME is `dev`. None when the words say anything else (a
/// table, a source, on-link...): such a route isn't one the panel models.
fn route_words(w: &[&str], dev: &str) -> Option<Route> {
    let (to, rest) = w.split_first()?;
    let mut r = Route { to: if to.contains('/') { to.to_string() } else if to.contains(':') { format!("{to}/128") } else { format!("{to}/32") }, ..Default::default() };
    let mut i = 0;
    while i < rest.len() {
        match rest[i] {
            "via" if r.via.is_empty() => {
                r.via = rest.get(i + 1)?.to_string();
                i += 2;
            }
            "metric" | "preference" if r.metric.is_none() => {
                r.metric = Some(rest.get(i + 1)?.parse().ok()?);
                i += 2;
            }
            "dev" if rest.get(i + 1) == Some(&dev) => i += 2,
            ip if r.via.is_empty() && i == 0 && ip.parse::<IpAddr>().is_ok() => {
                r.via = ip.to_string();
                i += 1;
            }
            n if !r.via.is_empty() && r.metric.is_none() && i == rest.len() - 1 && n.parse::<u32>().is_ok() => {
                r.metric = n.parse().ok();
                i += 1;
            }
            _ => return None,
        }
    }
    (!r.via.is_empty() && r.via.parse::<IpAddr>().is_ok()).then_some(r)
}

/// Whether `ip/p` is a network address (no host bits set).
fn is_network(ip: IpAddr, p: u8) -> bool {
    match ip {
        IpAddr::V4(a) => p >= 32 || u32::from(a) & (u32::MAX >> p) == 0,
        IpAddr::V6(a) => p >= 128 || u128::from(a) & (u128::MAX >> p) == 0,
    }
}

/// Static routes as typed: `DEST via GW [metric N]` (or nmcli's `DEST GW [N]`), separated by
/// commas, semicolons or new lines; empty or "none" for none. Checked: a network address with
/// a prefix length (not the default route: that is the gateway), a next hop of the same
/// family, no network twice with the same metric.
pub fn parse_routes(s: &str) -> Result<Vec<Route>, String> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("none") {
        return Ok(vec![]);
    }
    let mut out: Vec<Route> = Vec::new();
    for item in s.split([',', ';', '\n']).map(str::trim).filter(|x| !x.is_empty()) {
        let w: Vec<&str> = item.split_whitespace().collect();
        let r = route_words(&w, "").filter(|r| r.to.contains('/') && w[0].contains('/')).ok_or_else(|| format!("{item:?}: write a route as NETWORK/PREFIX via ROUTER [metric N], like 10.20.0.0/16 via 192.0.2.1"))?;
        let (net, p) = r.to.split_once('/').unwrap_or_default();
        let ip: IpAddr = net.parse().map_err(|_| format!("{net} isn't an IP address"))?;
        let p: u8 = p.parse().map_err(|_| format!("{} has no valid prefix length", r.to))?;
        if p > if ip.is_ipv4() { 32 } else { 128 } {
            return Err(format!("{} has no valid prefix length", r.to));
        }
        if p == 0 {
            return Err(format!("{}: the default route is the gateway, set above", r.to));
        }
        if !is_network(ip, p) {
            return Err(format!("{}: the address has bits set past the prefix length (write the network address)", r.to));
        }
        let via: IpAddr = r.via.parse().map_err(|_| format!("{} isn't an IP address", r.via))?;
        if via.is_ipv4() != ip.is_ipv4() {
            return Err(format!("{}: the router {} is of the other IP family", r.to, r.via));
        }
        if via.is_unspecified() || via.is_multicast() || via.is_loopback() {
            return Err(format!("{}: {} can't be a router", r.to, r.via));
        }
        if out.iter().any(|o| o.to == r.to && o.metric == r.metric) {
            return Err(format!("{} is there twice (give them different metrics to keep both)", r.to));
        }
        out.push(r);
    }
    Ok(out)
}

/// The routes to write: the new ones when they differ from what the tool has (`old`; nothing
/// configured counts as no routes), else None.
fn routes_changed<'a>(old: Option<&Cfg>, new: &'a Cfg) -> Option<&'a Vec<Route>> {
    let r = new.routes.as_ref()?;
    let empty = Vec::new();
    let before = old.map(|c| c.routes.as_ref()).unwrap_or(Some(&empty));
    (before != Some(r)).then_some(r)
}

impl Cfg {
    /// One word for the list: dhcp, static, or no address.
    pub fn summary(&self) -> &'static str {
        if self.dhcp {
            "dhcp"
        } else if self.addrs.is_empty() {
            "no address"
        } else {
            "static"
        }
    }

    /// The settings as typed into the form, checked.
    pub fn parse(method: &str, addrs: &str, gateway: &str, dns: &str, mtu: &str) -> Result<Cfg, String> {
        let dhcp = match method.trim().to_ascii_lowercase().as_str() {
            "dhcp" | "auto" => true,
            "static" | "manual" => false,
            other => return Err(format!("method must be dhcp or static, not {other:?}")),
        };
        let list = |s: &str| s.split([',', ' ', ';']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect::<Vec<_>>();
        let addrs = list(addrs);
        for a in &addrs {
            cidr4(a).ok_or_else(|| format!("{a} isn't an IPv4 address with a prefix length, like 192.0.2.10/24"))?;
        }
        let gateway = gateway.trim().to_string();
        if !gateway.is_empty() && gateway.parse::<Ipv4Addr>().is_err() {
            return Err(format!("{gateway} isn't an IPv4 address"));
        }
        let dns = list(dns);
        for d in &dns {
            d.parse::<IpAddr>().map_err(|_| format!("{d} isn't an IP address"))?;
        }
        let mtu = mtu.trim().to_string();
        // 68 is the smallest MTU IPv4 allows (RFC 791).
        if !mtu.is_empty() && !mtu.parse::<u32>().is_ok_and(|m| (68..=65535).contains(&m)) {
            return Err(format!("MTU must be a number from 68 to 65535 (or empty for the default), not {mtu:?}"));
        }
        if dhcp && (!addrs.is_empty() || !gateway.is_empty()) {
            return Err("with DHCP, leave the addresses and the gateway empty: DHCP hands them out".into());
        }
        if !dhcp && addrs.is_empty() {
            return Err("a static configuration needs at least one address, like 192.0.2.10/24".into());
        }
        Ok(Cfg { dhcp, addrs, gateway, dns, mtu, ..Default::default() })
    }
}

impl Cfg {
    /// The IPv6 settings as typed: mode keep, auto, static or off; for static, addresses with
    /// prefix lengths (2001:db8::10/64) and an optional gateway.
    pub fn with_v6(mut self, mode: &str, addrs: &str, gateway: &str) -> Result<Cfg, String> {
        let mode = match mode.trim().to_ascii_lowercase().as_str() {
            "" | "keep" | "keep as it is" => String::new(),
            m @ ("auto" | "static" | "off") => m.to_string(),
            "manual" => "static".into(),
            "disabled" | "disable" | "none" => "off".into(),
            m => return Err(format!("IPv6 is keep, auto, static or off, not {m:?}")),
        };
        let list = |s: &str| s.split([',', ' ', ';']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect::<Vec<_>>();
        let addrs = list(addrs);
        let gateway = gateway.trim().to_string();
        if mode == "static" {
            if addrs.is_empty() {
                return Err("static IPv6 needs at least one address, like 2001:db8::10/64".into());
            }
            for a in &addrs {
                let (ip, p) = cidr6(a).ok_or_else(|| format!("{a} isn't an IPv6 address with a prefix length, like 2001:db8::10/64"))?;
                if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() || p == 0 {
                    return Err(format!("{a} can't be an interface address"));
                }
            }
            if !gateway.is_empty() && gateway.parse::<Ipv6Addr>().is_err() {
                return Err(format!("{gateway} isn't an IPv6 address"));
            }
        } else if !addrs.is_empty() || !gateway.is_empty() {
            return Err("IPv6 addresses and a gateway go with static IPv6 only".into());
        }
        self.v6 = mode;
        self.addrs6 = addrs;
        self.gateway6 = gateway;
        Ok(self)
    }
}

/// "addr/p" as an IPv6 address and a prefix length from 0 to 128.
pub fn cidr6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, p) = s.split_once('/')?;
    let p: u8 = p.parse().ok()?;
    (p <= 128).then_some(())?;
    Some((ip.parse().ok()?, p))
}

/// "a.b.c.d/p" as an address and a prefix length from 0 to 32.
pub fn cidr4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, p) = s.split_once('/')?;
    let p: u8 = p.parse().ok()?;
    (p <= 32).then_some(())?;
    Some((ip.parse().ok()?, p))
}

/// Is the gateway outside the networks of all the addresses (it then needs an on-link route)?
pub fn gateway_outside(c: &Cfg) -> bool {
    let Ok(g) = c.gateway.parse::<Ipv4Addr>() else { return false };
    !c.addrs.iter().filter_map(|a| cidr4(a)).any(|(ip, p)| same_net(ip, g, p))
}

/// Whether two addresses are in the same /p network.
fn same_net(a: Ipv4Addr, b: Ipv4Addr, p: u8) -> bool {
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - u32::from(p)) };
    u32::from(a) & mask == u32::from(b) & mask
}

/// Whether an address, with or without a /prefix, is IPv4.
fn is_v4(s: &str) -> bool {
    s.split('/').next().is_some_and(|ip| ip.parse::<Ipv4Addr>().is_ok())
}

/// One interface and what configures it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Iface {
    /// The kernel's name for it.
    pub name: String,
    /// The tool that configures it.
    pub owner: Owner,
    /// netplan: the renderer (networkd or NetworkManager)
    pub via: String,
    /// netplan id, NetworkManager profile UUID, or the interface name
    pub id: String,
    /// netplan section (ethernets, vlans, ...), NetworkManager profile type, or the ifupdown method
    pub kind: String,
    /// NetworkManager profile name
    pub profile: String,
    /// the file that holds the configuration ("" when it is generated or only in memory)
    pub file: String,
    /// Its IPv4 settings as the tool has them; None when nothing configures it or they can't be
    /// read.
    pub cfg: Option<Cfg>,
    /// the tool's own word for its state (configured, connected, up, ...)
    pub state: String,
    /// is it up and configured
    pub active: bool,
    /// why changes are refused, if they are
    pub block: String,
    /// Things worth knowing before changing it.
    pub notes: Vec<String>,
    /// "bridge" or "bond" when the interface is one (from /sys/class/net), else empty.
    pub group: String,
    /// A bridge's ports or a bond's members, as the kernel has them.
    pub ports: Vec<String>,
    /// A bond's mode (active-backup, 802.3ad...).
    pub bond_mode: String,
    /// The bond member carrying the traffic now (active-backup), when there is one.
    pub bond_active: String,
    /// The bridge or bond this interface is a port or member of.
    pub port_of: String,
    /// NetworkManager properties as read, to undo a change exactly
    #[serde(skip)]
    raw: BTreeMap<String, String>,
}

/// Every interface, and what the tools say about the system as a whole.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Net {
    /// The interfaces, in the kernel's order.
    pub ifaces: Vec<Iface>,
    /// where a new configuration goes
    pub default: Owner,
    /// The configuration tools found, for the header line.
    pub tools: Vec<String>,
    /// Proxmox VE: changes staged in the web interface and not applied yet
    pub pending: String,
    /// The ifupdown state, when /etc/network/interfaces is in use.
    #[serde(skip)]
    ifup: Option<Ifup>,
    /// netplan's merged configuration (`netplan get`), when there are netplan files.
    #[serde(skip)]
    netplan: Option<Y>,
    /// systemd-run is there, so changes get a keep timer.
    #[serde(skip)]
    systemd: bool,
}

impl Net {
    /// The interface with this name.
    pub fn get(&self, name: &str) -> Option<&Iface> {
        self.ifaces.iter().find(|i| i.name == name)
    }
}

/// Where the Proxmox VE web interface stages network changes until they are applied.
const PROXMOX_NEW: &str = "/etc/network/interfaces.new";
/// netplan's YAML directories in rising precedence: a file in /run hides a same-named one in
/// /etc, which hides one in /lib (netplan(5)).
const NETPLAN_DIRS: [&str; 3] = ["/lib/netplan", "/etc/netplan", "/run/netplan"];
/// systemd-networkd's directories, highest precedence first (systemd.network(5)).
const ND_DIRS: [&str; 4] = ["/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network", "/lib/systemd/network"];

// ------------------------------------------------------------------------------- discovery

/// Who configures each of `names` (the kernel's interfaces) and how.
pub fn discover(ctx: &Ctx, names: &[String]) -> Net {
    let mut net = Net { systemd: ctx.have("systemd-run") && (ctx.is_fake() || std::path::Path::new("/run/systemd/system").is_dir()), ..Default::default() };
    let nm = nm_state(ctx);
    let nd = networkd_state(ctx);
    let netplan = netplan_files(ctx);
    if !netplan.is_empty() {
        let o = ctx.cmd(&["netplan", "get"]);
        net.netplan = Some(if o.ok() { yaml(&o.out) } else { Y::Null });
        net.tools.push(format!("netplan ({} files)", netplan.len()));
    }
    if nm.is_some() {
        net.tools.push("NetworkManager".into());
    }
    if nd.is_some() {
        net.tools.push("systemd-networkd".into());
    }
    net.ifup = ifupdown_state(ctx);
    if let Some(u) = &net.ifup {
        net.tools.push(if u.two { "ifupdown2".into() } else { "ifupdown".into() });
        if ctx.exists(PROXMOX_NEW) {
            net.pending = format!("{PROXMOX_NEW} holds changes made in the Proxmox VE web interface that aren't applied yet: apply or revert them there first (Node > Network), or they replace these changes at the next boot");
        }
    }
    // netplan in front of networkd (Ubuntu Server, cloud images) takes new configurations;
    // where NetworkManager runs, nmcli does (on Ubuntu it saves them in netplan itself)
    let renderer = net.netplan.as_ref().and_then(|y| y.get("network")?.get("renderer")?.str()).unwrap_or_else(|| "networkd".into());
    net.default = if !netplan.is_empty() && ctx.have("netplan") && (renderer == "networkd" && nd.is_some() || nm.is_none()) {
        Owner::Netplan
    } else if nm.is_some() {
        Owner::NetworkManager
    } else if nd.is_some() {
        Owner::Networkd
    } else if let Some(u) = &net.ifup {
        if u.two { Owner::Ifupdown2 } else { Owner::Ifupdown }
    } else {
        Owner::None
    };
    for name in names {
        let mut i = Iface { name: name.clone(), id: name.clone(), ..Default::default() };
        if name == "lo" {
            i.block = "the loopback interface is set up by the system".into();
            net.ifaces.push(i);
            continue;
        }
        // The first tool that claims the interface owns it: NetworkManager, then networkd (with
        // netplan in front of it, if so), then ifupdown.
        let found = nm.as_ref().is_some_and(|nm| nm_iface(ctx, nm, &mut i, &netplan))
            || nd.as_ref().is_some_and(|nd| nd_iface(ctx, nd, &mut i, &net, &netplan))
            || net.ifup.as_ref().is_some_and(|u| ifup_iface(ctx, u, &mut i));
        if !found {
            i.state = "not configured".into();
        }
        // Pending Proxmox changes would replace ours at the next boot: refuse until they are applied
        // or reverted.
        if matches!(i.owner, Owner::Ifupdown | Owner::Ifupdown2) && !net.pending.is_empty() && i.block.is_empty() {
            i.block = net.pending.clone();
        }
        net.ifaces.push(i);
    }
    bridge::fill(ctx, &mut net);
    net
}

// --- NetworkManager

/// One NetworkManager connection profile.
#[derive(Clone, Debug, Default)]
struct Prof {
    /// Its name.
    name: String,
    /// Its UUID, which nmcli commands use to name it unambiguously.
    uuid: String,
    /// The profile type: 802-3-ethernet, bridge, vlan...
    typ: String,
    /// The interface it is active on, or empty.
    device: String,
    /// Where it is stored (FILENAME).
    file: String,
}

/// What nmcli reports when NetworkManager runs.
struct NmState {
    /// `nmcli device` rows: DEVICE, TYPE, STATE, CONNECTION.
    devices: Vec<Vec<String>>,
    /// Every connection profile.
    profiles: Vec<Prof>,
}

/// `nmcli -t` output: fields separated by `:`, with `\:` and `\\` escaped.
pub fn terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut it = line.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                if let Some(n) = it.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

/// Devices and profiles from nmcli, or None when NetworkManager isn't running.
fn nm_state(ctx: &Ctx) -> Option<NmState> {
    if !ctx.have("nmcli") || ctx.cmd(&["nmcli", "-t", "-f", "RUNNING", "general"]).out.trim() != "running" {
        return None;
    }
    let devices = ctx.cmd(&["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"]).out.lines().map(terse).filter(|v| v.len() >= 4).collect();
    let profiles = ctx
        .cmd(&["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE,FILENAME", "connection", "show"])
        .out
        .lines()
        .map(terse)
        .filter(|v| v.len() >= 5)
        .map(|v| Prof { name: v[0].clone(), uuid: v[1].clone(), typ: v[2].clone(), device: v[3].clone(), file: v[4].clone() })
        .collect();
    Some(NmState { devices, profiles })
}

/// Every property of a profile ("--" means unset and becomes empty), as nmcli prints them.
fn nm_props(ctx: &Ctx, uuid: &str) -> BTreeMap<String, String> {
    ctx.cmd(&["nmcli", "-t", "connection", "show", "uuid", uuid])
        .out
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            let v = terse(v).join(":");
            Some((k.to_string(), if v == "--" { String::new() } else { v }))
        })
        .collect()
}

/// NetworkManager's ipv4.routes and ipv6.routes as nmcli prints them (DEST NEXT-HOP [METRIC]
/// [ATTRIBUTE=VALUE...], comma-separated); None when a route has attributes (a table, on-link,
/// a source...) or no next hop.
fn nm_routes(v4: &str, v6: &str) -> Option<Vec<Route>> {
    let mut out = Vec::new();
    for item in v4.split(',').chain(v6.split(',')).map(str::trim).filter(|x| !x.is_empty()) {
        let w: Vec<&str> = item.split_whitespace().collect();
        out.push(route_words(&w, "")?);
    }
    Some(out)
}

/// The names NetworkManager's profiles have.
fn nm_names(ctx: &Ctx) -> BTreeSet<String> {
    ctx.cmd(&["nmcli", "-t", "-f", "NAME", "connection", "show"]).out.lines().map(|l| terse(l).join(":")).collect()
}

/// `base`, or base-2, base-3... the first name no profile in `taken` has.
fn nm_free_name(taken: &BTreeSet<String>, base: &str) -> String {
    std::iter::once(base.to_string()).chain((2..).map(|n| format!("{base}-{n}"))).find(|n| !taken.contains(n)).unwrap_or_default()
}

/// nmcli's version as (major, minor); (0, 0) when it can't be read.
fn nm_version(ctx: &Ctx) -> (u32, u32) {
    let v = ctx.cmd(&["nmcli", "--version"]).out;
    let n: Vec<u32> = v.rsplit(' ').next().unwrap_or("").trim().split(['.', '-']).filter_map(|x| x.parse().ok()).collect();
    if n.len() >= 2 { (n[0], n[1]) } else { (0, 0) }
}

/// `nmcli --offline` came with NetworkManager 1.40.
fn nm_offline(ctx: &Ctx) -> bool {
    nm_version(ctx) >= (1, 40)
}

/// The MTU property for a profile type; other types have none that ctrlpanel sets.
fn nm_mtu_prop(typ: &str) -> Option<&'static str> {
    match typ {
        "802-3-ethernet" | "ethernet" => Some("802-3-ethernet.mtu"),
        "802-11-wireless" | "wifi" => Some("802-11-wireless.mtu"),
        _ => None,
    }
}

/// A list separated by commas, spaces or semicolons.
fn split_list(s: &str) -> Vec<String> {
    s.split([',', ' ', ';']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect()
}

/// Fill in an interface NetworkManager manages; false when it doesn't (unmanaged, or configured
/// by something else and only shown as "connected (externally)").
fn nm_iface(ctx: &Ctx, nm: &NmState, i: &mut Iface, netplan: &[(String, String)]) -> bool {
    let Some(d) = nm.devices.iter().find(|d| d[0] == i.name) else { return false };
    let state = d[2].clone();
    if state == "unmanaged" || state.contains("externally") {
        return false;
    }
    i.owner = Owner::NetworkManager;
    i.state = state.clone();
    i.active = state.starts_with("connected");
    // The profile active on the device, else an inactive one bound to it by interface-name.
    let prof = nm.profiles.iter().find(|p| p.device == i.name).cloned().or_else(|| {
        nm.profiles.iter().filter(|p| p.device.is_empty() && p.typ != "loopback").find(|p| ctx.cmd(&["nmcli", "-g", "connection.interface-name", "connection", "show", "uuid", &p.uuid]).out.trim() == i.name).cloned()
    });
    let Some(p) = prof else {
        i.kind = d[1].clone();
        i.notes.push("NetworkManager manages it but has no profile for it: add one (a)".into());
        return true;
    };
    i.id = p.uuid.clone();
    i.profile = p.name.clone();
    i.kind = p.typ.clone();
    let props = nm_props(ctx, &p.uuid);
    let method = props.get("ipv4.method").cloned().unwrap_or_default();
    let mut dns = split_list(props.get("ipv4.dns").map(String::as_str).unwrap_or(""));
    dns.extend(split_list(props.get("ipv6.dns").map(String::as_str).unwrap_or("")));
    let mtu = nm_mtu_prop(&p.typ).and_then(|k| props.get(k)).cloned().unwrap_or_default();
    i.cfg = Some(Cfg {
        dhcp: method == "auto",
        addrs: split_list(props.get("ipv4.addresses").map(String::as_str).unwrap_or("")),
        gateway: props.get("ipv4.gateway").cloned().unwrap_or_default(),
        dns,
        mtu: if mtu == "auto" || mtu == "0" { String::new() } else { mtu },
        routes: nm_routes(props.get("ipv4.routes").map(String::as_str).unwrap_or(""), props.get("ipv6.routes").map(String::as_str).unwrap_or("")),
        ..Default::default()
    });
    if props.get("ipv4.routes").or(props.get("ipv6.routes")).is_some_and(|r| !r.is_empty()) && i.cfg.as_ref().is_some_and(|c| c.routes.is_none()) {
        i.notes.push("its routes have settings the panel doesn't model (a table, on-link...): change them with nmcli".into());
    }
    if !matches!(method.as_str(), "auto" | "manual" | "") {
        i.notes.push(format!("IPv4 is set to {method}"));
    }
    i.raw = props;
    if let Some(id) = p.file.strip_prefix("/run/NetworkManager/system-connections/netplan-").and_then(|f| f.strip_suffix(".nmconnection")) {
        // NetworkManager keeps this profile in netplan (Ubuntu): changes through nmcli go there
        i.file = netplan_file_for(netplan, id).unwrap_or_default();
        i.notes.push(format!("NetworkManager saves this profile in netplan{}", if i.file.is_empty() { String::new() } else { format!(" ({})", i.file) }));
    } else if p.file.starts_with("/run/") {
        i.notes.push("the profile is only in memory (NetworkManager made it for this device): a change saves it to disk".into());
    } else {
        i.file = p.file;
    }
    true
}

// --- systemd-networkd

/// Interface name to (setup state, .network file, operational state), when systemd-networkd is
/// running.
fn networkd_state(ctx: &Ctx) -> Option<BTreeMap<String, (String, String, String)>> {
    if !ctx.have("networkctl") {
        return None;
    }
    let o = ctx.cmd(&["networkctl", "list", "--json=short"]);
    let mut map = BTreeMap::new();
    if o.ok()
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&o.out)
    {
        for i in v.get("Interfaces").and_then(|x| x.as_array()).into_iter().flatten() {
            let s = |k: &str| i.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            // systemd 249 (Ubuntu 22.04's backport) calls the setup state SetupState
            let setup = Some(s("AdministrativeState")).filter(|v| !v.is_empty()).unwrap_or_else(|| s("SetupState"));
            map.insert(s("Name"), (setup, s("NetworkFile"), s("OperationalState")));
        }
    } else {
        // systemd before 250: the table, then `status` for the file
        let o = ctx.cmd(&["networkctl", "list", "--no-legend", "--no-pager"]);
        if !o.ok() {
            return None;
        }
        for l in o.out.lines() {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() >= 5 {
                let file = if w[4] == "unmanaged" {
                    String::new()
                } else {
                    ctx.cmd(&["networkctl", "status", "--no-pager", w[1]]).out.lines().find_map(|l| l.trim().strip_prefix("Network File:").map(|f| f.trim().to_string())).unwrap_or_default()
                };
                map.insert(w[1].to_string(), (w[4].to_string(), file, w[3].to_string()));
            }
        }
    }
    if ctx.cmd(&["systemctl", "is-active", "systemd-networkd.service"]).out.trim() != "active" {
        return None;
    }
    Some(map)
}

/// Fill in an interface systemd-networkd manages; netplan's generated files
/// (/run/systemd/network/10-netplan-ID.network) make netplan the owner.
fn nd_iface(ctx: &Ctx, nd: &BTreeMap<String, (String, String, String)>, i: &mut Iface, net: &Net, netplan: &[(String, String)]) -> bool {
    let Some((setup, file, oper)) = nd.get(&i.name) else { return false };
    if setup == "unmanaged" || setup.is_empty() || file.is_empty() {
        return false;
    }
    i.state = format!("{oper} ({setup})");
    // degraded: it has a link-local address only; enslaved: it is a bond or bridge member.
    i.active = oper == "routable" || oper == "degraded" || oper == "enslaved";
    if let Some(id) = file.strip_prefix("/run/systemd/network/10-netplan-").and_then(|f| f.strip_suffix(".network")) {
        i.owner = Owner::Netplan;
        i.via = "networkd".into();
        i.id = id.to_string();
        i.file = netplan_file_for(netplan, id).unwrap_or_default();
        if let Some((kind, node)) = net.netplan.as_ref().and_then(|y| netplan_node(y, id)) {
            i.kind = kind;
            i.cfg = Some(netplan_cfg(&node));
        } else {
            i.notes.push("netplan get doesn't show its settings (run as root)".into());
        }
        return true;
    }
    i.owner = Owner::Networkd;
    i.file = file.clone();
    let text = ctx.file(file).unwrap_or_default();
    i.cfg = Some(nd_cfg(&text));
    if !file.starts_with("/etc/") {
        i.notes.push(format!("{file} comes with the system: editing it makes a copy in /etc/systemd/network that replaces it for every interface it matches"));
    }
    let dropins: Vec<String> = ND_DIRS.iter().flat_map(|d| ctx.glob(&format!("{d}/{}.d/*.conf", file.rsplit('/').next().unwrap_or("")))).collect();
    if !dropins.is_empty() {
        i.notes.push(format!("drop-ins change it further: {}", dropins.join(", ")));
    }
    true
}

// --- netplan

/// The netplan files in effect, with their contents, in name order.
fn netplan_files(ctx: &Ctx) -> Vec<(String, String)> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    // later directories replace same-named files from earlier ones
    for d in NETPLAN_DIRS {
        for f in ctx.glob(&format!("{d}/*.yaml")) {
            by_name.insert(f.rsplit('/').next().unwrap_or("").to_string(), f);
        }
    }
    by_name.into_values().map(|p| (p.clone(), ctx.file(&p).unwrap_or_default())).collect()
}

/// The netplan file that defines `id` (the last one in netplan's order, since it wins).
fn netplan_file_for(files: &[(String, String)], id: &str) -> Option<String> {
    files
        .iter()
        .filter(|(_, t)| {
            t.lines().any(|l| {
                let s = strip_comment(l).trim().trim_end_matches(':').trim_matches('"').trim_matches('\'');
                strip_comment(l).trim_end().ends_with(':') && s == id && l.starts_with(' ')
            })
        })
        .map(|(p, _)| p.clone())
        .next_back()
}

/// The device sections of netplan's YAML.
const NETPLAN_SECTIONS: [&str; 11] = ["ethernets", "wifis", "vlans", "bridges", "bonds", "tunnels", "vrfs", "dummy-devices", "virtual-ethernets", "modems", "nm-devices"];

/// The section and the settings of a netplan id.
fn netplan_node(y: &Y, id: &str) -> Option<(String, Y)> {
    let net = y.get("network")?;
    NETPLAN_SECTIONS.iter().find_map(|s| net.get(s)?.get(id).map(|n| (s.to_string(), n.clone())))
}

/// A netplan node's routes other than the default ones; None when one isn't a plain
/// to/via/metric map (a table, on-link, a type, a source...).
fn netplan_routes(n: &Y) -> Option<Vec<Route>> {
    let mut out = Vec::new();
    for r in n.get("routes").map(Y::items).unwrap_or_default() {
        let Y::M(m) = &r else { return None };
        let to = r.get("to").and_then(Y::str).unwrap_or_default();
        if matches!(to.as_str(), "default" | "0.0.0.0/0" | "::/0") {
            continue;
        }
        if m.iter().any(|(k, _)| !matches!(k.as_str(), "to" | "via" | "metric")) {
            return None;
        }
        let via = r.get("via").and_then(Y::str)?;
        let metric = match r.get("metric").and_then(Y::str) {
            Some(m) => Some(m.parse().ok()?),
            None => None,
        };
        out.push(Route { to, via, metric });
    }
    Some(out)
}

/// A route as a netplan map.
fn netplan_route(r: &Route) -> Y {
    let mut m = vec![("to".to_string(), q(&r.to)), ("via".into(), q(&r.via))];
    if let Some(x) = r.metric {
        m.push(("metric".into(), Y::S(x.to_string(), false)));
    }
    Y::M(m)
}

/// The IPv4 settings of a netplan node. An address can be a map with options (- 10.0.0.1/24:
/// {lifetime: 0}); the gateway is gateway4 (deprecated) or a default route's via.
fn netplan_cfg(n: &Y) -> Cfg {
    let addrs: Vec<String> = n.get("addresses").map(|a| a.items().iter().filter_map(|x| x.key_or_str()).filter(|a| is_v4(a)).collect()).unwrap_or_default();
    let mut gateway = n.get("gateway4").and_then(Y::str).unwrap_or_default();
    for r in n.get("routes").map(Y::items).unwrap_or_default() {
        let to = r.get("to").and_then(Y::str).unwrap_or_default();
        if (to == "default" || to == "0.0.0.0/0") && let Some(via) = r.get("via").and_then(Y::str).filter(|v| is_v4(v)) {
            gateway = via;
        }
    }
    Cfg {
        dhcp: n.get("dhcp4").and_then(Y::str).is_some_and(|v| matches!(v.as_str(), "true" | "yes" | "on")),
        addrs,
        gateway,
        dns: n.get("nameservers").and_then(|x| x.get("addresses")).map(|a| a.items().iter().filter_map(Y::str).collect()).unwrap_or_default(),
        mtu: n.get("mtu").and_then(Y::str).unwrap_or_default(),
        routes: netplan_routes(n),
        ..Default::default()
    }
}

// --- ifupdown

/// One `iface` stanza of /etc/network/interfaces.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stanza {
    /// The file it is in.
    pub file: String,
    /// line index of the `iface` line
    pub start: usize,
    /// line index after its last option line
    pub end: usize,
    /// The interface name.
    pub name: String,
    /// inet or inet6.
    pub family: String,
    /// static, dhcp, manual, loopback...
    pub method: String,
    /// Its option lines, as (option, the rest of the line).
    pub opts: Vec<(String, String)>,
}

/// What ifupdown is configured with, and what is up.
#[derive(Clone, Debug, Default)]
pub struct Ifup {
    /// ifupdown2 (ifreload is installed) rather than ifupdown.
    pub two: bool,
    /// Every stanza, across the sourced files.
    pub stanzas: Vec<Stanza>,
    /// Interfaces brought up at boot: auto, allow-auto, allow-hotplug.
    pub auto: BTreeSet<String>,
    /// where a new stanza goes
    pub new_dir: Option<String>,
    /// ifupdown's record of what it brought up (`ifquery --state`); empty for ifupdown2.
    pub up: BTreeSet<String>,
}

/// Read /etc/network/interfaces and what it sources, when ifupdown is installed.
fn ifupdown_state(ctx: &Ctx) -> Option<Ifup> {
    if !(ctx.have("ifup") || ctx.have("ifquery")) || !ctx.exists("/etc/network/interfaces") {
        return None;
    }
    let mut u = Ifup { two: ctx.have("ifreload"), ..Default::default() };
    let mut seen = BTreeSet::new();
    parse_interfaces(ctx, "/etc/network/interfaces", &mut u, &mut seen, 0);
    let main = ctx.file("/etc/network/interfaces").unwrap_or_default();
    if main.lines().any(|l| {
        let l = l.trim();
        l == "source /etc/network/interfaces.d/*" || l == "source interfaces.d/*" || l == "source-directory /etc/network/interfaces.d" || l == "source-directory interfaces.d"
    }) {
        u.new_dir = Some("/etc/network/interfaces.d".into());
    }
    if !u.two {
        u.up = ctx.cmd(&["ifquery", "--state"]).out.lines().filter_map(|l| l.split('=').next()).map(str::to_string).collect();
    }
    Some(u)
}

/// The words that start a stanza in interfaces(5), besides iface and allow-*.
const IFUP_HEADS: [&str; 8] = ["auto", "mapping", "rename", "no-auto-down", "no-scripts", "source", "source-directory", "source-dir"];

/// interfaces(5): stanzas start with iface, mapping, auto, allow-*, source, source-directory
/// (and rename, no-auto-down, no-scripts); other lines after `iface` are its options.
fn parse_interfaces(ctx: &Ctx, path: &str, u: &mut Ifup, seen: &mut BTreeSet<String>, depth: u8) {
    if depth > 8 || !seen.insert(path.to_string()) {
        return;
    }
    let Some(text) = ctx.file(path) else { return };
    let lines: Vec<&str> = text.lines().collect();
    let mut cur: Option<Stanza> = None;
    let close = |cur: &mut Option<Stanza>, u: &mut Ifup| {
        if let Some(s) = cur.take() {
            u.stanzas.push(s);
        }
    };
    for (n, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut w = l.split_whitespace();
        let first = w.next().unwrap_or("");
        let rest: Vec<&str> = w.collect();
        match first {
            "iface" => {
                close(&mut cur, u);
                cur = Some(Stanza { file: path.into(), start: n, end: n + 1, name: rest.first().unwrap_or(&"").to_string(), family: rest.get(1).unwrap_or(&"").to_string(), method: rest.get(2).unwrap_or(&"").to_string(), opts: vec![] });
            }
            h if IFUP_HEADS.contains(&h) => {
                close(&mut cur, u);
                if first == "auto" {
                    u.auto.extend(rest.iter().map(|s| s.to_string()));
                }
                if first.starts_with("source") {
                    let target = rest.join(" ");
                    let target = if target.starts_with('/') { target } else { format!("/etc/network/{target}") };
                    if first == "source" {
                        for p in if target.contains(['*', '?']) { ctx.glob(&target) } else { vec![target] } {
                            parse_interfaces(ctx, &p, u, seen, depth + 1);
                        }
                    } else {
                        // source-directory reads only names of letters, digits, _ and - (as run-parts).
                        for f in ctx.list(&target).into_iter().filter(|f| f.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
                            parse_interfaces(ctx, &format!("{target}/{f}"), u, seen, depth + 1);
                        }
                    }
                }
            }
            f if f.starts_with("allow-") => {
                close(&mut cur, u);
                // allow-hotplug interfaces come up when the kernel finds them, which at boot is also "auto".
                if f == "allow-auto" || f == "allow-hotplug" {
                    u.auto.extend(rest.iter().map(|s| s.to_string()));
                }
            }
            key => {
                if let Some(s) = cur.as_mut() {
                    s.opts.push((key.to_string(), rest.join(" ")));
                    s.end = n + 1;
                }
            }
        }
    }
    close(&mut cur, u);
}

/// A dotted netmask as a prefix length (255.255.255.0 is 24); None unless the ones are
/// contiguous.
fn mask_prefix(m: &str) -> Option<u8> {
    let v = u32::from(m.parse::<Ipv4Addr>().ok()?);
    (v.leading_ones() + v.trailing_zeros() == 32).then_some(v.leading_ones() as u8)
}

/// The IPv4 settings of a stanza. An address can carry its prefix, or take it from netmask
/// (dotted or a number), or count as /32.
fn ifup_cfg(st: &Stanza) -> Cfg {
    let get = |k: &str| st.opts.iter().filter(|(o, _)| o == k).map(|(_, v)| v.clone()).collect::<Vec<_>>();
    let mask = get("netmask").first().and_then(|m| mask_prefix(m).or_else(|| m.parse().ok()));
    let addrs = get("address")
        .into_iter()
        .flat_map(|a| a.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .map(|a| if a.contains('/') { a } else { format!("{a}/{}", mask.unwrap_or(32)) })
        .filter(|a| is_v4(a))
        .collect();
    Cfg {
        dhcp: st.method == "dhcp",
        addrs,
        // ifupdown2 can hold IPv6 lines in the same stanza
        gateway: get("gateway").into_iter().find(|g| g.parse::<Ipv4Addr>().is_ok()).unwrap_or_default(),
        dns: get("dns-nameservers").iter().flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>()).collect(),
        mtu: get("mtu").first().cloned().unwrap_or_default(),
        ..Default::default()
    }
}

/// Fill in an interface that has a stanza.
fn ifup_iface(ctx: &Ctx, u: &Ifup, i: &mut Iface) -> bool {
    let mine: Vec<&Stanza> = u.stanzas.iter().filter(|s| s.name == i.name).collect();
    if mine.is_empty() {
        return false;
    }
    i.owner = if u.two { Owner::Ifupdown2 } else { Owner::Ifupdown };
    // ifupdown2 takes `iface NAME` without a family (or method) as inet static
    let v4 = mine.iter().find(|s| s.family == "inet" || (u.two && s.family.is_empty()));
    i.file = v4.unwrap_or(&mine[0]).file.clone();
    i.kind = v4.map(|s| s.method.clone()).unwrap_or_default();
    // For ifupdown2 the link state decides; the `ifquery --state` record is ifupdown's.
    i.active = if u.two { ctx.cmd(&["ip", "-br", "link", "show", "dev", &i.name]).out.contains(" UP ") } else { u.up.contains(&i.name) };
    i.state = format!("{}{}", if i.active { "up" } else { "down" }, if u.auto.contains(&i.name) { ", auto" } else { "" });
    match v4 {
        Some(s) if matches!(s.method.as_str(), "static" | "dhcp" | "manual") || (u.two && s.method.is_empty()) => i.cfg = Some(ifup_cfg(s)),
        Some(s) => i.notes.push(format!("its IPv4 method is {}", s.method)),
        None => i.cfg = Some(Cfg::default()),
    }
    if let Some(c) = i.cfg.as_mut() {
        c.routes = ifup_routes(&mine, &i.name);
        if c.routes.is_none() {
            i.notes.push("an up command adds a route the panel doesn't model (a table, a source...): change routes in the file (e)".into());
        }
    }
    if mine.iter().any(|s| s.opts.iter().any(|(k, _)| k == "inherits")) {
        i.block = "it inherits from another stanza: edit the file (e)".into();
    }
    true
}

/// An `up` command that adds a route: `ip [-4|-6] route add|replace|append DEST via GW [metric
/// N] [dev IFACE]`. Some(None) for one the panel doesn't model (a table, a source, net-tools'
/// `route add`...); None for any other command.
fn ifup_route_cmd(v: &str, dev: &str) -> Option<Option<Route>> {
    let w: Vec<&str> = v.split_whitespace().collect();
    if matches!(w.first().map(|x| base_name(x)), Some("route")) && w.get(1) == Some(&"add") {
        return Some(None);
    }
    if !matches!(w.first().map(|x| base_name(x)), Some("ip")) {
        return None;
    }
    let mut i = 1;
    if matches!(w.get(i), Some(&"-4") | Some(&"-6")) {
        i += 1;
    }
    if !matches!(w.get(i), Some(&"route") | Some(&"ro") | Some(&"r")) || !matches!(w.get(i + 1), Some(&"add") | Some(&"replace") | Some(&"append")) {
        return None;
    }
    Some(route_words(&w[i + 2..], dev).filter(|r| r.to.contains('/') && !matches!(r.to.as_str(), "0.0.0.0/0" | "::/0")))
}

/// A `down` command that deletes a route (ip [-4|-6] route del|delete ...): the pair of an `up`
/// one, removed with it.
fn ifup_route_del(v: &str) -> bool {
    let w: Vec<&str> = v.split_whitespace().collect();
    let i = if matches!(w.get(1), Some(&"-4") | Some(&"-6")) { 2 } else { 1 };
    matches!(w.first().map(|x| base_name(x)), Some("ip")) && matches!(w.get(i), Some(&"route") | Some(&"ro") | Some(&"r")) && matches!(w.get(i + 1), Some(&"del") | Some(&"delete"))
}

/// The last component of a path.
fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// The routes an interface's stanzas add with `up` (or `post-up`) commands; None when one isn't
/// a route the panel models.
fn ifup_routes(stanzas: &[&Stanza], dev: &str) -> Option<Vec<Route>> {
    let mut out = Vec::new();
    for st in stanzas {
        for (k, v) in &st.opts {
            if matches!(k.as_str(), "up" | "post-up") && let Some(r) = ifup_route_cmd(v, dev) {
                out.push(r?);
            }
        }
    }
    Some(out)
}

/// The file's text with the interface's route commands replaced by `routes`: `up ip route
/// replace ...` lines (replace, so that an ifup over a route already there doesn't fail) at the
/// end of the inet stanza, IPv6 ones in the first inet6 stanza when there is one (its address
/// is up by then); the `up` route commands there before, and the `down` deletions paired with
/// them, go.
pub fn ifup_set_routes(text: &str, name: &str, routes: &[Route], two: bool) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    // the interface's stanzas: (iface line, the line after its last option, family)
    let mut st: Vec<(usize, usize, String)> = Vec::new();
    let mut cur: Option<(usize, usize, String, String)> = None;
    for (n, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut w = l.split_whitespace();
        let first = w.next().unwrap_or("");
        if first == "iface" || IFUP_HEADS.contains(&first) || first.starts_with("allow-") {
            if let Some((a, b, nm, f)) = cur.take()
                && nm == name
            {
                st.push((a, b, f));
            }
            if first == "iface" {
                let nm = w.next().unwrap_or("").to_string();
                cur = Some((n, n + 1, nm, w.next().unwrap_or("").to_string()));
            }
        } else if let Some(c) = cur.as_mut() {
            c.1 = n + 1;
        }
    }
    if let Some((a, b, nm, f)) = cur.take()
        && nm == name
    {
        st.push((a, b, f));
    }
    let inet = st.iter().find(|s| s.2 == "inet" || (two && s.2.is_empty())).ok_or_else(|| format!("{name} has no inet stanza for the routes to go in"))?;
    let inet6 = st.iter().find(|s| s.2 == "inet6").unwrap_or(inet);
    let ind = |s: &(usize, usize, String)| lines[s.0 + 1..s.1].iter().find(|l| !l.trim().is_empty() && !l.trim().starts_with('#')).map(|l| l[..l.len() - l.trim_start().len()].to_string()).unwrap_or_else(|| "    ".into());
    let line = |r: &Route, ind: &str| format!("{ind}up {}", r.ip("replace").join(" "));
    let add4: Vec<String> = routes.iter().filter(|r| !r.v6()).map(|r| line(r, &ind(inet))).collect();
    let add6: Vec<String> = routes.iter().filter(|r| r.v6()).map(|r| line(r, &ind(inet6))).collect();
    let mut out: Vec<String> = Vec::new();
    for (n, l) in lines.iter().enumerate() {
        let inside = st.iter().any(|s| n > s.0 && n < s.1);
        let mut w = l.split_whitespace();
        let (k, v) = (w.next().unwrap_or(""), w.collect::<Vec<_>>().join(" "));
        let ours = inside && ((matches!(k, "up" | "post-up") && matches!(ifup_route_cmd(&v, name), Some(Some(_)))) || (matches!(k, "down" | "pre-down" | "post-down") && ifup_route_del(&v)));
        if !ours {
            out.push(l.to_string());
        }
        if n + 1 == inet.1 {
            out.extend(add4.iter().cloned());
        }
        if n + 1 == inet6.1 {
            out.extend(add6.iter().cloned());
        }
    }
    Ok(out.join("\n") + "\n")
}

// ------------------------------------------------------------------------------- netplan YAML

/// The YAML subset netplan prints and accepts in `netplan set`: block mappings and sequences,
/// flow lists and maps, plain and quoted scalars.
#[derive(Clone, Debug, PartialEq)]
pub enum Y {
    /// a scalar and whether it was quoted
    S(String, bool),
    /// A sequence.
    L(Vec<Y>),
    /// A mapping, keys in file order.
    M(Vec<(String, Y)>),
    /// null, ~, or a key with no value.
    Null,
}

impl Y {
    /// The value of a key in a mapping.
    pub fn get(&self, k: &str) -> Option<&Y> {
        match self {
            Y::M(m) => m.iter().find(|(x, _)| x == k).map(|(_, v)| v),
            _ => None,
        }
    }
    /// The text of a scalar.
    pub fn str(&self) -> Option<String> {
        match self {
            Y::S(s, _) => Some(s.clone()),
            _ => None,
        }
    }
    /// The items of a sequence (none for anything else).
    pub fn items(&self) -> Vec<Y> {
        match self {
            Y::L(v) => v.clone(),
            _ => vec![],
        }
    }
    /// An address entry is a string, or a one-key map (the address with its options).
    fn key_or_str(&self) -> Option<String> {
        match self {
            Y::S(s, _) => Some(s.clone()),
            Y::M(m) if m.len() == 1 => Some(m[0].0.clone()),
            _ => None,
        }
    }
    /// Flow syntax for `netplan set`.
    pub fn flow(&self) -> String {
        match self {
            Y::S(s, q) => {
                // Quoted when it was quoted, is empty, or holds anything YAML could read as syntax.
                if *q || s.is_empty() || s.contains([':', '{', '}', '[', ']', ',', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`', ' ']) {
                    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
                } else {
                    s.clone()
                }
            }
            Y::L(v) => format!("[{}]", v.iter().map(Y::flow).collect::<Vec<_>>().join(", ")),
            // A key with / : or a space in it (an address used as a key) is quoted.
            Y::M(m) => format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", Y::S(k.clone(), k.contains(['/', ':', ' '])).flow(), v.flow())).collect::<Vec<_>>().join(", ")),
            Y::Null => "null".into(),
        }
    }
}

/// A quoted scalar.
fn q(s: &str) -> Y {
    Y::S(s.to_string(), true)
}

/// The line without its # comment: a # starts one only outside quotes, at the start of the
/// line or after whitespace (YAML 1.2).
fn strip_comment(l: &str) -> &str {
    let (mut sq_, mut dq) = (false, false);
    for (i, c) in l.char_indices() {
        match c {
            '\'' if !dq => sq_ = !sq_,
            '"' if !sq_ => dq = !dq,
            '#' if !sq_ && !dq && (i == 0 || l[..i].ends_with([' ', '\t'])) => return &l[..i],
            _ => {}
        }
    }
    l
}

/// Parse netplan's YAML into a Y tree. Lines become (indentation, text), without comments,
/// blank lines and document markers; nested blocks are then read by indentation.
pub fn yaml(text: &str) -> Y {
    let mut lines: Vec<(usize, String)> = text
        .lines()
        .filter_map(|l| {
            let t = strip_comment(l).trim_end();
            let body = t.trim_start();
            (!body.is_empty() && body != "---").then(|| (t.len() - body.len(), body.to_string()))
        })
        .collect();
    let mut i = 0;
    block(&mut lines, &mut i, 0)
}

/// A sequence item line.
fn is_dash(s: &str) -> bool {
    s == "-" || s.starts_with("- ")
}

/// Whatever starts at line `i`, indented at least `min`: a sequence or a mapping.
fn block(lines: &mut Vec<(usize, String)>, i: &mut usize, min: usize) -> Y {
    let Some((ind, l)) = lines.get(*i).cloned() else { return Y::Null };
    if ind < min {
        return Y::Null;
    }
    if is_dash(&l) { seq(lines, i, ind) } else { map(lines, i, ind) }
}

/// The items of a sequence at indentation `ind`: each a nested block, a mapping (its first key
/// on the dash line), or a scalar.
fn seq(lines: &mut Vec<(usize, String)>, i: &mut usize, ind: usize) -> Y {
    let mut items = vec![];
    while let Some((n, l)) = lines.get(*i).cloned() {
        if n != ind || !is_dash(&l) {
            break;
        }
        let rest = l[1..].trim_start().to_string();
        if rest.is_empty() {
            *i += 1;
            items.push(block(lines, i, ind + 1));
        } else if key_value(&rest).is_some() && !rest.starts_with(['[', '{', '"', '\'']) || rest.starts_with('"') && key_value(&rest).is_some_and(|(_, v)| v.is_empty()) {
            // a map item: its first key is on the dash line, the others line up with it
            let col = ind + (l.len() - rest.len());
            lines[*i] = (col, rest);
            items.push(map(lines, i, col));
        } else {
            *i += 1;
            items.push(scalar(&rest));
        }
    }
    Y::L(items)
}

/// The keys of a mapping at indentation `ind`. A key without a value takes the deeper block
/// after it, or a sequence at the same indentation (which YAML allows), else null.
fn map(lines: &mut Vec<(usize, String)>, i: &mut usize, ind: usize) -> Y {
    let mut m = vec![];
    while let Some((n, l)) = lines.get(*i).cloned() {
        if n != ind || is_dash(&l) {
            break;
        }
        let Some((k, v)) = key_value(&l) else { break };
        *i += 1;
        if v.is_empty() {
            match lines.get(*i).cloned() {
                Some((n2, l2)) if n2 > ind || (n2 == ind && is_dash(&l2)) => {
                    let y = if is_dash(&l2) { seq(lines, i, n2) } else { map(lines, i, n2) };
                    m.push((k, y));
                }
                _ => m.push((k, Y::Null)),
            }
        } else {
            m.push((k, scalar(&v)));
        }
    }
    Y::M(m)
}

/// `key: value` (or `key:`), with the key possibly quoted.
fn key_value(l: &str) -> Option<(String, String)> {
    let (k, rest) = if let Some(body) = l.strip_prefix('"') {
        let end = body.find('"')?;
        (body[..end].to_string(), &body[end + 1..])
    } else if let Some(body) = l.strip_prefix('\'') {
        let end = body.find('\'')?;
        (body[..end].to_string(), &body[end + 1..])
    } else {
        let pos = l.find(": ").or_else(|| l.ends_with(':').then(|| l.len() - 1))?;
        if l[..pos].contains(['[', '{']) {
            return None;
        }
        (l[..pos].to_string(), &l[pos..])
    };
    let v = rest.strip_prefix(':')?;
    if !(v.is_empty() || v.starts_with(' ')) {
        return None;
    }
    Some((k.trim().to_string(), v.trim().to_string()))
}

/// A value on one line: a flow list, a flow map, a quoted or plain scalar, or null.
fn scalar(v: &str) -> Y {
    let v = v.trim();
    if v.starts_with('[') && v.ends_with(']') {
        return Y::L(split_flow(&v[1..v.len() - 1]).iter().map(|x| scalar(x)).collect());
    }
    if v.starts_with('{') && v.ends_with('}') {
        return Y::M(split_flow(&v[1..v.len() - 1]).iter().filter_map(|x| key_value(x).or_else(|| x.split_once(':').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())))).map(|(k, x)| (k, scalar(&x))).collect());
    }
    if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) {
        return Y::S(v[1..v.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\"), true);
    }
    if v == "null" || v == "~" {
        return Y::Null;
    }
    Y::S(v.to_string(), false)
}

/// Split the inside of a flow list or map at the commas that aren't nested or quoted.
fn split_flow(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut quote) = (vec![], String::new(), 0i32, None::<char>);
    for c in s.chars() {
        match c {
            '"' | '\'' if quote.is_none() => quote = Some(c),
            c2 if quote == Some(c2) => quote = None,
            '[' | '{' if quote.is_none() => depth += 1,
            ']' | '}' if quote.is_none() => depth -= 1,
            ',' if quote.is_none() && depth == 0 => {
                out.push(std::mem::take(&mut cur).trim().to_string());
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

// ------------------------------------------------------------------------------- networkd files

/// A Key=Value line of a .network file; None for comments (# or ;) and anything else.
fn nd_key(l: &str) -> Option<(String, String)> {
    let t = l.trim();
    if t.starts_with(['#', ';']) {
        return None;
    }
    let (k, v) = t.split_once('=')?;
    Some((k.trim().to_string(), v.trim().to_string()))
}

/// A `[Route]` section of a .network file: its header's line, the line after its last, its keys.
struct NdRoute {
    start: usize,
    end: usize,
    keys: Vec<(String, String)>,
}

/// What a `[Route]` section is, to the panel.
enum NdRouteKind {
    /// The IPv4 default route through a gateway (only Gateway=, and Destination= 0.0.0.0/0 or
    /// none): the same as Gateway= in [Network].
    Default4(String),
    /// The IPv6 default route through a gateway.
    Default6,
    /// A static route: Destination=, Gateway= and Metric= only.
    Static(Route),
    /// Anything else (a table, on-link, a scope, a type, a gateway from DHCP...): left alone. The
    /// flag: it is a default route.
    Other(bool),
}

/// The `[Route]` sections of a .network file.
fn nd_routes(lines: &[&str]) -> Vec<NdRoute> {
    let mut out: Vec<NdRoute> = Vec::new();
    let mut cur: Option<NdRoute> = None;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.starts_with('[') && t.ends_with(']') {
            out.extend(cur.take());
            if t == "[Route]" {
                cur = Some(NdRoute { start: i, end: i + 1, keys: vec![] });
            }
            continue;
        }
        if let Some(c) = cur.as_mut() {
            c.end = i + 1;
            if let Some(kv) = nd_key(l) {
                c.keys.push(kv);
            }
        }
    }
    out.extend(cur);
    out
}

/// What a `[Route]` section is.
fn nd_route_kind(r: &NdRoute) -> NdRouteKind {
    let get = |k: &str| r.keys.iter().rfind(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
    let (dest, gw, metric) = (get("Destination"), get("Gateway"), get("Metric"));
    let default = matches!(dest.as_str(), "" | "0.0.0.0/0" | "::/0");
    let plain = r.keys.iter().all(|(k, _)| matches!(k.as_str(), "Destination" | "Gateway" | "Metric"));
    let Ok(via) = gw.parse::<IpAddr>() else { return NdRouteKind::Other(default) };
    match (default, plain) {
        (true, true) if metric.is_empty() && via.is_ipv4() && dest != "::/0" => NdRouteKind::Default4(gw),
        (true, true) if metric.is_empty() && via.is_ipv6() && dest != "0.0.0.0/0" => NdRouteKind::Default6,
        (false, true) => match (metric.is_empty(), metric.parse::<u32>()) {
            (true, _) => route_words(&[dest.as_str(), "via", gw.as_str()], "").map_or(NdRouteKind::Other(false), NdRouteKind::Static),
            (false, Ok(m)) => route_words(&[dest.as_str(), "via", gw.as_str(), "metric", &m.to_string()], "").map_or(NdRouteKind::Other(false), NdRouteKind::Static),
            (false, Err(_)) => NdRouteKind::Other(false),
        },
        _ => NdRouteKind::Other(default),
    }
}

/// Section of each line ("" before the first header).
fn nd_sections(lines: &[&str]) -> Vec<String> {
    let mut cur = String::new();
    lines
        .iter()
        .map(|l| {
            let t = l.trim();
            if t.starts_with('[') && t.ends_with(']') {
                cur = t[1..t.len() - 1].to_string();
            }
            cur.clone()
        })
        .collect()
}

/// Whether a DHCP= value includes IPv4 (yes, ipv4, both, or another spelling of true).
fn dhcp_v4(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1" | "both" | "ipv4")
}

/// Whether a DHCP= value includes IPv6.
fn dhcp_v6(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "on" | "1" | "both" | "ipv6")
}

/// The IPv4 settings of a .network file: DHCP=, Address= (in `[Network]` or `[Address]`), the
/// first IPv4 Gateway= (in `[Network]`, or a default `[Route]`), DNS=, MTUBytes= in `[Link]`,
/// and the static routes (`[Route]` sections with a Destination=).
pub fn nd_cfg(text: &str) -> Cfg {
    let lines: Vec<&str> = text.lines().collect();
    let secs = nd_sections(&lines);
    let mut c = Cfg::default();
    for (l, s) in lines.iter().zip(&secs) {
        let Some((k, v)) = nd_key(l) else { continue };
        match (s.as_str(), k.as_str()) {
            ("Network", "DHCP") => c.dhcp = dhcp_v4(&v),
            ("Network" | "Address", "Address") if is_v4(&v) => c.addrs.push(v),
            ("Network", "Gateway") if is_v4(&v) && c.gateway.is_empty() => c.gateway = v,
            ("Network", "DNS") => c.dns.extend(v.split_whitespace().map(str::to_string)),
            ("Link", "MTUBytes") => c.mtu = v,
            _ => {}
        }
    }
    let mut routes = Some(Vec::new());
    for r in nd_routes(&lines) {
        match nd_route_kind(&r) {
            NdRouteKind::Default4(gw) if c.gateway.is_empty() => c.gateway = gw,
            NdRouteKind::Static(x) => routes.iter_mut().for_each(|v| v.push(x.clone())),
            NdRouteKind::Other(true) => {
                // shown as the gateway (as before), though the rewrite won't touch it
                if let Some((_, gw)) = r.keys.iter().find(|(k, v)| k == "Gateway" && is_v4(v))
                    && c.gateway.is_empty()
                {
                    c.gateway = gw.clone();
                }
            }
            NdRouteKind::Other(false) => routes = None,
            _ => {}
        }
    }
    c.routes = routes;
    c
}

/// The .network file with `new` IPv4 settings: DHCP=, IPv4 Address= and Gateway= and all DNS=
/// lines of `[Network]` are replaced, MTUBytes= in `[Link]` too; everything else stays.
///
/// IPv6, when `new.v6` asks (systemd.network(5) has no switch that turns IPv6 off):
/// - auto: IPv6AcceptRA=yes (SLAAC, and DHCPv6 when the router advertises it); the DHCPv6
///   half of DHCP= stays as it was.
/// - static: the IPv6 Address= lines and Gateway=, IPv6AcceptRA=no, no DHCPv6.
/// - off: LinkLocalAddressing=no (ipv4 where IPv4 link-local was on) and IPv6AcceptRA=no, so the
///   link gets no IPv6 address; the kernel's disable_ipv6 isn't set.
///
/// The IPv6 link-local address comes back for auto and static where the file had turned it off.
///
/// `[Route]` sections: a plain IPv4 default route becomes Gateway= in [Network] (an IPv6 one too
/// when IPv6 changes); plain static routes are replaced by `new.routes` when it is set, and
/// stay otherwise. Sections with more settings (a table, on-link...) stay as they are, and stop
/// the rewrite where it would have to change them.
pub fn nd_rewrite(text: &str, new: &Cfg) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let secs = nd_sections(&lines);
    // Separate [Address] sections hold settings this rewrite doesn't model, so editing the file
    // by hand is the safe way.
    if secs.iter().any(|s| s == "Address") {
        return Err("the file has [Address] sections: edit it (e) instead".into());
    }
    let mut gone = vec![false; lines.len()];
    for r in nd_routes(&lines) {
        let drop = match nd_route_kind(&r) {
            NdRouteKind::Default4(_) => true,
            NdRouteKind::Default6 => !new.v6.is_empty(),
            NdRouteKind::Static(_) => new.routes.is_some(),
            NdRouteKind::Other(true) => return Err("the file has a default [Route] with settings the panel doesn't model: edit it (e) instead".into()),
            NdRouteKind::Other(false) if new.routes.is_some() => return Err("the file has [Route] sections with settings the panel doesn't model (a table, on-link...): edit it (e) instead".into()),
            NdRouteKind::Other(false) => false,
        };
        if drop {
            gone[r.start..r.end].iter_mut().for_each(|g| *g = true);
        }
    }
    let net_key = |key: &str| lines.iter().zip(&secs).filter(|(_, s)| *s == "Network").filter_map(|(l, _)| nd_key(l)).find(|(k, _)| k == key).map(|(_, v)| v);
    let old_dhcp = net_key("DHCP").unwrap_or_default();
    let set6 = !new.v6.is_empty();
    let v6 = dhcp_v6(&old_dhcp) && matches!(new.v6.as_str(), "" | "auto");
    // DHCPv6 stays as it was: an old DHCP=yes or ipv6 keeps the IPv6 half.
    let dhcp = match (new.dhcp, v6) {
        (true, true) => Some("yes"),
        (true, false) => Some("ipv4"),
        (false, true) => Some("ipv6"),
        (false, false) => None,
    };
    let mut add_net: Vec<String> = Vec::new();
    if let Some(d) = dhcp {
        add_net.push(format!("DHCP={d}"));
    }
    add_net.extend(new.addrs.iter().map(|a| format!("Address={a}")));
    if !new.gateway.is_empty() {
        add_net.push(format!("Gateway={}", new.gateway));
    }
    if set6 {
        // IPv4 link-local stays as the file had it (default: off, except for some ports)
        let ll = net_key("LinkLocalAddressing").map(|v| v.to_ascii_lowercase());
        let ll4 = ll.as_deref().is_some_and(|v| matches!(v, "yes" | "true" | "on" | "1" | "ipv4" | "fallback" | "ipv4-fallback"));
        let ll6_off = ll.as_deref().is_some_and(|v| matches!(v, "no" | "false" | "off" | "0" | "ipv4" | "fallback" | "ipv4-fallback"));
        if new.v6 == "static" {
            add_net.extend(new.addrs6.iter().map(|a| format!("Address={a}")));
            if !new.gateway6.is_empty() {
                add_net.push(format!("Gateway={}", new.gateway6));
            }
        }
        match new.v6.as_str() {
            "off" => add_net.push(format!("LinkLocalAddressing={}", if ll4 { "ipv4" } else { "no" })),
            _ if ll6_off => add_net.push(format!("LinkLocalAddressing={}", if ll4 { "yes" } else { "ipv6" })),
            _ => {}
        }
        add_net.push(format!("IPv6AcceptRA={}", if new.v6 == "auto" { "yes" } else { "no" }));
    }
    if !new.dns.is_empty() {
        add_net.push(format!("DNS={}", new.dns.join(" ")));
    }
    let add_link: Vec<String> = if new.mtu.is_empty() { vec![] } else { vec![format!("MTUBytes={}", new.mtu)] };
    // a LinkLocalAddressing= that already gives IPv6 its link-local address stays where it is
    let keep_ll = set6 && !add_net.iter().any(|l| l.starts_with("LinkLocalAddressing="));
    let drop = |s: &str, k: &str, v: &str| match (s, k) {
        ("Network", "DHCP") | ("Network", "DNS") => true,
        ("Network", "Address") | ("Network", "Gateway") => is_v4(v) || set6,
        ("Network", "IPv6AcceptRA") => set6,
        ("Network", "LinkLocalAddressing") => set6 && !keep_ll,
        ("Link", "MTUBytes") => true,
        _ => false,
    };
    let mut out: Vec<String> = Vec::new();
    let mut placed = (false, false);
    let n = lines.len();
    for idx in 0..n {
        let (l, s) = (lines[idx], &secs[idx]);
        if gone[idx] {
            continue;
        }
        if let Some((k, v)) = nd_key(l)
            && drop(s, &k, &v)
        {
            // keep the position: new lines go where the section ends
        } else {
            out.push(l.to_string());
        }
        // New lines go at the end of their section; a missing section is added at the end of the
        // file.
        let last_of_section = idx + 1 == n || secs[idx + 1] != *s;
        if last_of_section && s == "Network" && !placed.0 {
            trim_blank(&mut out);
            out.extend(add_net.iter().cloned());
            out.push(String::new());
            placed.0 = true;
        }
        if last_of_section && s == "Link" && !placed.1 {
            trim_blank(&mut out);
            out.extend(add_link.iter().cloned());
            out.push(String::new());
            placed.1 = true;
        }
    }
    trim_blank(&mut out);
    if !placed.0 && !add_net.is_empty() {
        out.push(String::new());
        out.push("[Network]".into());
        out.extend(add_net);
    }
    if !placed.1 && !add_link.is_empty() {
        out.push(String::new());
        out.push("[Link]".into());
        out.extend(add_link);
    }
    for r in new.routes.iter().flatten() {
        out.push(String::new());
        out.push("[Route]".into());
        out.push(format!("Destination={}", r.to));
        out.push(format!("Gateway={}", r.via));
        if let Some(m) = r.metric {
            out.push(format!("Metric={m}"));
        }
    }
    Ok(out.join("\n") + "\n")
}

/// Drop blank lines at the end.
fn trim_blank(v: &mut Vec<String>) {
    while v.last().is_some_and(|l| l.trim().is_empty()) {
        v.pop();
    }
}

// ------------------------------------------------------------------------------- ifupdown files

/// The hook that turns IPv6 off on an ifupdown interface: interfaces(5) has no option for it
/// (ifupdown2's disable-ipv6 came with 3.3.0). It runs through sh with $IFACE set, before the
/// interface comes up; a kernel without IPv6 has no such file, and that is no failure.
pub const IFUP_V6_OFF: &str = "pre-up test ! -e /proc/sys/net/ipv6/conf/$IFACE/disable_ipv6 || echo 1 > /proc/sys/net/ipv6/conf/$IFACE/disable_ipv6";

/// The shell line that turns IPv6 back on (what IFUP_V6_OFF turned off): ifupdown never does it
/// itself, ifupdown2 only for some ports.
fn ifup_v6_on(name: &str) -> String {
    let p = format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", sq(name));
    format!("{{ test ! -e {p} || echo 0 > {p}; }}")
}

/// The option lines for `new`, with the stanza's indentation. ifupdown, unlike ifupdown2, takes
/// one address per stanza.
fn ifup_opts(new: &Cfg, two: bool, ind: &str) -> Result<Vec<String>, String> {
    let mut v = Vec::new();
    if new.v6 == "off" {
        v.push(format!("{ind}{IFUP_V6_OFF}"));
    }
    if !new.dhcp {
        if !two && new.addrs.len() > 1 {
            return Err("ifupdown takes one address per stanza: edit the file (e) to add more".into());
        }
        v.extend(new.addrs.iter().map(|a| format!("{ind}address {a}")));
        if !new.gateway.is_empty() {
            v.push(format!("{ind}gateway {}", new.gateway));
        }
    }
    if !new.dns.is_empty() {
        v.push(format!("{ind}dns-nameservers {}", new.dns.join(" ")));
    }
    if !new.mtu.is_empty() {
        v.push(format!("{ind}mtu {}", new.mtu));
    }
    Ok(v)
}

/// The file with the interface's `inet` stanza set to `new` (added after its other stanzas if
/// it has none); other options and stanzas stay. ifupdown2 can hold IPv6 address and gateway
/// lines in that stanza: they stay unless IPv6 changes. IPv6 changes go through ifup_v6.
pub fn ifup_rewrite(text: &str, stanzas: &[Stanza], name: &str, new: &Cfg, two: bool) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    let method = if new.dhcp { "dhcp" } else { "static" };
    let set6 = !new.v6.is_empty();
    let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    // ifupdown2 takes `iface NAME` without a family as inet
    if let Some(st) = stanzas.iter().find(|s| s.name == name && (s.family == "inet" || (two && s.family.is_empty()))) {
        let opt_lines = (st.start + 1)..st.end;
        let ind = lines[opt_lines.clone()].iter().find(|l| !l.trim().is_empty() && !l.trim().starts_with('#')).map(|l| l[..l.len() - l.trim_start().len()].to_string()).unwrap_or_else(|| "    ".into());
        // The options this replaces; the rest (bridge-ports, up commands, comments...) stay.
        let gone = ["netmask", "dns-nameservers", "mtu", "broadcast", "network", "pointopoint"];
        let kept: Vec<String> = lines[opt_lines]
            .iter()
            .filter(|l| {
                let mut w = l.split_whitespace();
                let k = w.next().unwrap_or("");
                let v6 = w.next().is_some_and(|v| v.contains(':'));
                let ours = match k {
                    "address" | "gateway" => !v6 || set6,
                    _ => gone.contains(&k),
                };
                !ours && !(set6 && l.trim() == IFUP_V6_OFF)
            })
            .map(|s| s.to_string())
            .collect();
        let head = lines[st.start];
        let lead = &head[..head.len() - head.trim_start().len()];
        let mut stanza = vec![format!("{lead}iface {name} inet {method}")];
        stanza.extend(kept);
        trim_blank(&mut stanza);
        stanza.extend(ifup_opts(new, two, &ind)?);
        out.splice(st.start..st.end, stanza);
    } else {
        // No inet stanza yet: a new one goes after the interface's other stanzas, or at the end.
        let at = stanzas.iter().filter(|s| s.name == name).map(|s| s.end).max().unwrap_or(lines.len());
        let mut stanza = vec![String::new(), format!("iface {name} inet {method}")];
        stanza.extend(ifup_opts(new, two, "    ")?);
        out.splice(at..at, stanza);
    }
    let out = out.join("\n") + "\n";
    if set6 { ifup_v6(&out, name, new, two) } else { Ok(out) }
}

/// The interface's `inet6` stanzas in a file rewritten for `new.v6`:
/// - ifupdown: auto is `inet6 auto` (router advertisements); static is `inet6 static` with one
///   address, the gateway and accept_ra 0, and one more `inet6 static` stanza for each other
///   address (interfaces(5)); off has none, and the inet stanza's IFUP_V6_OFF hook.
/// - ifupdown2, which has no `inet6 auto`: auto leaves IPv6 to the kernel (SLAAC) and keeps an
///   `inet6 dhcp` stanza; static is one `inet6 static` stanza with every address; off as above.
///
/// The first inet6 stanza's other options and comments stay for auto and static.
fn ifup_v6(text: &str, name: &str, new: &Cfg, two: bool) -> Result<String, String> {
    let lines: Vec<&str> = text.lines().collect();
    // (start, end, family, method) of each of the interface's stanzas; end is after its last
    // option line, as parse_interfaces counts it
    let mut st: Vec<(usize, usize, String, String)> = Vec::new();
    let mut cur: Option<(usize, usize, String, String, bool)> = None;
    for (n, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let w: Vec<&str> = l.split_whitespace().collect();
        let head = w[0];
        if head == "iface" || IFUP_HEADS.contains(&head) || head.starts_with("allow-") {
            if let Some((s, e, f, m, true)) = cur.take() {
                st.push((s, e, f, m));
            }
            if head == "iface" {
                let mine = w.get(1) == Some(&name);
                cur = Some((n, n + 1, w.get(2).unwrap_or(&"").to_string(), w.get(3).unwrap_or(&"").to_string(), mine));
            }
        } else if let Some(c) = cur.as_mut() {
            c.1 = n + 1;
        }
    }
    if let Some((s, e, f, m, true)) = cur.take() {
        st.push((s, e, f, m));
    }
    let inet_end = st.iter().filter(|(_, _, f, _)| f == "inet" || (two && f.is_empty())).map(|s| s.1).max().unwrap_or(lines.len());
    let gone6 = ["address", "netmask", "gateway", "accept_ra", "autoconf", "dhcp", "request_prefix"];
    let mut drop = vec![false; lines.len()];
    let mut kept: Option<Vec<String>> = None;
    for (s, e, _, m) in st.iter().filter(|x| x.2 == "inet6") {
        if two && new.v6 == "auto" && m == "dhcp" {
            continue;
        }
        if kept.is_none() {
            kept = Some(lines[s + 1..*e].iter().filter(|l| !gone6.contains(&l.split_whitespace().next().unwrap_or(""))).map(|l| l.to_string()).collect());
        }
        drop[*s..*e].iter_mut().for_each(|d| *d = true);
    }
    let kept = kept.unwrap_or_default();
    let ind = kept.iter().find(|l| !l.trim().is_empty()).map(|l| l[..l.len() - l.trim_start().len()].to_string()).unwrap_or_else(|| "    ".into());
    let mut add: Vec<String> = Vec::new();
    let head = |method: &str, add: &mut Vec<String>| {
        add.push(String::new());
        add.push(format!("iface {name} inet6 {method}"));
    };
    match (new.v6.as_str(), two) {
        ("auto", false) => {
            head("auto", &mut add);
            add.extend(kept);
        }
        ("static", false) => {
            for (n, a) in new.addrs6.iter().enumerate() {
                head("static", &mut add);
                if n == 0 {
                    add.extend(kept.iter().cloned());
                }
                add.push(format!("{ind}address {a}"));
                if n == 0 {
                    if !new.gateway6.is_empty() {
                        add.push(format!("{ind}gateway {}", new.gateway6));
                    }
                    // as NetworkManager's manual method: no routes or addresses from router advertisements
                    add.push(format!("{ind}accept_ra 0"));
                }
            }
        }
        ("static", true) => {
            head("static", &mut add);
            add.extend(kept);
            add.extend(new.addrs6.iter().map(|a| format!("{ind}address {a}")));
            if !new.gateway6.is_empty() {
                add.push(format!("{ind}gateway {}", new.gateway6));
            }
        }
        _ => {}
    }
    let mut out: Vec<String> = Vec::new();
    for (n, l) in lines.iter().enumerate() {
        if !drop[n] {
            out.push(l.to_string());
        }
        if n + 1 == inet_end {
            out.append(&mut add);
        }
    }
    out.append(&mut add);
    let mut text = out.join("\n");
    while text.contains("\n\n\n") {
        text = text.replace("\n\n\n", "\n\n");
    }
    Ok(text.trim_matches('\n').to_string() + "\n")
}

/// The file without the interface's stanzas and auto/allow-* mentions.
pub fn ifup_remove(text: &str, stanzas: &[Stanza], name: &str) -> String {
    ifup_remove_names(text, stanzas, &[name])
}

/// The same for several interfaces at once (line numbers count in the text as it is).
fn ifup_remove_names(text: &str, stanzas: &[Stanza], names: &[&str]) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut skip = vec![false; lines.len()];
    for s in stanzas.iter().filter(|s| names.contains(&s.name.as_str())) {
        for k in skip.iter_mut().take(s.end).skip(s.start) {
            *k = true;
        }
    }
    let mut out: Vec<String> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if skip[i] {
            continue;
        }
        let mut w = l.split_whitespace();
        let first = w.next().unwrap_or("");
        // auto and allow-* lines lose the name, and go when nothing is left on them.
        if first == "auto" || first.starts_with("allow-") {
            let rest: Vec<&str> = w.filter(|x| !names.contains(x)).collect();
            if rest.is_empty() {
                continue;
            }
            out.push(format!("{first} {}", rest.join(" ")));
            continue;
        }
        out.push(l.to_string());
    }
    let mut text = out.join("\n");
    while text.contains("\n\n\n") {
        text = text.replace("\n\n\n", "\n\n");
    }
    text.trim_end().to_string() + "\n"
}

/// Whether a file has anything but comments and blank lines.
fn has_content(text: &str) -> bool {
    text.lines().any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
}

// ------------------------------------------------------------------------------- plans

/// A plan for an interface; its source names the interface (net:NAME).
fn base(title: String, i: &Iface) -> Plan {
    Plan::new(title, format!("net:{}", i.name))
}

/// Refuse when the interface can't be changed from here (Iface::block, Net::pending).
fn check_block(net: &Net, i: &Iface) -> Result<(), String> {
    if !i.block.is_empty() {
        return Err(format!("{}: {}", i.name, i.block));
    }
    if matches!(i.owner, Owner::Ifupdown | Owner::Ifupdown2) && !net.pending.is_empty() {
        return Err(net.pending.clone());
    }
    Ok(())
}

/// systemd-networkd-wait-online for one interface, as an `after` command: if the interface
/// isn't `min` (routable) within 45 seconds it fails, and the change is undone. (A switch port with
/// spanning tree forwards nothing for 30 seconds, and only then can DHCP answer.)
fn wait_online(ctx: &Ctx, name: &str, min: &str) -> Option<Vec<String>> {
    ["/usr/lib/systemd/systemd-networkd-wait-online", "/lib/systemd/systemd-networkd-wait-online"]
        .iter()
        .find(|p| ctx.exists(p) || ctx.is_fake())
        .map(|p| vec![p.to_string(), format!("--interface={name}:{min}"), "--timeout=45".into()])
}

/// IPv6 is switched on for an interface where it is off now (addr_gen_mode 1: no link-local address): a
/// command before the wait for it that has the kernel make that address. For an interface that stays up
/// it makes none by itself when systemd-networkd sets the mode back; that waits for the address, the
/// interface is never "configured", and the change was undone (Ubuntu 24.04, systemd 255, netplan beside
/// NetworkManager). Another mode written and the right one again starts it.
fn link_local_again(ctx: &Ctx, name: &str, plan: &mut Plan) {
    const SCRIPT: &str = "n=0; while [ \"$(cat \"$1\")\" = 1 ] && [ $n -lt 40 ]; do sleep 0.5; n=$((n + 1)); done; sleep 1; m=$(cat \"$1\"); \
                          [ \"$m\" = 1 ] || grep -q \"^fe80.* $2\\$\" /proc/net/if_inet6 || { echo 1 > \"$1\"; echo \"$m\" > \"$1\"; }; true";
    let mode = format!("/proc/sys/net/ipv6/conf/{name}/addr_gen_mode");
    if ctx.file(&mode).is_some_and(|m| m.trim() == "1") {
        let at = plan.after.iter().position(|a| a[0].ends_with("wait-online")).unwrap_or(plan.after.len());
        plan.after.insert(at, owned(&["sh", "-c", SCRIPT, "sh", &mode, name]));
    }
}

/// `&[&str]` to owned strings.
fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// Put a warning first when the change is to the interface this SSH session runs over.
fn note_session(plan: &mut Plan, i: &Iface, session: Option<&str>) {
    if session == Some(i.name.as_str()) {
        plan.notes.insert(0, format!("your SSH session runs over {}: if the change cuts it, it is undone by itself in {} seconds", i.name, keep::SECS));
    }
}

/// Set the IPv4 method, addresses, gateway, DNS servers and MTU.
pub fn set_plan(ctx: &Ctx, net: &Net, i: &Iface, new: &Cfg, session: Option<&str>) -> Result<Plan, String> {
    check_block(net, i)?;
    bridge::not_a_port(i)?;
    let old = i.cfg.clone().ok_or_else(|| match (i.owner, i.notes.as_slice()) {
        (Owner::None, _) => format!("nothing configures {} yet: add a configuration (a, or ctrlpanel net add {} ...)", i.name, i.name),
        (_, []) => format!("{}'s current settings can't be read: edit its configuration (e, or ctrlpanel net edit {}) instead", i.name, i.name),
        (_, why) => format!("{}'s current settings can't be read ({}): edit its configuration (e, or ctrlpanel net edit {}) instead", i.name, why.join("; "), i.name),
    })?;
    if &old == new {
        return Err("nothing changes".into());
    }
    if new.routes.is_some() && old.routes.is_none() {
        return Err(format!("{}'s routes have settings the panel doesn't model (a table, on-link...): change them in its configuration (e)", i.name));
    }
    let mut plan = base(format!("Set {} to {}", i.name, describe(new)), i);
    note_routes(&mut plan, new);
    match i.owner {
        Owner::NetworkManager => nm_set(ctx, net, i, new, &mut plan)?,
        Owner::Netplan => netplan_set(ctx, net, i, new, &old, &mut plan)?,
        Owner::Networkd => {
            let text = ctx.file(&i.file).ok_or_else(|| format!("can't read {}", i.file))?;
            let content = nd_rewrite(&text, new)?;
            networkd_write(ctx, net, i, &mut plan, &content);
        }
        Owner::Ifupdown | Owner::Ifupdown2 => {
            let u = net.ifup.as_ref().ok_or("ifupdown isn't set up here")?;
            let text = ctx.file(&i.file).ok_or_else(|| format!("can't read {}", i.file))?;
            // line numbers count in the stanza's own file
            let mine: Vec<Stanza> = u.stanzas.iter().filter(|s| s.file == i.file).cloned().collect();
            let mut content = ifup_rewrite(&text, &mine, &i.name, new, u.two)?;
            let mut live = (Vec::new(), Vec::new());
            if let Some(r) = routes_changed(Some(&old), new) {
                content = ifup_set_routes(&content, &i.name, r, u.two)?;
                let before = old.routes.clone().unwrap_or_default();
                live = (before.iter().filter(|x| !r.contains(x)).cloned().collect(), r.iter().filter(|x| !before.contains(x)).cloned().collect());
            }
            ifup_write(net, i, &mut plan, vec![(i.file.clone(), Some(content), true)], Mode::Change, !new.v6.is_empty(), &live);
            if !new.dns.is_empty() && !ctx.have("resolvconf") {
                plan.notes.push("dns-nameservers takes effect only with the resolvconf package (or systemd-resolved's resolvconf)".into());
            }
        }
        Owner::None => return Err(format!("nothing configures {} yet: add a configuration (a)", i.name)),
    }
    if matches!(i.owner, Owner::Netplan | Owner::Networkd) && matches!(new.v6.as_str(), "auto" | "static") {
        link_local_again(ctx, &i.name, &mut plan);
    }
    if new.dhcp && !old.dhcp {
        plan.notes.push(format!("{} gets its address from DHCP: if no DHCP server answers, it has no IPv4 address", i.name));
    }
    note_session(&mut plan, i, session);
    Ok(plan)
}

/// A note for each new IPv4 route whose router isn't in the networks of the addresses: the
/// tools refuse it, or the kernel can't reach it (unless the router is reached another way).
fn note_routes(plan: &mut Plan, new: &Cfg) {
    let nets: Vec<(Ipv4Addr, u8)> = new.addrs.iter().filter_map(|a| cidr4(a)).collect();
    for r in new.routes.iter().flatten().filter(|r| !r.v6()) {
        if let Ok(via) = r.via.parse::<Ipv4Addr>()
            && !new.dhcp
            && !nets.iter().any(|(a, p)| same_net(*a, via, *p))
        {
            plan.notes.push(format!("the route to {} goes through {}, which isn't in the networks of the addresses: the kernel refuses it unless {} is reachable another way", r.to, r.via, r.via));
        }
    }
}

/// The settings in a few words, for the plan's title.
fn describe(c: &Cfg) -> String {
    let mut s = if c.dhcp { "DHCP".to_string() } else { c.addrs.join(", ") };
    if !c.gateway.is_empty() {
        s.push_str(&format!(" via {}", c.gateway));
    }
    if !c.mtu.is_empty() {
        s.push_str(&format!(", MTU {}", c.mtu));
    }
    match c.v6.as_str() {
        "auto" => s.push_str(", IPv6 automatic"),
        "off" => s.push_str(", IPv6 off"),
        "static" => s.push_str(&format!(", IPv6 {}{}", c.addrs6.join(", "), if c.gateway6.is_empty() { String::new() } else { format!(" via {}", c.gateway6) })),
        _ => {}
    }
    match c.routes.as_deref() {
        Some([]) | None => {}
        Some([r]) => s.push_str(&format!(", route {}", r.text())),
        Some(r) => s.push_str(&format!(", {} static routes", r.len())),
    }
    s
}

/// The nmcli properties for `new`. DNS servers split into ipv4.dns and ipv6.dns (ipv6.dns is
/// only touched when there are IPv6 servers now or before); the MTU property depends on the
/// profile type.
///
/// IPv6 (only when `new.v6` asks): auto, manual with addresses and gateway, or disabled.
/// NetworkManager refuses addresses with any method but auto and manual, and a gateway with no
/// addresses, so both are cleared in the same call when they don't apply. `disabled` came with
/// NetworkManager 1.20; before it `ignore` leaves IPv6 to the kernel.
fn nm_props_for(i: &Iface, new: &Cfg, disabled_ok: bool) -> Result<Vec<(String, String)>, String> {
    let (v4, v6): (Vec<String>, Vec<String>) = new.dns.iter().cloned().partition(|d| d.parse::<Ipv4Addr>().is_ok());
    let mut p = vec![
        ("ipv4.method".to_string(), if new.dhcp { "auto" } else { "manual" }.to_string()),
        ("ipv4.addresses".into(), new.addrs.join(",")),
        ("ipv4.gateway".into(), new.gateway.clone()),
        ("ipv4.dns".into(), v4.join(",")),
    ];
    if !v6.is_empty() || i.raw.get("ipv6.dns").is_some_and(|v| !v.is_empty()) {
        p.push(("ipv6.dns".into(), v6.join(",")));
    }
    let method6 = match new.v6.as_str() {
        "auto" => Some("auto"),
        "static" => Some("manual"),
        "off" => Some(if disabled_ok { "disabled" } else { "ignore" }),
        _ => None,
    };
    if let Some(m) = method6 {
        if !v6.is_empty() && matches!(m, "disabled" | "ignore") {
            return Err(format!("the IPv6 name servers ({}) need IPv6: remove them, or leave IPv6 on", v6.join(", ")));
        }
        p.push(("ipv6.method".into(), m.into()));
        p.push(("ipv6.addresses".into(), new.addrs6.join(",")));
        p.push(("ipv6.gateway".into(), new.gateway6.clone()));
    }
    if let Some(r) = routes_changed(i.cfg.as_ref(), new) {
        let (r6, r4): (Vec<&Route>, Vec<&Route>) = r.iter().partition(|x| x.v6());
        let off6 = matches!(new.v6.as_str(), "off") || (new.v6.is_empty() && i.raw.get("ipv6.method").is_some_and(|m| matches!(m.as_str(), "disabled" | "ignore")));
        if !r6.is_empty() && off6 {
            return Err("IPv6 routes need IPv6 on the interface: turn it on (auto or static), or leave them out".into());
        }
        p.push(("ipv4.routes".into(), r4.iter().map(|x| x.nm()).collect::<Vec<_>>().join(", ")));
        p.push(("ipv6.routes".into(), r6.iter().map(|x| x.nm()).collect::<Vec<_>>().join(", ")));
    }
    let old_mtu = i.cfg.as_ref().map(|c| c.mtu.clone()).unwrap_or_default();
    if new.mtu != old_mtu {
        let k = nm_mtu_prop(&i.kind).ok_or_else(|| format!("the panel sets the MTU of Ethernet and Wi-Fi profiles; set it for this {} profile with nmcli", i.kind))?;
        p.push((k.into(), if new.mtu.is_empty() { "auto".into() } else { new.mtu.clone() }));
    }
    Ok(p)
}

/// `nmcli connection modify uuid UUID KEY VALUE...`.
fn nm_modify(uuid: &str, props: &[(String, String)]) -> Vec<String> {
    let mut v = owned(&["nmcli", "connection", "modify", "uuid", uuid]);
    for (k, val) in props {
        v.push(k.clone());
        v.push(val.clone());
    }
    v
}

/// Change a NetworkManager profile with `nmcli connection modify`, which saves it wherever the
/// profile is stored (keyfile, ifcfg or netplan); the undo sets the same properties back to the
/// values read before. An active profile is activated again afterwards and gets the keep timer.
fn nm_set(ctx: &Ctx, net: &Net, i: &Iface, new: &Cfg, plan: &mut Plan) -> Result<(), String> {
    if i.id == i.name || i.id.is_empty() {
        return Err(format!("NetworkManager has no profile for {}: add one (a)", i.name));
    }
    let props = nm_props_for(i, new, nm_version(ctx) >= (1, 20))?;
    // The old values; an MTU that wasn't set goes back as "auto".
    let undo: Vec<(String, String)> = props.iter().map(|(k, _)| (k.clone(), i.raw.get(k).cloned().map(|v| if v.is_empty() && k.ends_with(".mtu") { "auto".into() } else { v }).unwrap_or_default())).collect();
    let modify = nm_modify(&i.id, &props);
    let back = nm_modify(&i.id, &undo);
    let up = owned(&["nmcli", "--wait", "30", "connection", "up", "uuid", &i.id]);
    if i.active {
        let revert = vec![shell(&back), shell(&up)];
        keep::commands(plan, &i.name, &revert, &format!("the change to {}", i.name), net.systemd);
    }
    plan.steps.push(Step::Run { argv: modify, undo: Some(back) });
    if i.active {
        plan.after.push(up);
    } else {
        plan.notes.push(format!("the profile {} isn't active: the settings take effect when it is next activated", i.profile));
    }
    if !i.file.is_empty() {
        plan.notes.push(format!("NetworkManager saves the profile ({})", i.file));
    }
    let _ = ctx;
    Ok(())
}

/// An argv as a shell command line, for the keep timer's script.
fn shell(argv: &[String]) -> String {
    keep::line(argv)
}

/// Run `netplan set` calls on a copy of the netplan directories and return the files that
/// changed: (path, new content or None when netplan removed the file, existed before).
fn netplan_stage(ctx: &Ctx, sets: &[(Option<String>, String)]) -> Result<Vec<(String, Option<String>, bool)>, String> {
    if ctx.is_fake() {
        // tests script `netplan set` outputs through the fake files instead
        return Err("netplan staging needs the real system".into());
    }
    // A new directory only root can enter: the copies hold Wi-Fi keys, and what comes out of it is
    // what gets applied. Removed when `private` goes out of scope.
    let private = crate::fsys::PrivateDir::new("netplan").map_err(|e| format!("can't create a private directory: {e}"))?;
    let stage = private.path();
    (|| {
        // Copy every netplan directory into the stage, so `netplan set` sees the whole configuration
        // and changes the same file it would change on the real system.
        for d in NETPLAN_DIRS {
            let src = ctx.root.p(d);
            if src.is_dir() {
                let dst = stage.join(d.trim_start_matches('/'));
                std::fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
                for f in ctx.glob(&format!("{d}/*.yaml")) {
                    let name = f.rsplit('/').next().unwrap_or("");
                    std::fs::copy(ctx.root.p(&f), dst.join(name)).map_err(|e| format!("can't copy {f}: {e}"))?;
                }
            }
        }
        std::fs::create_dir_all(stage.join("etc/netplan")).map_err(|e| e.to_string())?;
        // --root-dir makes netplan work on the stage; --origin-hint names the file a new setting goes
        // in (netplan-set(8)).
        let root = format!("--root-dir={}", stage.display());
        for (hint, kv) in sets {
            let mut argv = vec!["netplan", "set", &root];
            let h;
            if let Some(hint) = hint {
                h = format!("--origin-hint={hint}");
                argv.push(&h);
            }
            argv.push(kv);
            let o = crate::util::run(&argv);
            if !o.ok() {
                return Err(format!("netplan set {kv}: {}", o.reason()));
            }
        }
        let mut changed = Vec::new();
        let mut names: BTreeSet<String> = ctx.glob("/etc/netplan/*.yaml").into_iter().collect();
        for e in std::fs::read_dir(stage.join("etc/netplan")).map_err(|e| e.to_string())?.flatten() {
            names.insert(format!("/etc/netplan/{}", e.file_name().to_string_lossy()));
        }
        // The files that differ between the stage and /etc/netplan now: that is the change.
        for p in names {
            let now = ctx.file(&p);
            let staged = std::fs::read_to_string(stage.join(p.trim_start_matches('/'))).ok();
            if now != staged {
                changed.push((p, staged, now.is_some()));
            }
        }
        Ok(changed)
    })()
}

/// The addresses and routes to set: the new IPv4 addresses plus the IPv6 ones (those already
/// there when IPv6 is kept, else the new static ones), and the existing routes except the IPv4
/// default (and the IPv6 default when IPv6 changes), with the new gateways as the first routes.
/// `to: default` with an IPv6 `via` is the IPv6 default route (netplan renders ::/0). New
/// static routes (`new.routes`) take the place of the other routes.
fn netplan_values(new: &Cfg, node: Option<&Y>) -> Result<(Y, Y), String> {
    let keep6 = new.v6.is_empty();
    let mut addrs: Vec<Y> = new.addrs.iter().map(|a| q(a)).collect();
    let mut routes: Vec<Y> = Vec::new();
    if let Some(n) = node {
        if keep6 {
            addrs.extend(n.get("addresses").map(Y::items).unwrap_or_default().into_iter().filter(|a| a.key_or_str().is_some_and(|s| !is_v4(&s))));
        }
        for r in n.get("routes").map(Y::items).unwrap_or_default() {
            if !matches!(r, Y::M(_)) {
                return Err("its routes aren't in a form the panel can rewrite: edit the file (e)".into());
            }
            let to = r.get("to").and_then(Y::str).unwrap_or_default();
            let via = r.get("via").and_then(Y::str).unwrap_or_default();
            let v4_default = (to == "default" || to == "0.0.0.0/0") && is_v4(&via);
            let v6_default = to == "::/0" || (to == "default" && via.contains(':'));
            let other = !v4_default && !v6_default;
            if (other && new.routes.is_none()) || (v6_default && keep6) {
                routes.push(r);
            }
        }
    }
    routes.extend(new.routes.iter().flatten().map(netplan_route));
    if !keep6 {
        addrs.extend(new.addrs6.iter().map(|a| q(a)));
    }
    let mut first = Vec::new();
    if !new.gateway.is_empty() {
        first.push(Y::M(vec![("to".into(), q("default")), ("via".into(), q(&new.gateway))]));
    }
    if !keep6 && !new.gateway6.is_empty() {
        first.push(Y::M(vec![("to".into(), q("default")), ("via".into(), q(&new.gateway6))]));
    }
    routes.splice(0..0, first);
    Ok((Y::L(addrs), Y::L(routes)))
}

/// netplan's IPv6 switches for `new.v6` (nothing when IPv6 is kept): dhcp6 and accept-ra, and
/// the link-local list when it has to change (None: leave it). Under networkd, auto renders
/// DHCP=ipv6 and IPv6AcceptRA=yes; static IPv6AcceptRA=no; off also LinkLocalAddressing=no
/// (`link-local: []`), so the link has no IPv6 address. Off keeps an IPv4 link-local entry.
fn netplan_v6(new: &Cfg, node: Option<&Y>) -> (Vec<(String, Y)>, Option<Vec<String>>) {
    if new.v6.is_empty() {
        return (vec![], None);
    }
    let auto = new.v6 == "auto";
    let scalars = vec![("dhcp6".to_string(), Y::S(auto.to_string(), false)), ("accept-ra".into(), Y::S(auto.to_string(), false))];
    let old: Option<Vec<String>> = node.and_then(|n| n.get("link-local")).map(|l| l.items().iter().filter_map(Y::str).collect());
    let ll = match (new.v6.as_str(), old) {
        ("off", old) => {
            let old = old.unwrap_or_else(|| vec!["ipv6".into()]);
            old.contains(&"ipv6".to_string()).then(|| old.into_iter().filter(|x| x != "ipv6").collect())
        }
        // IPv6 needs its link-local address: added back where the list leaves it out
        (_, Some(old)) if !old.contains(&"ipv6".to_string()) => Some(old.into_iter().chain(["ipv6".to_string()]).collect()),
        _ => None,
    };
    (scalars, ll)
}

/// Change a netplan definition with `netplan set` on a staged copy, in three calls: the
/// scalars first, so the definition is never empty; then the lists set to null, because
/// `netplan set` merges a sequence into the one already there; then the new lists.
fn netplan_set(ctx: &Ctx, net: &Net, i: &Iface, new: &Cfg, old: &Cfg, plan: &mut Plan) -> Result<(), String> {
    let (kind, node) = net.netplan.as_ref().and_then(|y| netplan_node(y, &i.id)).ok_or_else(|| format!("netplan get doesn't show {} (run as root)", i.id))?;
    let key = format!("{kind}.{}", i.id);
    // The file the definition is in, when it is in /etc/netplan: new settings go there too.
    let hint = i.file.rsplit('/').next().and_then(|f| f.strip_suffix(".yaml")).filter(|_| i.file.starts_with("/etc/netplan/")).map(str::to_string);
    let (addrs, routes) = netplan_values(new, Some(&node))?;
    let (v6, link_local) = netplan_v6(new, Some(&node));
    // scalars first so the definition never goes empty (netplan drops an empty one, file and all)
    let mut first = vec![("dhcp4".to_string(), Y::S(new.dhcp.to_string(), false))];
    first.push(("mtu".into(), if new.mtu.is_empty() { Y::Null } else { Y::S(new.mtu.clone(), false) }));
    first.extend(v6);
    let mut clear = vec![("addresses".into(), Y::Null), ("routes".into(), Y::Null), ("gateway4".into(), Y::Null), ("nameservers".into(), Y::M(vec![("addresses".into(), Y::Null)]))];
    if !new.v6.is_empty() {
        // the deprecated gateway6 would add a second IPv6 default route
        clear.push(("gateway6".into(), Y::Null));
    }
    if link_local.is_some() {
        clear.push(("link-local".into(), Y::Null));
    }
    let clear = Y::M(clear);
    let mut fill = vec![];
    if let Some(ll) = link_local {
        fill.push(("link-local".to_string(), Y::L(ll.iter().map(|x| Y::S(x.clone(), false)).collect())));
    }
    if !addrs.items().is_empty() {
        fill.push(("addresses".to_string(), addrs));
    }
    if !routes.items().is_empty() {
        fill.push(("routes".into(), routes));
    }
    if !new.dns.is_empty() {
        fill.push(("nameservers".into(), Y::M(vec![("addresses".into(), Y::L(new.dns.iter().map(|d| q(d)).collect()))])));
    }
    let mut sets = vec![(hint.clone(), format!("{key}={}", Y::M(first).flow())), (hint.clone(), format!("{key}={}", clear.flow()))];
    if !fill.is_empty() {
        sets.push((hint, format!("{key}={}", Y::M(fill).flow())));
    }
    let changed = netplan_stage(ctx, &sets)?;
    if changed.is_empty() {
        return Err("netplan reports no change".into());
    }
    netplan_write(ctx, net, i, plan, changed, old != new && i.active && i.via == "networkd");
    Ok(())
}

/// Write the files netplan staged (0600: netplan warns about files others can read), check with
/// `netplan generate`, apply with `netplan apply`, and wait for the interface when it was up.
/// The keep timer puts the old files back and runs netplan apply.
fn netplan_write(ctx: &Ctx, net: &Net, i: &Iface, plan: &mut Plan, changed: Vec<(String, Option<String>, bool)>, wait: bool) {
    let touched: Vec<Touched> = changed.iter().map(|(p, c, e)| Touched { path: p.clone(), new: c.clone(), existed: *e }).collect();
    keep::files(plan, &i.name, &touched, &["netplan apply".into()], &format!("the change to {}", i.name), net.systemd);
    for (p, c, existed) in changed {
        match c {
            Some(c) => {
                if existed && ctx.file(&p).is_some_and(|t| t.contains('#')) {
                    plan.notes.push(format!("netplan rewrites {p} in its own layout: comments in it are lost"));
                }
                plan.steps.push(Step::Write { path: p, content: c, mode: 0o600 });
            }
            None => plan.steps.push(Step::Remove { path: p }),
        }
    }
    plan.steps.push(Step::check(&["netplan", "generate"]));
    plan.after.push(owned(&["netplan", "apply"]));
    if wait && let Some(w) = wait_online(ctx, &i.name, "routable") {
        plan.after.push(w);
    }
    if i.file.ends_with("50-cloud-init.yaml") && ctx.glob("/etc/cloud/cloud.cfg.d/*.cfg").iter().all(|f| !ctx.file(f).unwrap_or_default().contains("config: disabled")) {
        plan.notes.push("cloud-init writes 50-cloud-init.yaml at boot: disable its network configuration (network: {config: disabled} in /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg) or the change may not last".into());
    }
}

/// Write a .network file (a copy in /etc for one shipped under /usr/lib or /lib), then
/// `networkctl reload` and `reconfigure`, waiting for the interface when it should be routable.
/// The keep timer puts the old file back and reloads.
fn networkd_write(ctx: &Ctx, net: &Net, i: &Iface, plan: &mut Plan, content: &str) {
    let path = nd_target(&i.file);
    let existed = ctx.exists(&path);
    keep::files(plan, &i.name, &[Touched { path: path.clone(), new: Some(content.to_string()), existed }], &[format!("networkctl reload; networkctl reconfigure {}", sq(&i.name))], &format!("the change to {}", i.name), net.systemd);
    plan.steps.push(Step::Write { path: path.clone(), content: content.to_string(), mode: 0o644 });
    plan.after.push(owned(&["networkctl", "reload"]));
    plan.after.push(owned(&["networkctl", "reconfigure", &i.name]));
    // Only wait when the interface was up and the new file gives it something to be routable
    // with.
    if i.active && nd_cfg(content) != Cfg::default() && let Some(w) = wait_online(ctx, &i.name, "routable") {
        plan.after.push(w);
    }
    if path != i.file {
        plan.notes.push(format!("{path} replaces {} for every interface it matches", i.file));
    }
}

/// Files under /usr/lib or /lib are replaced by a same-named file in /etc.
fn nd_target(file: &str) -> String {
    if file.starts_with("/etc/") || file.is_empty() {
        file.to_string()
    } else {
        format!("/etc/systemd/network/{}", file.rsplit('/').next().unwrap_or(file))
    }
}

/// What an ifupdown change does to the interface, which decides how it is brought down and up.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// New settings for a configured interface.
    Change,
    /// A configuration for one that had none.
    Add,
    /// Its configuration goes.
    Remove,
}

/// Write ifupdown files and apply them. ifupdown2 applies everything with `ifreload -a` (which
/// also brings down interfaces whose stanza is gone); ifupdown needs the interface taken down
/// with the configuration it was brought up with, so a removal runs `ifdown` first.
///
/// `v6`: IPv6 changes, so IPv6 is turned back on before the interface comes up again (and before
/// the keep timer's reapply): ifupdown leaves disable_ipv6 as IFUP_V6_OFF set it, and the hook
/// sets it again where the configuration still turns IPv6 off.
///
/// `routes`: the static routes the change takes away and adds. ifupdown2's `ifreload` runs the
/// new `up` commands but doesn't undo the old ones, nor does a reload with the old file take the
/// new routes away: so on ifupdown2 the routes taken away are deleted by steps (a rollback adds
/// them back), the routes added are added by steps (a rollback deletes them), and the keep timer
/// deletes the routes added before it reloads. ifupdown's ifdown and ifup clear and add them all.
fn ifup_write(net: &Net, i: &Iface, plan: &mut Plan, files: Vec<(String, Option<String>, bool)>, mode: Mode, v6: bool, routes: &(Vec<Route>, Vec<Route>)) {
    let two = i.owner == Owner::Ifupdown2;
    let n = sq(&i.name);
    let quiet = |r: &Route, verb: &str| format!("{} 2>/dev/null", r.ip(verb).iter().map(|w| sq(w)).collect::<Vec<_>>().join(" "));
    let drop_added: String = if two { routes.1.iter().map(|r| format!("{}; ", quiet(r, "del"))).collect() } else { String::new() };
    let on = if v6 { format!("{}; ", ifup_v6_on(&i.name)) } else { String::new() };
    let cycle = format!("{on}ifdown --force {n} >/dev/null 2>&1; ifup {n}");
    // What the keep timer runs after putting the files back: ifupdown2 reloads everything; for
    // ifupdown, a changed interface is cycled, an added one loses the addresses it got, and a
    // removed one comes back up.
    let reapply: Vec<String> = match (two, mode) {
        (true, _) => vec![format!("{drop_added}{on}ifreload -a")],
        (false, Mode::Change) if i.active => vec![cycle.clone()],
        (false, Mode::Change) if v6 => vec![ifup_v6_on(&i.name)],
        (false, Mode::Change) => vec![],
        (false, Mode::Add) => vec![format!("ip address flush dev {n} scope global")],
        (false, Mode::Remove) if i.active => vec![format!("ifup {n}")],
        (false, Mode::Remove) => vec![],
    };
    let what = match mode {
        Mode::Change => format!("the change to {}", i.name),
        Mode::Add => format!("the new configuration of {}", i.name),
        Mode::Remove => format!("removing {}'s configuration", i.name),
    };
    let touched: Vec<Touched> = files.iter().map(|(p, c, e)| Touched { path: p.clone(), new: c.clone(), existed: *e }).collect();
    keep::files(plan, &i.name, &touched, &reapply, &what, net.systemd);
    if mode == Mode::Remove && i.active && !two {
        plan.steps.push(Step::run_undo(&["ifdown", &i.name], &["ifup", &i.name]));
    }
    for (p, c, _) in files {
        match c {
            Some(c) => plan.steps.push(Step::Write { path: p, content: c, mode: 0o644 }),
            None => plan.steps.push(Step::Remove { path: p }),
        }
    }
    // Parse check: ifup -a -s (ifupdown2's syntax check) or ifquery --list, which reads every
    // file; either fails on a broken file before anything is applied.
    plan.steps.push(if two { ifup2_check() } else { Step::check(&["ifquery", "--list"]) });
    if two && i.active {
        let sh = |r: &Route, verb: &str| vec!["sh".to_string(), "-c".into(), format!("{}; exit 0", quiet(r, verb))];
        // the routes taken away go now; a rollback puts them back
        for r in &routes.0 {
            plan.steps.push(Step::Run { argv: sh(r, "del"), undo: Some(sh(r, "replace")) });
        }
        // the routes added: ifreload adds them too, but only a step's undo takes them away again
        for r in &routes.1 {
            plan.steps.push(Step::Run { argv: sh(r, "replace"), undo: Some(sh(r, "del")) });
        }
    }
    match (two, mode) {
        (true, _) if v6 => plan.after.push(vec!["sh".into(), "-c".into(), format!("{on}ifreload -a")]),
        (true, _) => plan.after.push(owned(&["ifreload", "-a"])),
        (false, Mode::Change) if i.active => plan.after.push(vec!["sh".into(), "-c".into(), cycle]),
        (false, Mode::Change) => {
            if v6 {
                plan.after.push(vec!["sh".into(), "-c".into(), ifup_v6_on(&i.name)]);
            }
            plan.notes.push(format!("{} is down: the settings take effect at the next ifup {}", i.name, i.name));
        }
        // a step, not an after-command: rolling back takes it down again before the file goes
        (false, Mode::Add) => plan.steps.push(Step::run_undo(&["ifup", &i.name], &["ifdown", "--force", &i.name])),
        (false, Mode::Remove) if v6 => plan.after.push(vec!["sh".into(), "-c".into(), ifup_v6_on(&i.name)]),
        (false, Mode::Remove) => {}
    }
}

/// ifupdown2's syntax check, `ifup -a -s`. It fails with "no ifaces found matching given allow
/// lists" when no interface is `auto` (the last stanza was just removed, and the main file has
/// no `auto lo`): that is no error in the files, so it passes.
pub(super) fn ifup2_check() -> Step {
    Step::Check {
        argv: vec![
            "sh".into(),
            "-c".into(),
            "out=$(ifup -a -s 2>&1) && exit 0; rc=$?; case $out in *'no ifaces found matching given allow lists'*) exit 0 ;; esac; printf '%s\\n' \"$out\" >&2; exit $rc".into(),
        ],
    }
}

/// Write an edited configuration file (from `e`): check it, apply it, keep timer.
pub fn edit_plan(ctx: &Ctx, net: &Net, i: &Iface, path: &str, content: &str, existed: bool, session: Option<&str>) -> Result<Plan, String> {
    check_block(net, i)?;
    let mut plan = base(format!("{} {path}", if existed { "Edit" } else { "Create" }), i);
    match i.owner {
        Owner::Netplan => netplan_write(ctx, net, i, &mut plan, vec![(path.to_string(), Some(content.to_string()), existed)], i.active && i.via == "networkd"),
        Owner::NetworkManager if path.starts_with("/etc/netplan/") => {
            let touched = [Touched { path: path.into(), new: Some(content.into()), existed }];
            let up = format!("nmcli connection up uuid {}", sq(&i.id));
            keep::files(&mut plan, &i.name, &touched, &[format!("netplan apply; {up}")], &format!("the change to {}", i.name), net.systemd);
            plan.steps.push(Step::Write { path: path.into(), content: content.into(), mode: 0o600 });
            plan.steps.push(Step::check(&["netplan", "generate"]));
            plan.after.push(owned(&["netplan", "apply"]));
            if i.active {
                plan.after.push(owned(&["nmcli", "--wait", "30", "connection", "up", "uuid", &i.id]));
            }
        }
        Owner::NetworkManager => {
            let touched = [Touched { path: path.into(), new: Some(content.into()), existed }];
            let load = format!("nmcli connection load {}", sq(path));
            let mut reapply = vec![load];
            if i.active {
                reapply.push(format!("nmcli connection up uuid {}", sq(&i.id)));
            }
            keep::files(&mut plan, &i.name, &touched, &reapply, &format!("the change to {}", i.name), net.systemd);
            plan.steps.push(Step::Write { path: path.into(), content: content.into(), mode: 0o600 });
            // Keyfiles only: the offline mode works with that format alone (nmcli(1), --offline).
            if path.ends_with(".nmconnection") && nm_offline(ctx) {
                // `nmcli connection load` reports success even when NetworkManager rejects the
                // file; offline mode (NetworkManager 1.40+) parses and verifies it
                plan.steps.push(Step::Check { argv: vec!["sh".into(), "-c".into(), "nmcli --offline connection modify connection.id ctrlpanel-check < \"$1\" > /dev/null".into(), "sh".into(), path.into()] });
            }
            plan.after.push(owned(&["nmcli", "connection", "load", path]));
            if i.active {
                plan.after.push(owned(&["nmcli", "--wait", "30", "connection", "up", "uuid", &i.id]));
            }
        }
        Owner::Networkd => networkd_write(ctx, net, i, &mut plan, content),
        Owner::Ifupdown | Owner::Ifupdown2 => {
            // a hand edit that turns IPv6 off or on through the hook
            let v6 = content.contains("disable_ipv6") || ctx.file(path).is_some_and(|t| t.contains("disable_ipv6"));
            ifup_write(net, i, &mut plan, vec![(path.to_string(), Some(content.to_string()), existed)], Mode::Change, v6, &(vec![], vec![]));
        }
        Owner::None => return Err(format!("nothing configures {} yet: add a configuration (a)", i.name)),
    }
    note_session(&mut plan, i, session);
    Ok(plan)
}

/// The file `e` opens for an interface, and its content when it is a new copy.
pub fn edit_target(ctx: &Ctx, i: &Iface) -> Result<(String, Option<String>), String> {
    if !i.block.is_empty() {
        return Err(i.block.clone());
    }
    if i.file.is_empty() {
        return Err(match i.owner {
            Owner::None => format!("nothing configures {} yet: add a configuration (a)", i.name),
            Owner::NetworkManager => format!("NetworkManager keeps {}'s profile in memory only: set its addresses (s), which saves it", i.name),
            _ => format!("no file found for {}", i.name),
        });
    }
    if i.owner == Owner::Networkd && !i.file.starts_with("/etc/") {
        let target = nd_target(&i.file);
        if !ctx.exists(&target) {
            return Ok((target, Some(ctx.file(&i.file).unwrap_or_default())));
        }
        return Ok((target, None));
    }
    if (i.owner == Owner::Netplan || i.file.ends_with(".yaml")) && i.file.starts_with("/run/") {
        return Err(format!("{} is generated at boot (by cloud-init or the installer) and replaces any copy in /etc/netplan; change it where it comes from", i.file));
    }
    if i.file.starts_with("/lib/") || i.file.starts_with("/usr/lib/") {
        let target = format!("/etc/netplan/{}", i.file.rsplit('/').next().unwrap_or(""));
        return Ok((target.clone(), if ctx.exists(&target) { None } else { Some(ctx.file(&i.file).unwrap_or_default()) }));
    }
    Ok((i.file.clone(), None))
}

/// Give an interface nothing configures a configuration, with the host's usual tool.
pub fn add_plan(ctx: &Ctx, net: &Net, i: &Iface, new: &Cfg, session: Option<&str>) -> Result<Plan, String> {
    if i.owner != Owner::None {
        return Err(format!("{} already has a configuration ({}): set it (s) or edit it (e)", i.name, i.owner.label()));
    }
    bridge::not_a_port(i)?;
    if !i.block.is_empty() {
        return Err(i.block.clone());
    }
    if ctx.exists(&format!("/sys/class/net/{}/wireless", i.name)) {
        return Err(format!("{} is a Wi-Fi interface: connect it with nmcli or nmtui, which handle the network name and password", i.name));
    }
    let mut plan = base(format!("Configure {} with {}", i.name, describe(new)), i);
    note_routes(&mut plan, new);
    let mut i2 = i.clone();
    i2.owner = net.default;
    match net.default {
        Owner::Netplan => {
            // A file of its own: /etc/netplan/60-ctrlpanel-NAME.yaml.
            let file = format!("60-ctrlpanel-{}", keep::slug(&i.name));
            let (addrs, routes) = netplan_values(new, None)?;
            let (v6, link_local) = netplan_v6(new, None);
            let mut m = vec![("dhcp4".to_string(), Y::S(new.dhcp.to_string(), false))];
            m.extend(v6);
            if let Some(ll) = link_local {
                m.push(("link-local".into(), Y::L(ll.iter().map(|x| Y::S(x.clone(), false)).collect())));
            }
            if !addrs.items().is_empty() {
                m.push(("addresses".into(), addrs));
            }
            if !routes.items().is_empty() {
                m.push(("routes".into(), routes));
            }
            if !new.dns.is_empty() {
                m.push(("nameservers".into(), Y::M(vec![("addresses".into(), Y::L(new.dns.iter().map(|d| q(d)).collect()))])));
            }
            if !new.mtu.is_empty() {
                m.push(("mtu".into(), Y::S(new.mtu.clone(), false)));
            }
            let changed = netplan_stage(ctx, &[(Some(file.clone()), format!("ethernets.{}={}", i.name, Y::M(m).flow()))])?;
            i2.file = format!("/etc/netplan/{file}.yaml");
            netplan_write(ctx, net, &i2, &mut plan, changed, false);
        }
        Owner::NetworkManager => {
            // A profile name no other profile has, so the undo and the keep timer can name the new
            // profile (nmcli before 1.40 or so won't take connection.uuid in `connection add`).
            let name = nm_free_name(&nm_names(ctx), &i.name);
            let mut argv = owned(&["nmcli", "connection", "add", "type", "ethernet", "ifname", &i.name, "con-name", &name]);
            let probe = Iface { kind: "802-3-ethernet".into(), ..Default::default() };
            for (k, v) in nm_props_for(&probe, new, nm_version(ctx) >= (1, 20))? {
                if !v.is_empty() {
                    argv.push(k);
                    argv.push(v);
                }
            }
            keep::commands(&mut plan, &i.name, &[format!("nmcli connection delete id {}", sq(&name))], &format!("the new configuration of {}", i.name), net.systemd);
            plan.steps.push(Step::Run { argv, undo: Some(owned(&["nmcli", "connection", "delete", "id", &name])) });
            plan.steps.push(Step::run_undo(&["nmcli", "--wait", "30", "connection", "up", "id", &name], &["nmcli", "connection", "down", "id", &name]));
        }
        Owner::Networkd => {
            let path = format!("/etc/systemd/network/50-ctrlpanel-{}.network", keep::slug(&i.name));
            let content = nd_rewrite(&format!("[Match]\nName={}\n", i.name), new)?;
            i2.file = path.clone();
            keep::files(&mut plan, &i.name, &[Touched { path: path.clone(), new: Some(content.clone()), existed: false }], &[format!("networkctl reload; networkctl reconfigure {}", sq(&i.name))], &format!("the new configuration of {}", i.name), net.systemd);
            plan.steps.push(Step::Write { path, content, mode: 0o644 });
            plan.after.push(owned(&["networkctl", "reload"]));
            plan.after.push(vec!["sh".into(), "-c".into(), format!("networkctl reconfigure {} 2>/dev/null || true", sq(&i.name))]);
        }
        Owner::Ifupdown | Owner::Ifupdown2 => {
            let u = net.ifup.as_ref().ok_or("ifupdown isn't set up here")?;
            if !net.pending.is_empty() {
                return Err(net.pending.clone());
            }
            // A file of its own in interfaces.d when the main file sources that directory, else the
            // main file.
            let (path, text, existed) = match &u.new_dir {
                Some(d) => {
                    let p = format!("{d}/ctrlpanel-{}", keep::slug(&i.name));
                    let t = ctx.file(&p);
                    let e = t.is_some();
                    (p, t.unwrap_or_default(), e)
                }
                None => ("/etc/network/interfaces".to_string(), ctx.file("/etc/network/interfaces").unwrap_or_default(), true),
            };
            let mut content = add_auto(&ifup_rewrite(&text, &[], &i.name, new, u.two)?, &i.name);
            if let Some(r) = routes_changed(None, new) {
                content = ifup_set_routes(&content, &i.name, r, u.two)?;
            }
            i2.file = path.clone();
            i2.owner = if u.two { Owner::Ifupdown2 } else { Owner::Ifupdown };
            ifup_write(net, &i2, &mut plan, vec![(path, Some(content), existed)], Mode::Add, false, &(vec![], vec![]));
        }
        Owner::None => return Err("no network configuration tool found (netplan, NetworkManager, systemd-networkd or ifupdown)".into()),
    }
    note_session(&mut plan, i, session);
    Ok(plan)
}

/// `iface NAME` gets an `auto NAME` line in front of it.
fn add_auto(text: &str, name: &str) -> String {
    let head = format!("iface {name} inet");
    let mut out = Vec::new();
    for l in text.lines() {
        if l.trim_start().starts_with(&head) {
            if out.last().is_some_and(|p: &String| !p.trim().is_empty()) {
                out.push(String::new());
            }
            out.push(format!("auto {name}"));
        }
        out.push(l.to_string());
    }
    let s = out.join("\n");
    s.trim_start_matches('\n').to_string() + "\n"
}

/// Remove an interface's configuration.
pub fn remove_plan(ctx: &Ctx, net: &Net, i: &Iface, session: Option<&str>) -> Result<Plan, String> {
    check_block(net, i)?;
    if !i.group.is_empty() {
        return bridge::remove_plan(ctx, net, i, session);
    }
    // A port's own configuration only says which bridge or bond it is in, except where the
    // group's definition names it (netplan, ifupdown): there the group goes first.
    if !i.port_of.is_empty() && matches!(i.owner, Owner::Netplan | Owner::Ifupdown | Owner::Ifupdown2 | Owner::None) {
        return Err(format!("{} is in {}: remove {} (x on it) to free it", i.name, i.port_of, i.port_of));
    }
    let mut plan = base(format!("Remove the configuration of {}", i.name), i);
    match i.owner {
        Owner::NetworkManager => {
            if i.file.is_empty() || i.id == i.name {
                return Err(format!("NetworkManager has no saved profile for {}", i.name));
            }
            let netplan_backed = i.file.starts_with("/etc/netplan/");
            if netplan_backed && ctx.file(&i.file).is_some_and(|t| netplan_ids(&t) > 1) {
                return Err(format!("{} defines other interfaces too: edit it (e)", i.file));
            }
            let reload = if netplan_backed { "netplan generate; nmcli connection reload" } else { "nmcli connection reload" };
            // After the file goes (or comes back): reload profiles, and activate it again if it exists
            // and was active.
            let script = format!("{reload}; if nmcli -t -f UUID connection show | grep -qx {u}; then {up}; fi", u = sq(&i.id), up = if i.active { format!("nmcli --wait 30 connection up uuid {}", sq(&i.id)) } else { "true".into() });
            keep::files(&mut plan, &i.name, &[Touched { path: i.file.clone(), new: None, existed: true }], std::slice::from_ref(&script), &format!("removing {}'s profile", i.name), net.systemd);
            if i.active {
                plan.steps.push(Step::run_undo(&["nmcli", "connection", "down", "uuid", &i.id], &["nmcli", "connection", "up", "uuid", &i.id]));
            }
            plan.steps.push(Step::Remove { path: i.file.clone() });
            plan.after.push(vec!["sh".into(), "-c".into(), script]);
        }
        Owner::Netplan => {
            let (kind, _) = net.netplan.as_ref().and_then(|y| netplan_node(y, &i.id)).ok_or_else(|| format!("netplan get doesn't show {}", i.id))?;
            let changed = netplan_stage(ctx, &[(None, format!("{kind}.{}=null", i.id))])?;
            netplan_write(ctx, net, i, &mut plan, changed, false);
        }
        Owner::Networkd => {
            if !i.file.starts_with("/etc/") {
                return Err(format!("{} comes with the system; edit it (e) to make a copy in /etc instead", i.file));
            }
            let text = ctx.file(&i.file).unwrap_or_default();
            // Only a file that matches exactly this interface can go: one matching others would take
            // their configuration with it.
            let matches: Vec<String> = text.lines().filter_map(nd_key).filter(|(k, _)| k == "Name").map(|(_, v)| v).collect();
            if matches.len() != 1 || matches[0] != i.name {
                return Err(format!("{} matches more than {} (Name={}): edit it (e)", i.file, i.name, matches.join(" ")));
            }
            keep::files(&mut plan, &i.name, &[Touched { path: i.file.clone(), new: None, existed: true }], &[format!("networkctl reload; networkctl reconfigure {}", sq(&i.name))], &format!("removing {}'s configuration", i.name), net.systemd);
            plan.steps.push(Step::Remove { path: i.file.clone() });
            plan.after.push(owned(&["networkctl", "reload"]));
            plan.notes.push(format!("systemd-networkd stops managing {}; addresses it set stay until the interface goes down", i.name));
        }
        Owner::Ifupdown | Owner::Ifupdown2 => {
            let u = net.ifup.as_ref().ok_or("ifupdown isn't set up here")?;
            let files: BTreeSet<String> = u.stanzas.iter().filter(|s| s.name == i.name).map(|s| s.file.clone()).collect();
            let mut changes = Vec::new();
            let mut v6 = false;
            for f in files {
                let text = ctx.file(&f).unwrap_or_default();
                v6 |= text.contains(IFUP_V6_OFF);
                // line numbers count in the stanza's own file
                let mine: Vec<Stanza> = u.stanzas.iter().filter(|s| s.file == f).cloned().collect();
                let left = ifup_remove(&text, &mine, &i.name);
                // A sourced file left with nothing in it is removed; the main file always stays.
                let removable = f != "/etc/network/interfaces" && !has_content(&left);
                changes.push((f, if removable { None } else { Some(left) }, true));
            }
            ifup_write(net, i, &mut plan, changes, Mode::Remove, v6, &(vec![], vec![]));
        }
        Owner::None => return Err(format!("nothing configures {}", i.name)),
    }
    note_session(&mut plan, i, session);
    Ok(plan)
}

/// How many interfaces a netplan file defines.
fn netplan_ids(text: &str) -> usize {
    let y = yaml(text);
    NETPLAN_SECTIONS.iter().filter_map(|s| y.get("network")?.get(s).cloned()).map(|m| if let Y::M(v) = m { v.len() } else { 0 }).sum()
}

/// Bring an interface up or down the way its tool does.
pub fn updown_plan(net: &Net, i: &Iface, up: bool, session: Option<&str>) -> Result<Plan, String> {
    let (on, off): (Vec<String>, Vec<String>) = match (i.owner, i.via.as_str()) {
        (Owner::NetworkManager, _) if i.id != i.name => (owned(&["nmcli", "connection", "up", "uuid", &i.id]), owned(&["nmcli", "connection", "down", "uuid", &i.id])),
        (Owner::NetworkManager, _) | (Owner::Netplan, "NetworkManager") => (owned(&["nmcli", "device", "connect", &i.name]), owned(&["nmcli", "device", "disconnect", &i.name])),
        (Owner::Networkd | Owner::Netplan, _) => (owned(&["networkctl", "up", &i.name]), owned(&["networkctl", "down", &i.name])),
        (Owner::Ifupdown | Owner::Ifupdown2, _) => (owned(&["ifup", &i.name]), owned(&["ifdown", &i.name])),
        (Owner::None, _) => (owned(&["ip", "link", "set", "dev", &i.name, "up"]), owned(&["ip", "link", "set", "dev", &i.name, "down"])),
    };
    if i.name == "lo" {
        return Err("leave the loopback interface up".into());
    }
    let mut plan = base(format!("Bring {} {}", i.name, if up { "up" } else { "down" }), i);
    let (go, back) = if up { (on, off) } else { (off, on) };
    // Taking an interface down can cut the session: keep timer.
    if !up {
        keep::commands(&mut plan, &i.name, &[shell(&back)], &format!("taking {} down", i.name), net.systemd);
    }
    plan.steps.push(Step::Run { argv: go, undo: Some(back) });
    note_session(&mut plan, i, session);
    Ok(plan)
}

/// The interface that carries this SSH session, from its connection and the addresses.
pub fn session_iface(addrs: &[(String, Vec<String>)]) -> Option<String> {
    let conn = crate::sys::sshkeys::ssh_connection()?;
    // SSH_CONNECTION is "client-ip client-port server-ip server-port"; the server address is on
    // the interface the session uses.
    let local = conn.split_whitespace().nth(2)?.to_string();
    addrs.iter().find(|(_, a)| a.iter().any(|x| x.split('/').next() == Some(local.as_str()))).map(|(n, _)| n.clone())
}

/// The tool's own view of an interface, for the details pane.
pub fn details(ctx: &Ctx, i: &Iface) -> Vec<String> {
    let o = match i.owner {
        Owner::NetworkManager if i.id != i.name => ctx.cmd(&["nmcli", "-f", "connection,ipv4,ipv6,802-3-ethernet", "connection", "show", "uuid", &i.id]),
        Owner::Netplan => ctx.cmd(&["netplan", "get", &format!("{}.{}", if i.kind.is_empty() { "ethernets" } else { &i.kind }, i.id)]),
        Owner::NetworkManager => ctx.cmd(&["nmcli", "device", "show", &i.name]),
        Owner::Networkd => ctx.cmd(&["networkctl", "status", "--no-pager", &i.name]),
        Owner::Ifupdown | Owner::Ifupdown2 => ctx.cmd(&["ifquery", &i.name]),
        Owner::None => ctx.cmd(&["ip", "address", "show", "dev", &i.name]),
    };
    crate::util::sanitize_lines(if o.ok() { &o.out } else { &o.err })
}

// Bridges and bonds (bridge.rs next to this file).
pub mod bridge;

// The tests: discovery and plans for each tool (tests.rs next to this file).
#[cfg(test)]
mod tests;
