// Copyright (c) 2026 TRUValue Information Security
// SPDX-License-Identifier: MIT

//! Network: interfaces and addresses, routes, DNS, listening sockets with their owning
//! process, and the host firewall. Uses `ip -j` (iproute2 4.14+, routes 4.17+) and falls
//! back to `ip -o` text, which older iproute2 and BusyBox both have.

use std::collections::HashMap;

use serde_json::Value;

use crate::distro::{firewall_tool, Family};
use crate::sys::proc;
use crate::util::{read, read_trim, run, sanitize, sanitize_lines};

/// One network interface as the Network view lists it.
#[derive(Clone, Debug, Default)]
pub struct Iface {
    /// The interface name.
    pub name: String,
    /// The operational state: UP, DOWN, UNKNOWN (often loopback and tunnels), LOWERLAYERDOWN...
    pub state: String,
    /// The link-layer address.
    pub mac: String,
    /// The MTU in bytes.
    pub mtu: String,
    /// Addresses with their prefix length, IPv4 and IPv6.
    pub addrs: Vec<String>,
    /// Bytes received since boot.
    pub rx: u64,
    /// Bytes sent since boot.
    pub tx: u64,
    /// The link speed ("1000 Mb/s"), or "-" when the driver doesn't say.
    pub speed: String,
    /// The kernel driver, or "virtual" for an interface without a device (bridge, veth, tun...).
    pub driver: String,
}

/// Every interface with its addresses (`ip -j address show`, else the text fallback), plus the
/// counters, speed and driver from /sys/class/net.
pub fn interfaces() -> Vec<Iface> {
    let o = run(&["ip", "-j", "address", "show"]);
    let mut list: Vec<Iface> = match serde_json::from_str::<Vec<Value>>(&o.out) {
        Ok(v) if o.ok() => v
            .iter()
            .map(|l| {
                // A field as text: strings as they are, numbers (the MTU) printed.
                let s = |k: &str| sanitize(&l.get(k).map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).unwrap_or_default());
                let addrs = l
                    .get("addr_info")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|ai| Some(format!("{}/{}", ai.get("local")?.as_str()?, ai.get("prefixlen")?.as_u64()?)))
                            .map(|x| sanitize(&x))
                            .collect()
                    })
                    .unwrap_or_default();
                Iface { name: s("ifname"), state: s("operstate"), mac: s("address"), mtu: s("mtu"), addrs, ..Default::default() }
            })
            .collect(),
        // without ip at all: sysfs and getifaddrs(3), which ask the kernel directly
        _ if !crate::util::which("ip") => interfaces_sys(),
        _ => interfaces_text(),
    };
    for i in &mut list {
        let base = format!("/sys/class/net/{}", i.name);
        i.rx = read_trim(&format!("{base}/statistics/rx_bytes")).parse().unwrap_or(0);
        i.tx = read_trim(&format!("{base}/statistics/tx_bytes")).parse().unwrap_or(0);
        // The speed file reads -1, or can't be read, when the speed is unknown: link down, or a
        // virtual interface.
        i.speed = match read_trim(&format!("{base}/speed")).parse::<i64>() {
            Ok(s) if s > 0 => format!("{s} Mb/s"),
            _ => "-".into(),
        };
        i.driver = std::fs::read_link(format!("{base}/device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| sanitize(&n.to_string_lossy())))
            .unwrap_or_else(|| "virtual".into());
    }
    list
}

/// `ip -o address show` / `ip -o link show` text parsing for systems without `ip -j`.
fn interfaces_text() -> Vec<Iface> {
    let mut by_name: Vec<Iface> = Vec::new();
    for line in run(&["ip", "-o", "link", "show"]).out.lines() {
        // 2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc ... state UP mode DEFAULT ... link/ether 52:54:00:12:34:56 brd ...
        let mut parts = line.splitn(3, ": ");
        let (Some(_), Some(name), Some(rest)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let words: Vec<&str> = rest.split_whitespace().collect();
        let after = |k: &str| words.iter().position(|w| *w == k).and_then(|i| words.get(i + 1)).map(|s| sanitize(s)).unwrap_or_default();
        let mac = words.iter().position(|w| w.starts_with("link/")).and_then(|i| words.get(i + 1)).map(|s| sanitize(s)).unwrap_or_default();
        // A VLAN or veth shows as name@parent; the name is the part before the @.
        by_name.push(Iface { name: sanitize(name.split('@').next().unwrap_or(name)), state: after("state"), mtu: after("mtu"), mac, ..Default::default() });
    }
    for line in run(&["ip", "-o", "address", "show"]).out.lines() {
        // 2: eth0    inet 10.0.4.12/24 brd 10.0.4.255 scope global eth0\       valid_lft ...
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() >= 4 && (w[2] == "inet" || w[2] == "inet6") {
            let name = w[1].trim_end_matches(':');
            if let Some(i) = by_name.iter_mut().find(|i| i.name == name) {
                i.addrs.push(sanitize(w[3]));
            }
        }
    }
    by_name
}

/// The interfaces without the ip command: names, state, MAC and MTU from /sys/class/net, and the
/// addresses from getifaddrs(3) (netmasks turned into prefix lengths).
fn interfaces_sys() -> Vec<Iface> {
    let mut list: Vec<Iface> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let f = |x: &str| read_trim(&format!("/sys/class/net/{name}/{x}"));
            Iface { state: f("operstate").to_uppercase(), mac: f("address"), mtu: f("mtu"), name: sanitize(&name), ..Default::default() }
        })
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    for (name, addr) in getifaddrs() {
        if let Some(i) = list.iter_mut().find(|i| i.name == name) {
            i.addrs.push(addr);
        }
    }
    list
}

/// Every interface address as (interface, "address/prefix"), from getifaddrs(3).
fn getifaddrs() -> Vec<(String, String)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list it allocates; it is walked read-only below and
    // freed once with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list getifaddrs returned, not yet freed.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated string owned by the list.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
        // SAFETY: ifa_addr is non-null; its family says which sockaddr it is.
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        // prefix length: the number of 1 bits in the netmask
        let bits = |mask: &[u8]| mask.iter().map(|b| b.count_ones()).sum::<u32>();
        if family == libc::AF_INET {
            // SAFETY: an AF_INET address is a sockaddr_in, and so is its netmask when present.
            let a = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            let prefix = if ifa.ifa_netmask.is_null() { 32 } else { bits(&unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) }.sin_addr.s_addr.to_ne_bytes()) };
            out.push((name, format!("{ip}/{prefix}")));
        } else if family == libc::AF_INET6 {
            // SAFETY: an AF_INET6 address is a sockaddr_in6, and so is its netmask when present.
            let a = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            let prefix = if ifa.ifa_netmask.is_null() { 128 } else { bits(&unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) }.sin6_addr.s6_addr) };
            out.push((name, format!("{ip}/{prefix}")));
        }
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// IPv4 then IPv6 routes, one line each in `ip route` style (destination, via, dev, proto,
/// src, metric), from JSON or the plain text.
pub fn routes() -> Vec<String> {
    let mut out = Vec::new();
    for fam in ["-4", "-6"] {
        let o = run(&["ip", "-j", fam, "route", "show"]);
        match serde_json::from_str::<Vec<Value>>(&o.out) {
            Ok(v) if o.ok() => out.extend(v.iter().map(|r| {
                let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("");
                let mut line = s("dst").to_string();
                for (k, label) in [("gateway", "via"), ("dev", "dev"), ("protocol", "proto"), ("prefsrc", "src")] {
                    if !s(k).is_empty() {
                        line.push_str(&format!(" {label} {}", s(k)));
                    }
                }
                if let Some(m) = r.get("metric").and_then(Value::as_u64) {
                    line.push_str(&format!(" metric {m}"));
                }
                sanitize(&line)
            })),
            _ => out.extend(sanitize_lines(&run(&["ip", fam, "route", "show"]).out)),
        }
    }
    out
}

/// The resolver settings from /etc/resolv.conf. When they point at systemd-resolved's stub
/// (127.0.0.53), the real upstream servers come from resolvectl.
pub fn dns() -> Vec<String> {
    let mut out: Vec<String> = read("/etc/resolv.conf")
        .lines()
        .filter(|l| l.starts_with("nameserver") || l.starts_with("search") || l.starts_with("domain"))
        .map(sanitize)
        .collect();
    if out.iter().any(|l| l.contains("127.0.0.53")) {
        let o = run(&["resolvectl", "dns"]);
        if o.ok() {
            out.push("systemd-resolved upstream servers:".into());
            // resolvectl dns prints "Global: ..." and "Link 2 (eth0): ..." lines; those without servers
            // are dropped.
            out.extend(o.out.lines().filter(|l| l.contains(':') && l.split(':').nth(1).is_some_and(|v| !v.trim().is_empty())).map(|l| format!("  {}", sanitize(l.trim()))));
        }
    }
    out
}

/// A socket with the process that holds it.
#[derive(Clone, Debug)]
pub struct Listener {
    /// tcp, tcp6, udp or udp6.
    pub proto: String,
    /// The local address:port.
    pub local: String,
    /// The remote address:port.
    pub remote: String,
    /// The TCP state, or UNCONN/ESTAB for UDP.
    pub state: String,
    /// "pid/name"; "? (run as root)" when another user's process holds it; "-" for a socket that
    /// no process holds (inode 0, as in TIME-WAIT).
    pub process: String,
    /// The local port.
    pub port: u16,
    /// Bound to something other than loopback: other machines can reach it unless a firewall stops
    /// them.
    pub exposed: bool,
}

/// Listening sockets (or, with false, all the others: connected and closing ones) with the
/// process holding each, sorted by port.
pub fn sockets(listening_only: bool) -> Vec<Listener> {
    let owners = proc::socket_owners();
    let mut v: Vec<Listener> = proc::sockets()
        .into_iter()
        // For UDP, an unconnected socket (UNCONN) is the listening kind.
        .filter(|s| if listening_only { s.state == "LISTEN" || s.state == "UNCONN" } else { s.state != "LISTEN" && s.state != "UNCONN" })
        .map(|s| {
            let exposed = !(s.local.starts_with("127.") || s.local.starts_with("[::1]"));
            Listener {
                proto: s.proto.to_string(),
                process: owners.get(&s.inode).cloned().unwrap_or_else(|| if s.inode == 0 { "-".into() } else { "? (run as root)".into() }),
                local: s.local,
                remote: s.remote,
                state: s.state.to_string(),
                port: s.port,
                exposed,
            }
        })
        .collect();
    v.sort_by(|a, b| a.port.cmp(&b.port).then(a.proto.cmp(&b.proto)));
    // Several sockets on one address (SO_REUSEPORT workers, say) show as one line.
    v.dedup_by(|a, b| a.local == b.local && a.proto == b.proto && a.remote == b.remote);
    v
}

/// The firewall front-end in use and its status as text lines, for the Firewall tab.
pub fn firewall(family: Family) -> (String, Vec<String>) {
    match firewall_tool(family) {
        Some("ufw") => {
            let o = run(&["ufw", "status", "verbose"]);
            ("ufw".into(), if o.ok() { sanitize_lines(&o.out) } else { vec![o.reason()] })
        }
        Some("firewall-cmd") => {
            let state = run(&["firewall-cmd", "--state"]);
            let mut lines = vec![format!("state: {}", sanitize(state.out.trim()).if_empty(&state.reason()))];
            if state.ok() {
                lines.extend(sanitize_lines(&run(&["firewall-cmd", "--list-all"]).out));
            }
            ("firewalld".into(), lines)
        }
        Some(_) => {
            let o = run(&["nft", "list", "ruleset"]);
            if !o.ok() {
                return ("nftables".into(), vec![o.reason()]);
            }
            // A rough rule count: lines that start with a keyword and don't open a block.
            let rules = o.out.lines().filter(|l| l.trim_start().starts_with(|c: char| c.is_ascii_lowercase()) && !l.contains('{')).count();
            let mut lines = vec![format!("{} tables, about {rules} rules", o.out.matches("table ").count())];
            lines.extend(o.out.lines().take(200).map(sanitize));
            ("nftables".into(), lines)
        }
        None => ("none".into(), vec!["no firewall front-end found (ufw, firewalld or nft)".into()]),
    }
}

/// `s.if_empty(other)`: the string, or `other` when it is empty.
trait IfEmpty {
    /// The string, or `other` when it is empty.
    fn if_empty(self, other: &str) -> String;
}

impl IfEmpty for String {
    fn if_empty(self, other: &str) -> String {
        if self.is_empty() { other.to_string() } else { self }
    }
}

/// Per-interface rx/tx byte totals, for throughput deltas.
pub fn counters() -> HashMap<String, (u64, u64)> {
    proc::net_counters().into_iter().map(|(n, r, t)| (n, (r, t))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without the ip command: loopback from sysfs, with 127.0.0.1/8 from getifaddrs.
    #[test]
    fn interfaces_without_ip() {
        let l = interfaces_sys();
        let lo = l.iter().find(|i| i.name == "lo").expect("every Linux machine has lo");
        assert!(lo.addrs.iter().any(|a| a == "127.0.0.1/8"), "{:?}", lo.addrs);
    }
}
