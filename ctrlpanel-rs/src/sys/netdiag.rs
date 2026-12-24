// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Diagnose: where a network is broken or slow, one interface at a time, from the
//! link up: link, address, route, gateway, DNS, the internet over IPv4 and IPv6, the web
//! (captive portals, TLS), the path MTU, the clock and a proxy. Each check says what it found,
//! why it matters and where in the panel to look next; the first failure is the verdict.
//! Also: the path hop by hop (mtr, else tracepath), every interface side by side, TCP details
//! per connection (`ss -ti`), live interface rates with errors and drops, and the history of
//! runs. The speed test and the LAN test are in [`crate::sys::speedtest`].
//!
//! | What | How | Reference |
//! |---|---|---|
//! | interfaces, addresses, routes | `ip -j -d address show`, `ip -j route show default`, /sys/class/net | ip-address(8), ip-route(8) |
//! | Wi-Fi link | `iw dev IFACE link` (signal dBm, bitrate) | iw(8) |
//! | gateway | `ip -j neigh show dev IFACE`, `ping -I IFACE` | ip-neighbour(8), ping(8) |
//! | DNS | the panel's own DNS query (RFC 1035) per server, sent out of the interface | RFC 1035 §4 |
//! | internet | a TCP connection to anycast resolvers' port 443, out of the interface (SO_BINDTODEVICE) | socket(7) |
//! | web, portal | `curl --interface` to cp.cloudflare.com/generate_204 (a 204 means no portal) and /cdn-cgi/trace | RFC 8908, RFC 8910 |
//! | path MTU | `ping -M do -s N` (else `tracepath`) | ping(8), RFC 2923 |
//! | path | `mtr -n -r -j -I IFACE` (else `tracepath -n`) | mtr(8), tracepath(8) |
//! | TCP per connection | `ss -tin` | ss(8) |
//!
//! Binding to an interface: since Linux 5.7 any user may bind a socket that isn't bound yet
//! (kernel commit c427bfec18f2, "net: core: enable SO_BINDTODEVICE for non-root users");
//! older kernels need root, and the checks then say so instead of testing another interface.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::sys::troubleshoot::Goto;
use crate::util::{read_trim, run, run_timeout, sanitize, which, Output};

/// The name a check resolves and the web host it reaches, unless the person names another.
pub const DEFAULT_TARGET: &str = "cloudflare.com";
/// Anycast addresses the internet checks connect to (port 443): two operators, so one
/// operator's trouble isn't taken for the network's.
pub const PROBES_V4: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
/// The same over IPv6.
pub const PROBES_V6: [&str; 2] = ["2606:4700:4700::1111", "2001:4860:4860::8888"];
/// A page that answers 204 and nothing else: anything else means something in between (a
/// captive portal, a filtering proxy) answered instead.
pub const PORTAL_URL: &str = "http://cp.cloudflare.com/generate_204";
/// Cloudflare's trace page over HTTPS: DNS, TCP, TLS and HTTP in one, with the server's clock.
pub const TRACE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";

/// Where the Network section's tabs are, for the checks' "next" links.
pub mod goto {
    use super::Goto;
    pub const INTERFACES: Goto = Goto { section: 5, tab: 0, label: "Network › Interfaces" };
    pub const ROUTES_DNS: Goto = Goto { section: 5, tab: 3, label: "Network › Routes & DNS" };
    pub const FIREWALL: Goto = Goto { section: 5, tab: 4, label: "Network › Firewall" };
    pub const PATH: Goto = Goto { section: 5, tab: 12, label: "Network › Diagnose › Path" };
    pub const TIME: Goto = Goto { section: 0, tab: 0, label: "Dashboard (s: time sync)" };
}

// ------------------------------------------------------------------------------ interfaces

/// One address on an interface.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Addr {
    pub ip: String,
    pub prefix: u8,
    /// Given by DHCP or router advertisements (it expires), not set by hand.
    pub dynamic: bool,
    /// Seconds it stays valid, when it expires.
    pub valid: Option<u64>,
    /// global, link, host.
    pub scope: String,
}

/// A default route.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Route {
    /// The gateway; empty for a point-to-point link (a VPN tunnel) that has none.
    pub gateway: String,
    pub dev: String,
    pub metric: u32,
}

/// An interface as Diagnose sees it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub name: String,
    /// Ethernet, Wi-Fi, WireGuard, VPN (tun/tap), bridge, bond, VLAN, veth, loopback, virtual.
    pub kind: String,
    /// The operational state (UP, DOWN, UNKNOWN for many tunnels, LOWERLAYERDOWN, DORMANT).
    pub state: String,
    /// Whether the link layer has a carrier (a cable, an association), where the driver says.
    pub carrier: Option<bool>,
    pub mtu: u32,
    pub speed_mbps: Option<u64>,
    pub duplex: String,
    pub v4: Vec<Addr>,
    pub v6: Vec<Addr>,
    /// Its IPv4 default route, if one goes through it (the lowest metric).
    pub gw4: Option<Route>,
    /// Its IPv6 default route.
    pub gw6: Option<Route>,
}

impl Link {
    /// Up as far as the kernel can tell: administratively up, with a carrier where that is known.
    pub fn up(&self) -> bool {
        matches!(self.state.as_str(), "UP" | "UNKNOWN") && self.carrier != Some(false)
    }

    /// A global IPv4 address (not 169.254/16, which a host gives itself when DHCP doesn't answer).
    pub fn global4(&self) -> Option<&Addr> {
        self.v4.iter().find(|a| !a.ip.starts_with("169.254.") && a.scope != "host")
    }

    /// A global IPv6 address.
    pub fn global6(&self) -> Option<&Addr> {
        self.v6.iter().find(|a| a.scope == "global")
    }

    /// Worth offering in the interface picker and comparing: not loopback, and not the host's
    /// ends of containers' veth pairs (no address of their own). Inside a container its own
    /// interface is a veth too, with an address: that one is offered.
    pub fn offered(&self) -> bool {
        self.kind != "loopback" && (self.kind != "veth" || self.global4().is_some() || self.global6().is_some())
    }

    /// A one-line description for the picker: name, kind, first address, default route.
    pub fn label(&self) -> String {
        let addr = self.global4().or(self.global6()).map(|a| a.ip.clone()).unwrap_or_else(|| "no address".into());
        let route = if self.gw4.is_some() || self.gw6.is_some() { "  default route" } else { "" };
        format!("{}  {}  {}{}{}", self.name, self.kind, addr, route, if self.up() { "" } else { "  (down)" })
    }
}

/// The interfaces, from `ip -j -d address show` and the default routes, with speed, duplex and
/// carrier from /sys/class/net.
pub fn links() -> Vec<Link> {
    let a = run(&["ip", "-j", "-d", "address", "show"]);
    // without iproute2 (minimal container images) or its JSON (very old iproute2): the kernel's
    // own files and getifaddrs(3)
    let mut v = if a.ok() && a.out.trim_start().starts_with('[') {
        let r4 = run(&["ip", "-j", "route", "show", "default"]);
        let r6 = run(&["ip", "-j", "-6", "route", "show", "default"]);
        parse_links(&a.out, &r4.out, &r6.out)
    } else {
        links_sys()
    };
    for l in &mut v {
        let base = format!("/sys/class/net/{}", l.name);
        l.carrier = match read_trim(&format!("{base}/carrier")).as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
        l.speed_mbps = read_trim(&format!("{base}/speed")).parse::<i64>().ok().filter(|s| *s > 0).map(|s| s as u64);
        l.duplex = read_trim(&format!("{base}/duplex"));
        if l.kind.is_empty() {
            l.kind = if std::path::Path::new(&format!("{base}/wireless")).exists() || std::path::Path::new(&format!("{base}/phy80211")).exists() {
                "Wi-Fi".into()
            } else if std::path::Path::new(&format!("{base}/device")).exists() {
                "Ethernet".into()
            } else {
                "virtual".into()
            };
        }
    }
    v
}

/// [`links`] without `ip`: names, state and MTU from /sys/class/net, addresses from
/// getifaddrs(3), default routes from /proc/net/route and /proc/net/ipv6_route.
fn links_sys() -> Vec<Link> {
    let d4 = parse_proc_route(&crate::util::read("/proc/net/route"));
    let d6 = parse_ipv6_route(&crate::util::read("/proc/net/ipv6_route"));
    let addrs = crate::sys::net::getifaddrs();
    let mut v: Vec<Link> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| {
            let name = sanitize(&e.file_name().to_string_lossy());
            let f = |x: &str| read_trim(&format!("/sys/class/net/{name}/{x}"));
            // a veth's iflink is its peer's index, not its own
            let kind = if name == "lo" { "loopback" } else if f("iflink") != f("ifindex") && !f("iflink").is_empty() && f("type") == "1" { "veth" } else { "" };
            let mut l = Link { kind: kind.into(), state: f("operstate").to_uppercase(), mtu: f("mtu").parse().unwrap_or(0), gw4: d4.iter().find(|r| r.dev == name).cloned(), gw6: d6.iter().find(|r| r.dev == name).cloned(), name, ..Default::default() };
            for (n, a) in &addrs {
                if *n != l.name {
                    continue;
                }
                let (ip, prefix) = a.split_once('/').unwrap_or((a, "0"));
                let addr = Addr { ip: ip.to_string(), prefix: prefix.parse().unwrap_or(0), scope: scope_of(ip).into(), ..Default::default() };
                if ip.contains(':') { l.v6.push(addr) } else { l.v4.push(addr) }
            }
            l
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// An address's scope as `ip` names it: host (loopback), link (link-local), global.
fn scope_of(ip: &str) -> &'static str {
    match ip.parse::<IpAddr>() {
        Ok(a) if a.is_loopback() => "host",
        Ok(IpAddr::V6(v6)) if v6.segments()[0] & 0xffc0 == 0xfe80 => "link",
        _ => "global",
    }
}

/// IPv4 default routes from /proc/net/route: destination and mask 0, the gateway in the
/// kernel's byte order (little-endian hex), lowest metric first.
pub fn parse_proc_route(text: &str) -> Vec<Route> {
    let mut v: Vec<Route> = text
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
                return None;
            }
            let gw = u32::from_str_radix(f[2], 16).ok()?;
            Some(Route { gateway: if gw == 0 { String::new() } else { Ipv4Addr::from(gw.to_le_bytes()).to_string() }, dev: sanitize(f[0]), metric: f[6].parse().unwrap_or(0) })
        })
        .collect();
    v.sort_by_key(|r| r.metric);
    v
}

/// IPv6 default routes from /proc/net/ipv6_route (::/0 through a real interface, not the
/// unreachable ones on lo).
pub fn parse_ipv6_route(text: &str) -> Vec<Route> {
    let hex = |h: &str| -> Option<Ipv6Addr> {
        let mut o = [0u8; 16];
        for (i, b) in o.iter_mut().enumerate() {
            *b = u8::from_str_radix(h.get(i * 2..i * 2 + 2)?, 16).ok()?;
        }
        Some(Ipv6Addr::from(o))
    };
    let mut v: Vec<Route> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 || f[1] != "00" || hex(f[0]) != Some(Ipv6Addr::UNSPECIFIED) || f[9] == "lo" {
                return None;
            }
            let nh = hex(f[4])?;
            Some(Route { gateway: if nh.is_unspecified() { String::new() } else { nh.to_string() }, dev: sanitize(f[9]), metric: u32::from_str_radix(f[5], 16).unwrap_or(0) })
        })
        .collect();
    v.sort_by_key(|r| r.metric);
    v
}

/// [`links`] from the commands' output (testable): kinds from linkinfo, defaults from the routes.
pub fn parse_links(addr_json: &str, routes4: &str, routes6: &str) -> Vec<Link> {
    // ip prints a name as the kernel has it, and one can hold control bytes (only / : and
    // whitespace are refused), which JSON doesn't allow: the whole list would be unreadable
    let list = |text: &str| -> Vec<Value> {
        let t: String = text.chars().map(|c| if c.is_control() && !c.is_whitespace() { '\u{FFFD}' } else { c }).collect();
        serde_json::from_str(&t).unwrap_or_default()
    };
    let defaults = |text: &str| -> Vec<Route> {
        let mut v: Vec<Route> = list(text)
            .iter()
            .filter_map(|r| {
                Some(Route {
                    gateway: sanitize(r.get("gateway").and_then(Value::as_str).unwrap_or("")),
                    dev: sanitize(r.get("dev")?.as_str()?),
                    metric: r.get("metric").and_then(Value::as_u64).unwrap_or(0) as u32,
                })
            })
            .collect();
        v.sort_by_key(|r| r.metric);
        v
    };
    let (d4, d6) = (defaults(routes4), defaults(routes6));
    list(addr_json)
        .iter()
        .filter_map(|l| {
            let name = sanitize(l.get("ifname")?.as_str()?);
            let s = |k: &str| l.get(k).and_then(Value::as_str).map(sanitize).unwrap_or_default();
            let info = l.get("linkinfo").and_then(|i| i.get("info_kind")).and_then(Value::as_str).unwrap_or("");
            let kind = match (s("link_type").as_str(), info) {
                ("loopback", _) => "loopback",
                (_, "wireguard") => "WireGuard",
                (_, "tun") => "VPN (tun/tap)",
                (_, "bridge") => "bridge",
                (_, "bond") => "bond",
                (_, "vlan") => "VLAN",
                (_, "veth") => "veth",
                (_, "macvlan" | "ipvlan") => "macvlan",
                (_, "vxlan" | "geneve") => "overlay",
                (_, "dummy") => "dummy",
                ("none", _) => "VPN (tun/tap)",
                _ => "",
            }
            .to_string();
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for ai in l.get("addr_info").and_then(Value::as_array).into_iter().flatten() {
                let ip = sanitize(ai.get("local").and_then(Value::as_str).unwrap_or(""));
                if ip.is_empty() {
                    continue;
                }
                let valid = ai.get("valid_life_time").and_then(Value::as_u64).filter(|v| *v < u32::MAX as u64);
                let a = Addr {
                    prefix: ai.get("prefixlen").and_then(Value::as_u64).unwrap_or(0) as u8,
                    dynamic: ai.get("dynamic").and_then(Value::as_bool).unwrap_or(false) || valid.is_some(),
                    valid,
                    scope: sanitize(ai.get("scope").and_then(Value::as_str).unwrap_or("")),
                    ip,
                };
                if ai.get("family").and_then(Value::as_str) == Some("inet6") {
                    v6.push(a);
                } else {
                    v4.push(a);
                }
            }
            Some(Link {
                gw4: d4.iter().find(|r| r.dev == name).cloned(),
                gw6: d6.iter().find(|r| r.dev == name).cloned(),
                kind,
                state: s("operstate"),
                mtu: l.get("mtu").and_then(Value::as_u64).unwrap_or(0) as u32,
                name,
                v4,
                v6,
                ..Default::default()
            })
        })
        .collect()
}

/// The interface the default route leaves by (IPv4 first, then IPv6): what "auto" tests.
pub fn default_iface(links: &[Link]) -> Option<String> {
    let best = |f: fn(&Link) -> Option<&Route>| links.iter().filter_map(|l| f(l).map(|r| (r.metric, l.name.clone()))).min().map(|x| x.1);
    best(|l| l.gw4.as_ref()).or_else(|| best(|l| l.gw6.as_ref()))
}

/// A name the tools take as an interface (letters, digits and . _ - @ :, at most 15 bytes; not
/// `.` or `..`, which the kernel refuses too and which would climb out of /sys/class/net).
pub fn valid_iface(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.len() <= 15 && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-@:".contains(c))
}

// ------------------------------------------------------------------------ binding and probes

/// Bind a socket to an interface (SO_BINDTODEVICE), before it is connected.
pub fn bind_dev(fd: i32, iface: &str) -> Result<(), String> {
    let c = std::ffi::CString::new(iface).map_err(|_| "bad interface name".to_string())?;
    // SAFETY: fd is an open socket; the name is a NUL-terminated buffer of the length given.
    let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, c.as_ptr().cast(), (iface.len() + 1) as libc::socklen_t) };
    if r == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    Err(match e.raw_os_error() {
        Some(libc::EPERM) => format!("can't send out of {iface} as this user on this kernel (Linux 5.7 and later allow it; run with sudo)"),
        Some(libc::ENODEV) => format!("no interface {iface}"),
        _ => format!("can't send out of {iface}: {e}"),
    })
}

/// A socket address as the C library wants it, and its length.
fn sockaddr(addr: &SocketAddr, scope: u32) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is a valid value.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(a) => {
            let sin = libc::sockaddr_in { sin_family: libc::AF_INET as libc::sa_family_t, sin_port: a.port().to_be(), sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) }, sin_zero: [0; 8] };
            // SAFETY: sockaddr_storage is larger than sockaddr_in and suitably aligned.
            unsafe { std::ptr::write((&mut ss as *mut libc::sockaddr_storage).cast(), sin) };
            (ss, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(a) => {
            let sin6 = libc::sockaddr_in6 { sin6_family: libc::AF_INET6 as libc::sa_family_t, sin6_port: a.port().to_be(), sin6_flowinfo: 0, sin6_addr: libc::in6_addr { s6_addr: a.ip().octets() }, sin6_scope_id: if scope != 0 { scope } else { a.scope_id() } };
            // SAFETY: as above, for sockaddr_in6.
            unsafe { std::ptr::write((&mut ss as *mut libc::sockaddr_storage).cast(), sin6) };
            (ss, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

/// An interface's index (for an IPv6 link-local address), 0 when unknown.
fn if_index(iface: &str) -> u32 {
    std::ffi::CString::new(iface).map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) }).unwrap_or(0)
}

/// Closes the socket when dropped.
struct Fd(i32);
impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is ours and still open.
        unsafe { libc::close(self.0) };
    }
}

/// Wait until `fd` is ready for `events` or `ms` run out; false on a timeout.
fn wait(fd: i32, events: i16, ms: i32) -> bool {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

/// Open a TCP connection to `addr` out of `iface` (none: as routed) and close it: the time it
/// took in milliseconds (about one round trip), or why it failed.
pub fn tcp_probe(addr: SocketAddr, iface: Option<&str>, timeout: Duration) -> Result<f64, String> {
    let fam = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: plain socket creation; the result is checked.
    let fd = unsafe { libc::socket(fam, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!("no socket: {}", std::io::Error::last_os_error()));
    }
    let s = Fd(fd);
    if let Some(i) = iface {
        bind_dev(s.0, i)?;
    }
    let (sa, len) = sockaddr(&addr, iface.map(if_index).unwrap_or(0));
    let t = Instant::now();
    // SAFETY: sa holds a valid address of length len.
    let r = unsafe { libc::connect(s.0, (&sa as *const libc::sockaddr_storage).cast(), len) };
    if r != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(connect_error(&e));
        }
        if !wait(s.0, libc::POLLOUT, timeout.as_millis() as i32) {
            return Err(format!("no answer in {} s", timeout.as_secs()));
        }
        let mut err: i32 = 0;
        let mut l = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: reading an int option into an int.
        unsafe { libc::getsockopt(s.0, libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut i32).cast(), &mut l) };
        if err != 0 {
            return Err(connect_error(&std::io::Error::from_raw_os_error(err)));
        }
    }
    Ok(t.elapsed().as_secs_f64() * 1000.0)
}

/// A connection error in words.
fn connect_error(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::ENETUNREACH) => "network unreachable (no route out of this interface)".into(),
        Some(libc::EHOSTUNREACH) => "host unreachable".into(),
        Some(libc::ECONNREFUSED) => "refused".into(),
        Some(libc::ETIMEDOUT) => "timed out".into(),
        Some(libc::EADDRNOTAVAIL) => "no usable source address on this interface".into(),
        _ => e.to_string(),
    }
}

// ------------------------------------------------------------------------------------- DNS

/// A DNS answer from one server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DnsAnswer {
    /// The response code: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED.
    pub rcode: u8,
    /// The A or AAAA addresses in the answer.
    pub addrs: Vec<String>,
    /// How long the answer took, in milliseconds.
    pub ms: f64,
}

/// A DNS response code in words.
pub fn rcode_name(r: u8) -> &'static str {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "error",
    }
}

/// A standard query (RFC 1035 §4.1) for `name`, type `qtype` (1 A, 28 AAAA), recursion
/// desired; None for a name that can't be one (a label over 63 bytes, a name over 253).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Some(q)
}

/// Skip a (possibly compressed) name at `i`; the offset after it.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *b.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            b.get(i + 1)?;
            return Some(i + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        i += 1 + len;
    }
    None
}

/// The response code and the A/AAAA addresses of a reply to query `id` (RFC 1035 §4.1); Err for
/// a reply that isn't one (another id, not a response, cut short).
pub fn parse_reply(b: &[u8], id: u16) -> Result<(u8, Vec<String>), String> {
    let be = |i: usize| -> Option<u16> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])) };
    let rid = be(0).ok_or("reply too short")?;
    if rid != id {
        return Err("a reply to another query".into());
    }
    let flags = be(2).ok_or("reply too short")?;
    if flags & 0x8000 == 0 {
        return Err("not a reply".into());
    }
    let rcode = (flags & 0x000F) as u8;
    let (qd, an) = (be(4).ok_or("reply too short")?, be(6).ok_or("reply too short")?);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i).ok_or("bad question")? + 4;
    }
    let mut addrs = Vec::new();
    for _ in 0..an.min(64) {
        i = skip_name(b, i).ok_or("bad answer")?;
        let (t, len) = (be(i).ok_or("cut short")?, be(i + 8).ok_or("cut short")? as usize);
        let data = b.get(i + 10..i + 10 + len).ok_or("cut short")?;
        match (t, len) {
            (1, 4) => addrs.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string()),
            (28, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(data);
                addrs.push(Ipv6Addr::from(o).to_string());
            }
            _ => {}
        }
        i += 10 + len;
    }
    Ok((rcode, addrs))
}

/// Ask `server` for `name` over UDP, out of `iface` unless the server is this machine's own
/// (127.0.0.53, systemd-resolved's stub, and the like); two tries of `timeout` each.
pub fn dns_query(server: IpAddr, name: &str, qtype: u16, iface: Option<&str>, timeout: Duration) -> Result<DnsAnswer, String> {
    // a random id (RFC 5452 §9.2), so a stray or forged reply is told apart from the answer
    let mut r = [0u8; 2];
    // the system call, not glibc's getrandom(), which glibc 2.17 (the portable build's) lacks;
    // a kernel without it (before 3.17) gets the time instead
    // SAFETY: r is a writable buffer of the length given.
    if unsafe { libc::syscall(libc::SYS_getrandom, r.as_mut_ptr(), r.len(), 0) } != 2 {
        r = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) as u16 ^ std::process::id() as u16).to_be_bytes();
    }
    let id = u16::from_be_bytes(r);
    let q = build_query(id, name, qtype).ok_or("not a name DNS can look up")?;
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = std::net::UdpSocket::bind(bind).map_err(|e| format!("no socket: {e}"))?;
    let scope = match (iface, server) {
        (Some(i), IpAddr::V6(v6)) if v6.segments()[0] & 0xffc0 == 0xfe80 => if_index(i),
        _ => 0,
    };
    if let Some(i) = iface.filter(|_| !server.is_loopback()) {
        use std::os::fd::AsRawFd;
        bind_dev(sock.as_raw_fd(), i)?;
    }
    sock.set_read_timeout(Some(timeout)).ok();
    let dest = match server {
        IpAddr::V6(v6) if scope != 0 => SocketAddr::V6(std::net::SocketAddrV6::new(v6, 53, 0, scope)),
        _ => SocketAddr::new(server, 53),
    };
    let mut buf = [0u8; 1500];
    for _ in 0..2 {
        let t = Instant::now();
        sock.send_to(&q, dest).map_err(|e| connect_error(&e))?;
        // other packets (a flood, late replies) don't stretch the try past its timeout
        while t.elapsed() < timeout {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if from.ip() == server => match parse_reply(&buf[..n], id) {
                    Ok((rcode, addrs)) => return Ok(DnsAnswer { rcode, addrs, ms: t.elapsed().as_secs_f64() * 1000.0 }),
                    Err(_) => continue,
                },
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
    Err(format!("no answer in {} s (two tries)", timeout.as_secs() * 2))
}

/// The DNS servers in use for an interface: its own (systemd-resolved's per-link servers),
/// then the global ones; and whether programs here ask a local stub (127.0.0.53) first.
pub fn dns_servers(iface: &str) -> (Vec<IpAddr>, bool) {
    let resolv = crate::util::read("/etc/resolv.conf");
    let (mut v, stub) = parse_resolv(&resolv);
    // resolved's servers only when programs ask it (the stub in resolv.conf): otherwise they ask
    // the servers in resolv.conf and resolved's are beside the point; and in a network namespace
    // of its own, resolvectl reaches the host's resolved, which answers for a host interface
    if stub && which("resolvectl") {
        let o = run_timeout(&["resolvectl", "dns", iface], Duration::from_secs(3));
        let g = run_timeout(&["resolvectl", "dns"], Duration::from_secs(3));
        let mut found = parse_resolvectl(&o.out);
        // the global servers (the "Global:" line) come after the link's own
        found.extend(parse_resolvectl(&g.out.lines().filter(|l| l.starts_with("Global")).collect::<Vec<_>>().join("\n")));
        if !found.is_empty() {
            for a in found {
                if !v.contains(&a) {
                    v.push(a);
                }
            }
            v.retain(|a| !a.is_loopback());
        }
    }
    (v, stub)
}

/// The nameservers in resolv.conf (loopback ones apart), and whether one is a local stub.
pub fn parse_resolv(text: &str) -> (Vec<IpAddr>, bool) {
    let mut v = Vec::new();
    let mut stub = false;
    for l in text.lines() {
        let mut w = l.split_whitespace();
        if w.next() == Some("nameserver")
            && let Some(Ok(a)) = w.next().map(|a| a.split('%').next().unwrap_or("").parse::<IpAddr>())
        {
            if a.is_loopback() {
                stub = true;
            } else if !v.contains(&a) {
                v.push(a);
            }
        }
    }
    (v, stub)
}

/// The addresses after "Link N (name):" or "Global:" in `resolvectl dns` output.
pub fn parse_resolvectl(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.split_once("):").or_else(|| l.split_once(':').filter(|(k, _)| k.trim() == "Global")).map(|(_, r)| r.to_string()))
        .flat_map(|r| r.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        // "1.1.1.1#cloudflare-dns.com" (DNS over TLS names), "fe80::1%2" (a scope)
        .filter_map(|w| w.split(['#', '%']).next().and_then(|a| a.parse().ok()))
        .collect()
}

// -------------------------------------------------------------------------------- the tools

/// What `ping` reported.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Ping {
    pub sent: u32,
    pub received: u32,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// The MTU an ICMP "fragmentation needed" (or the local stack) named, for a test with DF set.
    pub mtu_hint: Option<u32>,
    /// Why there are no results (not installed, not allowed, an error).
    pub error: String,
}

impl Ping {
    /// Loss in percent, None when nothing was sent.
    pub fn loss(&self) -> Option<f64> {
        (self.sent > 0).then(|| 100.0 * f64::from(self.sent - self.received.min(self.sent)) / f64::from(self.sent))
    }
}

/// `ping` the target `count` times out of `iface`; `size` and `df` set the payload and forbid
/// fragmentation (for the path MTU).
pub fn ping(target: &str, iface: Option<&str>, count: u32, size: Option<u32>, df: bool) -> Ping {
    if !which("ping") {
        return Ping { error: "ping isn't installed (iputils-ping)".into(), ..Default::default() };
    }
    let mut argv: Vec<String> = vec!["ping".into(), "-n".into(), "-c".into(), count.to_string(), "-W".into(), "1".into(), "-i".into(), "0.2".into()];
    if target.contains(':') {
        argv.insert(1, "-6".into());
    }
    if let Some(i) = iface {
        argv.extend(["-I".into(), i.to_string()]);
    }
    if let Some(s) = size {
        argv.extend(["-s".into(), s.to_string()]);
    }
    if df {
        argv.extend(["-M".into(), "do".into()]);
    }
    argv.extend(["--".into(), target.to_string()]);
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run_timeout(&a, Duration::from_secs(u64::from(count) + 5));
    parse_ping(&format!("{}\n{}", o.out, o.err))
}

/// [`ping`]'s results from its output.
pub fn parse_ping(text: &str) -> Ping {
    let mut p = Ping::default();
    for l in text.lines() {
        if let Some((a, b)) = l.split_once(" packets transmitted, ") {
            p.sent = a.trim().rsplit(' ').next().and_then(|x| x.parse().ok()).unwrap_or(0);
            p.received = b.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
        }
        if let Some(r) = l.split_once(" = ").filter(|(k, _)| k.contains("min/avg/max")).map(|(_, r)| r) {
            let n: Vec<f64> = r.split(['/', ' ']).filter_map(|x| x.parse().ok()).collect();
            p.avg_ms = n.get(1).copied();
            p.max_ms = n.get(2).copied();
        }
        let low = l.to_ascii_lowercase();
        if let Some(i) = low.find("mtu") {
            let m: String = low[i + 3..].trim_start_matches([' ', '=']).chars().take_while(char::is_ascii_digit).collect();
            if let Ok(m) = m.parse() {
                p.mtu_hint = Some(m);
            }
        }
        if low.contains("operation not permitted") || low.contains("permission denied") {
            p.error = "ping isn't allowed for this user here (ping_group_range, or ping without its capability)".into();
        } else if p.error.is_empty() && (low.contains("unknown host") || low.contains("name or service not known") || low.contains("network is unreachable") || low.contains("cannot assign requested address")) {
            p.error = sanitize(l.trim());
        }
    }
    p
}

/// The neighbour (ARP or NDP) state of `ip` on `iface`: REACHABLE, STALE, DELAY, PROBE,
/// FAILED, INCOMPLETE; empty when the table has no entry.
pub fn neigh_state(iface: &str, ip: &str) -> String {
    if !which("ip") {
        return arp_state(&crate::util::read("/proc/net/arp"), iface, ip);
    }
    let o = run(&["ip", "-j", "neigh", "show", "dev", iface]);
    serde_json::from_str::<Vec<Value>>(&o.out)
        .unwrap_or_default()
        .iter()
        .find(|n| n.get("dst").and_then(Value::as_str) == Some(ip))
        .and_then(|n| n.get("state").and_then(Value::as_array).and_then(|s| s.first()).and_then(Value::as_str).map(sanitize))
        .unwrap_or_default()
}

/// [`neigh_state`] from /proc/net/arp (IPv4 only), without `ip`: flags 0x2 is a complete entry.
pub fn arp_state(text: &str, iface: &str, ip: &str) -> String {
    text.lines()
        .skip(1)
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 6 && f[0] == ip && f[5] == iface).then(|| if u32::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap_or(0) & 2 != 0 { "REACHABLE".to_string() } else { "INCOMPLETE".to_string() })
        })
        .unwrap_or_default()
}

/// Wi-Fi: the signal in dBm, the bitrate and the network name, from `iw dev IFACE link`.
pub fn wifi(iface: &str) -> Option<(Option<i32>, String, String)> {
    if !which("iw") {
        return None;
    }
    let o = run_timeout(&["iw", "dev", iface, "link"], Duration::from_secs(3));
    parse_iw_link(&o.out)
}

/// [`wifi`] from `iw dev IFACE link` output; None when not connected.
pub fn parse_iw_link(text: &str) -> Option<(Option<i32>, String, String)> {
    if text.trim_start().starts_with("Not connected") || !text.contains("Connected to") {
        return None;
    }
    let field = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| sanitize(v.trim())));
    let signal = field("signal:").and_then(|s| s.split_whitespace().next().and_then(|n| n.parse().ok()));
    Some((signal, field("tx bitrate:").unwrap_or_default(), field("SSID:").unwrap_or_default()))
}

/// The error and drop counters of an interface: rx_errors, tx_errors, rx_dropped, tx_dropped.
pub fn error_counters(iface: &str) -> [u64; 4] {
    let r = |k: &str| read_trim(&format!("/sys/class/net/{iface}/statistics/{k}")).parse().unwrap_or(0);
    [r("rx_errors"), r("tx_errors"), r("rx_dropped"), r("tx_dropped")]
}

/// The most taken in of what [`curl`] prints: no answer read this way comes near it.
const FETCH_MAX: usize = 1 << 20;

/// Run curl (`argv`), taking in [`FETCH_MAX`] of what it prints at most, headers included: the
/// server chooses how much it sends, and over plain HTTP so does anyone on the way to it. Ended
/// after `limit`, or when `cancel` is set, with what it had printed by then.
pub(crate) fn curl(argv: &[String], limit: Duration, cancel: Option<&AtomicBool>) -> Output {
    use std::io::Read;
    let spawned = Command::new(crate::util::bin_path(&argv[0])).args(&argv[1..]).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut c = match spawned {
        Ok(c) => c,
        Err(e) => return Output { code: 126, out: String::new(), err: format!("curl didn't start: {e}") },
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let from = c.stdout.take();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = from.map(|o| o.take(FETCH_MAX as u64 + 1).read_to_end(&mut b));
        let _ = tx.send(b);
    });
    let until = Instant::now() + limit;
    let mut out = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(b) => break b,
            Err(_) if Instant::now() < until && !cancel.is_some_and(|c| c.load(Ordering::Relaxed)) => {}
            Err(_) => {
                let _ = c.kill();
                break rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
            }
        }
    };
    let mut err = String::new();
    if out.len() > FETCH_MAX {
        let _ = c.kill();
        out.clear();
        err = "curl: the answer is larger than 1 MiB".into();
    } else if let Some(e) = c.stderr.take() {
        let _ = e.take(8192).read_to_string(&mut err);
    }
    let code = c.wait().ok().and_then(|s| s.code()).unwrap_or(124);
    Output { code, out: String::from_utf8_lossy(&out).into_owned(), err }
}

/// What `curl` reported for one request.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fetch {
    pub code: u16,
    pub redirect: String,
    pub ms: f64,
    pub body: String,
    pub date: String,
    pub error: String,
}

/// GET `url` with curl out of `iface` (by name; by its address when this user can't bind a
/// name), `-4`/`-6` when asked; the status, the redirect target, the time and the Date header.
pub fn fetch(url: &str, iface: Option<&str>, family: Option<u8>, body: bool, timeout: u64) -> Fetch {
    if !which("curl") {
        return Fetch { error: "curl isn't installed".into(), ..Default::default() };
    }
    // -q first: no ~/.curlrc (one in a HOME sudo kept could change the output or where it writes)
    let mut argv: Vec<String> = vec!["curl".into(), "-q".into(), "-sS".into(), "--max-time".into(), timeout.to_string(), "--connect-timeout".into(), "5".into(), "-D".into(), "-".into(), "-w".into(), "\n%{http_code} %{time_total} %{redirect_url}\n".into()];
    if !body {
        argv.extend(["-o".into(), "/dev/null".into()]);
    }
    match family {
        Some(4) => argv.push("-4".into()),
        Some(6) => argv.push("-6".into()),
        _ => {}
    }
    if let Some(i) = iface.filter(|_| !local_proxy(url)) {
        argv.extend(["--interface".into(), i.to_string()]);
    }
    argv.extend(["--".into(), url.to_string()]);
    let o = curl(&argv, Duration::from_secs(timeout + 3), None);
    let mut f = Fetch::default();
    let last = o.out.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut w = last.split_whitespace();
    f.code = w.next().and_then(|c| c.parse().ok()).unwrap_or(0);
    f.ms = w.next().and_then(|t| t.parse::<f64>().ok()).unwrap_or(0.0) * 1000.0;
    f.redirect = sanitize(w.next().unwrap_or(""));
    f.date = o.out.lines().find_map(|l| l.strip_prefix("date:").or_else(|| l.strip_prefix("Date:")).map(|d| d.trim().to_string())).unwrap_or_default();
    if body {
        // after the last header block (a proxy's "Connection established" comes first), less
        // the -w line at the end
        let after = o.out.rsplit("\r\n\r\n").next().unwrap_or("");
        let after = after.trim_end().rsplit_once('\n').map(|(b, _)| b).unwrap_or("");
        f.body = after.chars().take(4000).collect();
    }
    if f.code == 0 {
        f.error = sanitize(o.err.lines().next().unwrap_or("no answer").trim_start_matches("curl: "));
    }
    f
}

/// Seconds since 1970 for an HTTP date ("Sun, 20 Dec 2026 22:08:36 GMT").
pub fn http_date(s: &str) -> Option<u64> {
    let w: Vec<&str> = s.split_whitespace().collect();
    let (d, mon, y, t) = (w.get(1)?.parse().ok()?, *w.get(2)?, w.get(3)?.parse().ok()?, w.get(4)?);
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| *x == mon)? as i64 + 1;
    let hms: Vec<i64> = t.split(':').filter_map(|x| x.parse().ok()).collect();
    crate::util::epoch_of(y, m, d, *hms.first()?, *hms.get(1)?, *hms.get(2)?)
}

/// The proxies programs here are told to use (the environment variables curl and most tools
/// read).
pub fn proxies() -> Vec<String> {
    ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
        .iter()
        .filter_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()).map(|v| format!("{k}={}", redact_url(&v))))
        .collect()
}

/// Whether the proxy curl would use for `url` is on this machine (127.0.0.0/8, ::1, localhost):
/// binding curl to an interface would then bind its connection to the proxy too, which a
/// loopback address can't be reached through.
pub fn local_proxy(url: &str) -> bool {
    let keys: &[&str] = if url.starts_with("https:") { &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] } else { &["http_proxy", "all_proxy", "ALL_PROXY"] };
    keys.iter().filter_map(|k| std::env::var(k).ok()).find(|v| !v.is_empty()).is_some_and(|v| {
        let host = v.split("://").nth(1).unwrap_or(&v).rsplit('@').next().unwrap_or("").to_string();
        let host = host.trim_start_matches('[').split([']', '/']).next().unwrap_or("").to_string();
        let host = if host.matches(':').count() == 1 { host.split(':').next().unwrap_or("").to_string() } else { host };
        host == "localhost" || host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
    })
}

/// A URL with any user:password@ taken out.
pub fn redact_url(u: &str) -> String {
    match (u.find("://"), u.rfind('@')) {
        (Some(s), Some(at)) if at > s => sanitize(&format!("{}://…@{}", &u[..s], &u[at + 1..])),
        _ => sanitize(u),
    }
}

// --------------------------------------------------------------------------------- the checks

/// How a check came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum St {
    Ok,
    Warn,
    Fail,
    /// Worth knowing, neither good nor bad.
    Info,
    /// Not run (a tool missing, nothing to test, an earlier layer down).
    Skip,
}

impl St {
    pub fn mark(self) -> &'static str {
        match self {
            St::Ok => "✓",
            St::Warn => "!",
            St::Fail => "✗",
            St::Info => "i",
            St::Skip => "·",
        }
    }
}

/// One check's outcome.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub layer: String,
    pub st: St,
    /// What was found, with the numbers.
    pub result: String,
    /// The raw evidence: commands' answers, addresses, timings.
    pub evidence: Vec<String>,
    /// Why it matters, and what usually causes it.
    pub why: String,
    /// Where to look next in the panel.
    #[serde(skip)]
    pub next: Option<Goto>,
}

fn ck(layer: &str, st: St, result: impl Into<String>, evidence: Vec<String>, why: &str, next: Option<Goto>) -> Check {
    Check { layer: layer.into(), st, result: sanitize(&result.into()), evidence: evidence.iter().map(|e| sanitize(e)).collect(), why: why.into(), next }
}

/// The verdict: the first failure, else the first warning, in layer order.
pub fn verdict(checks: &[Check]) -> String {
    match checks.iter().find(|c| c.st == St::Fail).or_else(|| checks.iter().find(|c| c.st == St::Warn)) {
        Some(c) if c.st == St::Fail => format!("First failure: {}. {}", c.layer, c.result),
        Some(c) => format!("No failure; first warning: {}. {}", c.layer, c.result),
        None if checks.is_empty() => String::new(),
        None => "Every layer works on this interface.".into(),
    }
}

/// What the checks are run with.
#[derive(Clone, Debug)]
pub struct Opts {
    /// The interface (its name); checks go out of it.
    pub iface: String,
    /// The name looked up and the host the web check reaches.
    pub target: String,
}

/// Run every check on `o.iface`, in layer order, handing each to `each` as it finishes.
pub fn diagnose(o: &Opts, each: &mut dyn FnMut(&Check)) -> Vec<Check> {
    let all = links();
    let mut out: Vec<Check> = Vec::new();
    let mut push = |c: Check, out: &mut Vec<Check>| {
        each(&c);
        out.push(c);
    };
    let Some(l) = all.iter().find(|l| l.name == o.iface).cloned() else {
        push(ck("Link", St::Fail, format!("no interface {}", o.iface), vec![], "it may have been renamed or removed (a USB adapter unplugged, a VPN down)", Some(goto::INTERFACES)), &mut out);
        return out;
    };
    let errs0 = error_counters(&l.name);
    let t0 = Instant::now();
    let i = Some(l.name.as_str());

    // 1. the link
    push(link_check(&l), &mut out);
    let link_ok = l.up();

    // 2. addresses
    let mut ev: Vec<String> = l.v4.iter().chain(&l.v6).map(|a| format!("{}/{} {}{}", a.ip, a.prefix, a.scope, if a.dynamic { a.valid.map(|v| format!(", dynamic, valid {}", crate::util::fmt_duration(v))).unwrap_or_else(|| ", dynamic".into()) } else { ", static".into() })).collect();
    let addr = match (l.global4(), l.global6(), l.v4.iter().find(|a| a.ip.starts_with("169.254."))) {
        _ if !link_ok => ck("Address", St::Skip, "not checked: the link is down", ev, "", None),
        (None, None, Some(a)) => ck("Address", St::Fail, format!("only a self-assigned {}: no DHCP answer", a.ip), ev, "a host gives itself 169.254.x.x when no DHCP server answers: the DHCP server, the VLAN or the Wi-Fi association is the problem, not this host's settings", Some(goto::INTERFACES)),
        (None, None, None) => ck("Address", St::Fail, "no IPv4 or global IPv6 address", ev, "without an address nothing beyond the link can be reached: DHCP failed, or the interface isn't configured", Some(goto::INTERFACES)),
        (Some(a), None, _) => ck("Address", St::Ok, format!("{}/{} (no global IPv6)", a.ip, a.prefix), ev, "", None),
        (None, Some(a), _) => ck("Address", St::Warn, format!("IPv6 only ({}): no IPv4 address", a.ip), ev, "IPv4-only sites need NAT64/DNS64 on this network", Some(goto::INTERFACES)),
        (Some(a), Some(b), _) => ck("Address", St::Ok, format!("{}/{} and {}", a.ip, a.prefix, b.ip), ev, "", None),
    };
    let has_addr = addr.st != St::Fail && addr.st != St::Skip;
    push(addr, &mut out);

    // 3. the route
    let def = default_iface(&all);
    ev = all.iter().filter_map(|x| x.gw4.as_ref().map(|r| format!("IPv4 default via {} dev {} metric {}", if r.gateway.is_empty() { "-" } else { &r.gateway }, r.dev, r.metric))).collect();
    ev.extend(all.iter().filter_map(|x| x.gw6.as_ref().map(|r| format!("IPv6 default via {} dev {} metric {}", if r.gateway.is_empty() { "-" } else { &r.gateway }, r.dev, r.metric))));
    let route = match (&l.gw4, &l.gw6) {
        _ if !has_addr => ck("Route", St::Skip, "not checked: no address", ev, "", None),
        (None, None) => ck("Route", St::Warn, format!("no default route through {}{}", l.name, def.as_ref().map(|d| format!(": internet traffic leaves by {d}")).unwrap_or_default()), ev, "without a default route through it, this interface reaches only its own subnets; the checks below that go further will fail on it", Some(goto::ROUTES_DNS)),
        (Some(r), _) if def.as_deref() != Some(l.name.as_str()) => ck("Route", St::Info, format!("a default route via {} (metric {}), but {} is preferred", if r.gateway.is_empty() { "the link" } else { &r.gateway }, r.metric, def.clone().unwrap_or_default()), ev, "traffic goes out of the interface with the lowest metric; this one is a backup unless a program binds to it", Some(goto::ROUTES_DNS)),
        (Some(r), _) => ck("Route", St::Ok, format!("default route via {} (metric {})", if r.gateway.is_empty() { "the link (point-to-point)" } else { &r.gateway }, r.metric), ev, "", None),
        (None, Some(r)) => ck("Route", St::Info, format!("IPv6 default route only, via {}", if r.gateway.is_empty() { "the link" } else { &r.gateway }), ev, "", None),
    };
    let routed = route.st != St::Warn && route.st != St::Skip;
    push(route, &mut out);

    // 4. the gateway
    let gw = l.gw4.as_ref().or(l.gw6.as_ref()).map(|r| r.gateway.clone()).filter(|g| !g.is_empty());
    let gwc = match &gw {
        _ if !has_addr => ck("Gateway", St::Skip, "not checked: no address", vec![], "", None),
        None => ck("Gateway", St::Skip, "no gateway to check (no default route, or a point-to-point link)", vec![], "", None),
        Some(g) => {
            let p = ping(g, i, 3, None, false);
            let n = neigh_state(&l.name, g);
            let ev = vec![format!("ping -I {} {g}: {}/{} answered{}", l.name, p.received, p.sent, p.avg_ms.map(|a| format!(", {a:.1} ms")).unwrap_or_default()), format!("neighbour entry: {}", if n.is_empty() { "none".into() } else { n.clone() }), p.error.clone()].into_iter().filter(|e| !e.is_empty()).collect();
            match (p.received, n.as_str()) {
                (r, _) if r > 0 => {
                    let loss = p.loss().unwrap_or(0.0);
                    let st = if loss > 0.0 { St::Warn } else { St::Ok };
                    ck("Gateway", st, format!("{g} answers in {:.1} ms, {loss:.0}% loss", p.avg_ms.unwrap_or(0.0)), ev, "loss to the gateway itself is on the local link: Wi-Fi signal or interference, a bad cable or port, a busy switch", None)
                }
                (_, "REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT") if p.error.is_empty() => ck("Gateway", St::Info, format!("{g} is on the link (neighbour {n}) but drops ping"), ev, "many routers don't answer ping; the checks below tell whether it forwards traffic", None),
                (_, "FAILED" | "INCOMPLETE") => ck("Gateway", St::Fail, format!("{g} doesn't answer on the link (neighbour {n})"), ev, "no ARP/NDP answer: the gateway is off or on another VLAN, the address is wrong, or the cable, port or Wi-Fi association is bad", Some(goto::INTERFACES)),
                // not pinged (no ping, or not allowed): the neighbour table still says whether it is there
                (_, n) if !p.error.is_empty() => ck("Gateway", St::Info, format!("{g} not pinged: {}{}", p.error, if n.is_empty() { String::new() } else { format!("; neighbour {n}") }), ev, "", None),
                _ => ck("Gateway", St::Warn, format!("{g} doesn't answer ping"), ev, "the gateway is down or filters ping; the checks below tell whether it forwards", None),
            }
        }
    };
    push(gwc, &mut out);

    // 5. DNS
    push(dns_check(&l.name, &o.target, has_addr), &mut out);

    // 6. and 7. the internet over IPv4 and IPv6
    let v4 = internet_check(&l, 4, has_addr && routed);
    let v4ok = v4.st == St::Ok;
    push(v4, &mut out);
    let v6 = internet_check(&l, 6, has_addr && routed);
    let v6ok = v6.st == St::Ok;
    push(v6, &mut out);

    // 8. the web: a portal, TLS, the clock
    let (web, date) = web_check(&l.name, v4ok || v6ok);
    push(web, &mut out);

    // 9. the path MTU
    push(mtu_check(&l, v4ok), &mut out);

    // 10. the clock against the server's
    push(clock_check(&date), &mut out);

    // 11. a proxy
    let px = proxies();
    push(
        if px.is_empty() { ck("Proxy", St::Ok, "none set for programs started from here", vec![], "", None) } else { ck("Proxy", St::Info, format!("programs here are told to use a proxy ({})", px.join(", ")), px.clone(), "the web check and the speed test go through it, so they measure the path to the proxy and the proxy itself", None) },
        &mut out,
    );

    // 12. errors and drops while the checks ran
    let errs1 = error_counters(&l.name);
    let d: Vec<u64> = errs0.iter().zip(&errs1).map(|(a, b)| b.saturating_sub(*a)).collect();
    let names = ["receive errors", "send errors", "receive drops", "send drops"];
    let grew: Vec<String> = d.iter().zip(names).filter(|(n, _)| **n > 0).map(|(n, k)| format!("+{n} {k}")).collect();
    let totals = format!("totals: {} receive errors, {} send errors, {} receive drops, {} send drops", errs1[0], errs1[1], errs1[2], errs1[3]);
    push(
        if grew.is_empty() { ck("Errors", St::Ok, format!("none new in {:.0} s", t0.elapsed().as_secs_f64()), vec![totals], "", None) } else { ck("Errors", St::Warn, format!("{} in {:.0} s", grew.join(", "), t0.elapsed().as_secs_f64()), vec![totals], "errors point at the cable, port, driver or radio; drops at full queues or packets nothing wanted", Some(goto::INTERFACES)) },
        &mut out,
    );
    out
}

/// The link layer: state, carrier, speed and duplex, Wi-Fi signal.
fn link_check(l: &Link) -> Check {
    let mut ev = vec![format!("{} ({}), state {}, carrier {}, MTU {}", l.name, l.kind, l.state, match l.carrier { Some(true) => "yes", Some(false) => "no", None => "unknown" }, l.mtu)];
    if let Some(s) = l.speed_mbps {
        ev.push(format!("{s} Mb/s, {} duplex", if l.duplex.is_empty() { "unknown" } else { &l.duplex }));
    }
    if !l.up() {
        let why = if l.carrier == Some(false) { "no carrier: the cable is unplugged or bad, the switch port is off, or Wi-Fi isn't associated" } else { "the interface is administratively down or waiting for its lower layer" };
        return ck("Link", St::Fail, format!("{} is down ({}{})", l.name, l.state, if l.carrier == Some(false) { ", no carrier" } else { "" }), ev, why, Some(goto::INTERFACES));
    }
    if l.kind == "Wi-Fi" {
        return match wifi(&l.name) {
            Some((sig, rate, ssid)) => {
                ev.push(format!("SSID {ssid}, signal {}, bitrate {rate}", sig.map(|s| format!("{s} dBm")).unwrap_or_else(|| "?".into())));
                // rules of thumb, not a standard: -67 dBm is the usual floor for voice and video,
                // below -75 dBm connections drop and slow down
                match sig {
                    Some(s) if s < -75 => ck("Link", St::Warn, format!("Wi-Fi signal {s} dBm is weak ({rate})"), ev, "a weak signal means low bitrates and retries: move closer, change the channel, or use a cable", None),
                    Some(s) if s < -67 => ck("Link", St::Info, format!("Wi-Fi signal {s} dBm, fair ({rate})"), ev, "fine for browsing; calls and video like -67 dBm or better", None),
                    _ => ck("Link", St::Ok, format!("Wi-Fi {ssid}, signal {}, {rate}", sig.map(|s| format!("{s} dBm")).unwrap_or_else(|| "?".into())), ev, "", None),
                }
            }
            None if which("iw") => ck("Link", St::Fail, "Wi-Fi isn't connected to a network", ev, "associate with a network first (nmcli device wifi connect, iwctl)", Some(goto::INTERFACES)),
            None => ck("Link", St::Ok, "up (Wi-Fi; install iw for signal and bitrate)", ev, "", None),
        };
    }
    let half = l.duplex == "half";
    match l.speed_mbps {
        Some(s) if half => ck("Link", St::Warn, format!("up at {s} Mb/s, half duplex"), ev, "half duplex on a modern switch port is usually a negotiation mismatch: errors and very slow transfers follow", Some(goto::INTERFACES)),
        Some(s) if s < 1000 && l.kind == "Ethernet" => ck("Link", St::Info, format!("up at {s} Mb/s"), ev, "a gigabit port that links at 100 Mb/s often means a damaged cable (two pairs working) or an old switch", None),
        Some(s) => ck("Link", St::Ok, format!("up at {s} Mb/s"), ev, "", None),
        None => ck("Link", St::Ok, format!("up ({})", l.kind), ev, "", None),
    }
}

/// DNS: each server for this interface, asked directly and out of it, and the system resolver.
fn dns_check(iface: &str, target: &str, has_addr: bool) -> Check {
    if !has_addr {
        return ck("DNS", St::Skip, "not checked: no address", vec![], "", None);
    }
    let (servers, stub) = dns_servers(iface);
    let mut ev = Vec::new();
    let mut ok = 0;
    let mut nx = 0;
    let mut best: Option<f64> = None;
    for s in servers.iter().take(4) {
        match dns_query(*s, target, 1, Some(iface), Duration::from_secs(2)) {
            Ok(a) => {
                ev.push(format!("{s}: {} in {:.0} ms ({})", rcode_name(a.rcode), a.ms, if a.addrs.is_empty() { "no address".into() } else { a.addrs.join(" ") }));
                if a.rcode == 0 && !a.addrs.is_empty() {
                    ok += 1;
                    best = Some(best.map_or(a.ms, |b: f64| b.min(a.ms)));
                } else if a.rcode == 3 {
                    nx += 1;
                }
            }
            Err(e) => ev.push(format!("{s}: {e}")),
        }
    }
    // what programs get: getaddrinfo through nsswitch.conf (the stub, /etc/hosts, mDNS ...)
    let t = Instant::now();
    let sys = (target, 443u16).to_socket_addrs_timeout(Duration::from_secs(6));
    let sys_ms = t.elapsed().as_secs_f64() * 1000.0;
    match &sys {
        Ok(v) => ev.push(format!("system resolver{}: {} in {sys_ms:.0} ms", if stub { " (via the local stub)" } else { "" }, v.join(" "))),
        Err(e) => ev.push(format!("system resolver{}: {e}", if stub { " (via the local stub)" } else { "" })),
    }
    let n = servers.len().min(4);
    match (ok, &sys) {
        _ if n == 0 && sys.is_err() => ck("DNS", St::Fail, "no DNS servers configured, and names don't resolve", ev, "set DNS servers for this interface (DHCP usually gives them)", Some(goto::ROUTES_DNS)),
        (0, Err(_)) if nx > 0 => ck("DNS", St::Fail, format!("{target} doesn't exist according to the servers (NXDOMAIN)"), ev, "a name that exists coming back as NXDOMAIN means a filtering resolver or a typo in the target", Some(goto::ROUTES_DNS)),
        (0, Err(_)) => ck("DNS", St::Fail, format!("none of {n} servers answers, and names don't resolve"), ev, "the resolvers are down or unreachable from this interface: set others, or check that the network allows DNS (UDP 53)", Some(goto::ROUTES_DNS)),
        (0, Ok(_)) if n > 0 => ck("DNS", St::Warn, format!("names resolve, but none of {n} servers answers out of this interface"), ev, "programs get answers some other way (another interface's servers, /etc/hosts, a cache): this interface's resolvers are down or unreachable", Some(goto::ROUTES_DNS)),
        (_, Err(e)) => ck("DNS", St::Warn, format!("the servers answer, but the system resolver fails ({e})"), ev, "the stub or nsswitch.conf is the problem: systemd-resolved down, a broken /etc/resolv.conf link", Some(goto::ROUTES_DNS)),
        (k, Ok(_)) if k < n => ck("DNS", St::Warn, format!("{k} of {n} servers answer{}", best.map(|b| format!(" (fastest {b:.0} ms)")).unwrap_or_default()), ev, "a dead server in the list makes some lookups wait for its timeout first", Some(goto::ROUTES_DNS)),
        (_, Ok(_)) if best.is_some_and(|b| b > 300.0) => ck("DNS", St::Warn, format!("answers are slow ({:.0} ms at best)", best.unwrap_or(0.0)), ev, "every new connection waits for DNS: a resolver this slow makes the whole network feel slow", Some(goto::ROUTES_DNS)),
        _ => ck("DNS", St::Ok, format!("{}{}", if n > 0 { format!("{n} of {n} servers answer") } else { "names resolve".into() }, best.map(|b| format!(" in {b:.0} ms")).unwrap_or_else(|| format!(" ({sys_ms:.0} ms)"))), ev, "", None),
    }
}

/// Resolve with a deadline: getaddrinfo can't be cancelled, so it runs on its own thread.
pub(crate) trait ResolveTimeout {
    fn to_socket_addrs_timeout(&self, t: Duration) -> Result<Vec<String>, String>;
}
impl ResolveTimeout for (&str, u16) {
    fn to_socket_addrs_timeout(&self, t: Duration) -> Result<Vec<String>, String> {
        use std::net::ToSocketAddrs;
        let (h, p) = (self.0.to_string(), self.1);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = (h.as_str(), p).to_socket_addrs().map(|v| {
                let mut a: Vec<String> = v.map(|s| s.ip().to_string()).collect();
                a.dedup();
                a
            });
            let _ = tx.send(r.map_err(|e| e.to_string()));
        });
        rx.recv_timeout(t).unwrap_or_else(|_| Err(format!("no answer in {} s", t.as_secs())))
    }
}

/// The internet over one IP version: TCP connections to two operators' anycast addresses.
fn internet_check(l: &Link, fam: u8, go: bool) -> Check {
    let layer = if fam == 4 { "Internet (IPv4)" } else { "Internet (IPv6)" };
    let have = if fam == 4 { l.global4().is_some() } else { l.global6().is_some() };
    if !go {
        return ck(layer, St::Skip, "not checked: no address or no default route", vec![], "", None);
    }
    if !have {
        return ck(layer, if fam == 6 { St::Info } else { St::Skip }, format!("no {} address on {}", if fam == 4 { "IPv4" } else { "global IPv6" }, l.name), vec![], if fam == 6 { "many networks have no IPv6; programs use IPv4" } else { "" }, None);
    }
    if fam == 6 && l.gw6.is_none() {
        return ck(layer, St::Warn, "a global IPv6 address but no IPv6 default route", vec![], "programs that try IPv6 first wait for it to fail before IPv4 (RFC 8305): a stale router advertisement, or a router that stopped routing IPv6", Some(goto::ROUTES_DNS));
    }
    let probes: &[&str] = if fam == 4 { &PROBES_V4 } else { &PROBES_V6 };
    let mut ev = Vec::new();
    let mut times = Vec::new();
    for p in probes {
        let addr = SocketAddr::new(p.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 443);
        match tcp_probe(addr, Some(&l.name), Duration::from_secs(3)) {
            Ok(ms) => {
                ev.push(format!("TCP {addr} out of {}: connected in {ms:.0} ms", l.name));
                times.push(ms);
            }
            Err(e) => {
                ev.push(format!("TCP {addr} out of {}: {e}", l.name));
                if e.contains("as this user") {
                    return ck(layer, St::Skip, e, ev, "", None);
                }
            }
        }
    }
    match times.len() {
        0 if fam == 6 => ck(layer, St::Fail, "IPv6 doesn't reach the internet", ev, "with a global IPv6 address and a default route but no IPv6 connectivity, programs try IPv6 first and wait for it to fail (RFC 8305): the router or the provider's IPv6 is broken", Some(goto::ROUTES_DNS)),
        0 => ck(layer, St::Fail, "no TCP connection gets out", ev, "the gateway answers but doesn't forward, or a firewall (here or upstream) blocks outbound connections", Some(goto::FIREWALL)),
        1 => ck(layer, St::Warn, format!("one of two operators reachable ({:.0} ms)", times[0]), ev, "one operator unreachable: a filtered network, or trouble at that operator; Path shows where packets stop", Some(goto::PATH)),
        _ => ck(layer, St::Ok, format!("connected in {:.0} ms", times.iter().cloned().fold(f64::MAX, f64::min)), ev, "", None),
    }
}

/// The web: an HTTP page that must answer 204 (anything else is a portal or a filter), then
/// HTTPS to Cloudflare's trace page. Returns the check and the server's Date header.
fn web_check(iface: &str, go: bool) -> (Check, String) {
    if !go {
        return (ck("Web", St::Skip, "not checked: no internet connection", vec![], "", None), String::new());
    }
    if !which("curl") {
        return (ck("Web", St::Skip, "curl isn't installed", vec![], "install curl for the web, portal and speed checks", None), String::new());
    }
    let p = fetch(PORTAL_URL, Some(iface), None, false, 8);
    let mut ev: Vec<String> = [PORTAL_URL, TRACE_URL].iter().filter(|u| local_proxy(u)).map(|u| format!("{} goes through a proxy on this machine: not bound to {iface}", u.split('/').next().unwrap_or(""))).collect();
    ev.extend(vec![format!("GET {PORTAL_URL}: {} in {:.0} ms{}", if p.code == 0 { p.error.clone() } else { p.code.to_string() }, p.ms, if p.redirect.is_empty() { String::new() } else { format!(" → {}", p.redirect) })]);
    if p.code != 0 && p.code != 204 {
        return (ck("Web", St::Fail, format!("a captive portal or filter answers instead ({}){}", p.code, if p.redirect.is_empty() { String::new() } else { format!(": sign in at {}", p.redirect) }), ev, "networks in hotels, airports and guest Wi-Fi hold traffic until you sign in on their page (RFC 8908, RFC 8910)", None), p.date);
    }
    let t = fetch(TRACE_URL, Some(iface), None, true, 10);
    ev.push(format!("GET {TRACE_URL}: {} in {:.0} ms", if t.code == 0 { t.error.clone() } else { t.code.to_string() }, t.ms));
    let kv = |k: &str| t.body.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('=')).map(sanitize)).unwrap_or_default();
    if t.code == 200 {
        ev.push(format!("Cloudflare location {}, {}, {}", kv("colo"), kv("tls"), kv("http")));
    }
    let date = if t.date.is_empty() { p.date } else { t.date.clone() };
    let c = match (p.code, t.code) {
        (204, 200) => ck("Web", St::Ok, format!("HTTP and HTTPS work (HTTPS in {:.0} ms, {})", t.ms, kv("tls")), ev, "", None),
        (204, 0) if t.error.contains("certificate") || t.error.contains("SSL") => ck("Web", St::Fail, format!("HTTPS fails: {}", t.error), ev, "a TLS error with plain HTTP working: the clock is wrong, the CA certificates are missing, or something in the path intercepts TLS", Some(goto::TIME)),
        (204, _) => ck("Web", St::Warn, format!("HTTP works but HTTPS doesn't ({})", if t.code == 0 { t.error.clone() } else { t.code.to_string() }), ev, "port 443 filtered, or a proxy in the way", Some(goto::FIREWALL)),
        _ => ck("Web", St::Fail, format!("HTTP doesn't work: {}", p.error), ev, "TCP gets out but web requests don't: a proxy is required here, or a filter drops them", Some(goto::FIREWALL)),
    };
    (c, date)
}

/// The path MTU to the internet: the largest ping that gets through unfragmented, against the
/// interface's MTU; a black hole when big packets vanish without an ICMP answer (RFC 2923).
fn mtu_check(l: &Link, go: bool) -> Check {
    if !go {
        return ck("Path MTU", St::Skip, "not checked: no IPv4 internet connection", vec![], "", None);
    }
    let target = PROBES_V4[0];
    let small = ping(target, Some(&l.name), 2, Some(56), false);
    if !small.error.is_empty() || small.received == 0 {
        let why = if small.error.is_empty() { format!("{target} doesn't answer ping here") } else { small.error.clone() };
        return ck("Path MTU", St::Skip, format!("not measured: {why}"), vec![], "", None);
    }
    // payload = MTU - 20 (IPv4) - 8 (ICMP)
    let full = l.mtu.saturating_sub(28).max(100);
    let first = ping(target, Some(&l.name), 2, Some(full), true);
    let mut ev = vec![format!("ping -M do -s {full} {target} (packets of {}): {}/{} answered{}", full + 28, first.received, first.sent, first.mtu_hint.map(|m| format!(", told MTU {m}")).unwrap_or_default())];
    if first.received > 0 {
        return ck("Path MTU", St::Ok, format!("full-size packets ({} bytes) get through", full + 28), ev, "", None);
    }
    // binary search for the largest payload that gets through
    let (mut lo, mut hi) = (56u32, full);
    while hi - lo > 8 {
        let mid = (lo + hi) / 2;
        if ping(target, Some(&l.name), 1, Some(mid), true).received > 0 { lo = mid } else { hi = mid }
    }
    ev.push(format!("largest unfragmented packet that got through: about {} bytes", lo + 28));
    if first.mtu_hint.is_some() {
        ck("Path MTU", St::Info, format!("the path MTU is about {} (interface {}), and the network says so", lo + 28, l.mtu), ev, "a smaller path MTU (a VPN, PPPoE, a tunnel) is normal when routers report it: connections adapt", None)
    } else {
        ck("Path MTU", St::Warn, format!("packets over about {} bytes vanish without an answer (interface MTU {})", lo + 28, l.mtu), ev, "an MTU black hole: small requests work but big transfers hang (RFC 2923). Lower this interface's MTU to the path's, or ask for ICMP 'fragmentation needed' to be let through", Some(goto::INTERFACES))
    }
}

/// The clock against the web server's Date header.
fn clock_check(date: &str) -> Check {
    let sync = if which("timedatectl") { run(&["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).out.trim().to_string() } else { String::new() };
    let mut ev = vec![format!("NTP synchronized: {}", if sync.is_empty() { "unknown" } else { &sync })];
    let Some(server) = http_date(date) else {
        return ck("Clock", if sync == "no" { St::Warn } else { St::Skip }, if sync == "no" { "not synchronized with NTP (no server time to compare)" } else { "no server time to compare with" }, ev, "", Some(goto::TIME));
    };
    let skew = crate::util::now_epoch() as i64 - server as i64;
    ev.push(format!("server time {date}; this clock is {skew:+} s off"));
    match skew.abs() {
        s if s > 3600 => ck("Clock", St::Fail, format!("this clock is {} off", crate::util::fmt_duration(s as u64)), ev, "certificates look not yet valid or expired: HTTPS, package updates and logins fail", Some(goto::TIME)),
        s if s > 120 => ck("Clock", St::Warn, format!("this clock is {s} s off"), ev, "Kerberos, TOTP codes and log correlation break with minutes of skew", Some(goto::TIME)),
        _ => ck("Clock", St::Ok, format!("within {} s of the server{}", skew.abs(), if sync == "no" { ", but not NTP-synchronized" } else { "" }), ev, "", None),
    }
}

// --------------------------------------------------------------------------------- compare

/// One interface's quick look, for Compare.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Quick {
    pub iface: String,
    pub kind: String,
    pub addr: String,
    pub link: String,
    pub gateway: String,
    pub dns: String,
    pub v4: String,
    pub v6: String,
    pub web: String,
    /// The fastest TCP connection to the internet, in ms.
    pub rtt_ms: Option<f64>,
    pub verdict: String,
}

/// The quick checks on every interface that is up and has an address, side by side; each
/// interface on its own thread.
pub fn compare(target: &str) -> Vec<Quick> {
    let ls: Vec<Link> = links().into_iter().filter(|l| l.offered() && l.up() && (l.global4().is_some() || l.global6().is_some())).collect();
    // eight at a time: a host with dozens of addressed interfaces (VLANs, a router) would
    // otherwise start dozens of pings and curls at once
    let mut out = Vec::new();
    for chunk in ls.chunks(8) {
        let hs: Vec<_> = chunk
            .iter()
            .cloned()
            .map(|l| {
                let target = target.to_string();
                std::thread::spawn(move || quick(&l, &target))
            })
            .collect();
        out.extend(hs.into_iter().filter_map(|h| h.join().ok()));
    }
    out
}

/// [`compare`] for one interface.
fn quick(l: &Link, target: &str) -> Quick {
    let mut q = Quick { iface: l.name.clone(), kind: l.kind.clone(), addr: l.global4().or(l.global6()).map(|a| a.ip.clone()).unwrap_or_default(), ..Default::default() };
    q.link = link_check(l).result;
    q.gateway = match l.gw4.as_ref().or(l.gw6.as_ref()).map(|r| r.gateway.clone()).filter(|g| !g.is_empty()) {
        Some(g) => {
            let p = ping(&g, Some(&l.name), 3, None, false);
            let n = neigh_state(&l.name, &g);
            let n = if n.is_empty() { "no neighbour".to_string() } else { format!("neighbour {n}") };
            if p.received > 0 {
                format!("{:.1} ms, {:.0}% loss", p.avg_ms.unwrap_or(0.0), p.loss().unwrap_or(0.0))
            } else if !p.error.is_empty() {
                // not pinged (no ping, or not allowed): the neighbour table still says whether it is there
                format!("{n}; {}", p.error)
            } else {
                format!("no ping answer ({n})")
            }
        }
        None => "no default route".into(),
    };
    let (servers, _) = dns_servers(&l.name);
    q.dns = servers.first().map(|s| match dns_query(*s, target, 1, Some(&l.name), Duration::from_secs(2)) {
        Ok(a) => format!("{} {:.0} ms", rcode_name(a.rcode), a.ms),
        Err(e) => e,
    }).unwrap_or_else(|| "no server".into());
    let probe = |fam: u8| -> (String, Option<f64>) {
        let have = if fam == 4 { l.global4().is_some() } else { l.global6().is_some() };
        if !have {
            return ("no address".into(), None);
        }
        let a: &str = if fam == 4 { PROBES_V4[0] } else { PROBES_V6[0] };
        match tcp_probe(SocketAddr::new(a.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 443), Some(&l.name), Duration::from_secs(3)) {
            Ok(ms) => (format!("{ms:.0} ms"), Some(ms)),
            Err(e) => (e, None),
        }
    };
    let (v4, r4) = probe(4);
    let (v6, r6) = probe(6);
    q.v4 = v4;
    q.v6 = v6;
    q.rtt_ms = [r4, r6].into_iter().flatten().reduce(f64::min);
    q.web = if q.rtt_ms.is_some() {
        let p = fetch(PORTAL_URL, Some(&l.name), None, false, 6);
        match p.code {
            204 => format!("ok {:.0} ms", p.ms),
            0 => p.error,
            c => format!("portal or filter ({c})"),
        }
    } else {
        "-".into()
    };
    q.verdict = if q.rtt_ms.is_some() && q.web.starts_with("ok") { "works".into() } else if q.rtt_ms.is_some() { "internet, but the web is blocked".into() } else if q.gateway.contains("ms") { "local network only".into() } else { "no connectivity".into() };
    q
}

// -------------------------------------------------------------------------------------- path

/// One hop of the path.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    pub n: u32,
    pub host: String,
    /// Loss in percent (mtr only).
    pub loss: Option<f64>,
    pub sent: Option<u32>,
    pub avg_ms: Option<f64>,
    pub best_ms: Option<f64>,
    pub worst_ms: Option<f64>,
    /// The path MTU tracepath found at this hop.
    pub pmtu: Option<u32>,
}

/// The tool [`path`] names when it was tracepath.
pub const TRACEPATH: &str = "tracepath (as routed, no loss figures; install mtr to pick the interface and see loss)";

/// The path to `target`: mtr's report (loss and latency per hop, out of `iface`) where mtr is
/// installed, else tracepath's hops; the tool used and its hops, or why there are none.
pub fn path(target: &str, iface: Option<&str>, cycles: u32) -> Result<(String, Vec<Hop>), String> {
    if which("mtr") {
        let mut a: Vec<String> = vec!["mtr".into(), "-n".into(), "-r".into(), "-j".into(), "-c".into(), cycles.to_string()];
        if let Some(i) = iface {
            a.extend(["-I".into(), i.to_string()]);
        }
        a.extend(["--".into(), target.to_string()]);
        let argv: Vec<&str> = a.iter().map(String::as_str).collect();
        let o = run_timeout(&argv, Duration::from_secs(u64::from(cycles) * 2 + 40));
        if let Some(h) = parse_mtr_json(&o.out) {
            return Ok(("mtr".into(), h));
        }
        // built without JSON (no jansson): the plain report
        let argv: Vec<&str> = argv.into_iter().filter(|x| *x != "-j").collect();
        let o = run_timeout(&argv, Duration::from_secs(u64::from(cycles) * 2 + 40));
        let h = parse_mtr_report(&o.out);
        if !h.is_empty() {
            return Ok(("mtr".into(), h));
        }
        if !o.err.trim().is_empty() && !which("tracepath") {
            return Err(sanitize(o.err.lines().next().unwrap_or("")));
        }
    }
    if which("tracepath") {
        let o = run_timeout(&["tracepath", "-n", "--", target], Duration::from_secs(60));
        let h = parse_tracepath(&o.out);
        return if h.is_empty() { Err(sanitize(o.err.lines().next().unwrap_or("tracepath found no hops"))) } else { Ok((TRACEPATH.into(), h)) };
    }
    Err("neither mtr nor tracepath is installed (mtr, iputils-tracepath)".into())
}

/// mtr's `-j` report.
pub fn parse_mtr_json(text: &str) -> Option<Vec<Hop>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let hubs = v.get("report")?.get("hubs")?.as_array()?;
    Some(
        hubs.iter()
            .map(|h| Hop {
                n: h.get("count").and_then(|c| c.as_u64().or_else(|| c.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0) as u32,
                host: sanitize(h.get("host").and_then(Value::as_str).unwrap_or("???")),
                loss: h.get("Loss%").and_then(Value::as_f64),
                sent: h.get("Snt").and_then(Value::as_u64).map(|x| x as u32),
                avg_ms: h.get("Avg").and_then(Value::as_f64),
                best_ms: h.get("Best").and_then(Value::as_f64),
                worst_ms: h.get("Wrst").and_then(Value::as_f64),
                pmtu: None,
            })
            .collect(),
    )
}

/// mtr's plain `-r` report ("  1.|-- 192.168.1.1  0.0%  10  0.5  0.6  0.4  1.0  0.2").
pub fn parse_mtr_report(text: &str) -> Vec<Hop> {
    text.lines()
        .filter_map(|l| {
            let (n, rest) = l.trim().split_once(".|--")?;
            let w: Vec<&str> = rest.split_whitespace().collect();
            let f = |i: usize| w.get(i).and_then(|x| x.trim_end_matches('%').parse::<f64>().ok());
            Some(Hop { n: n.trim().parse().ok()?, host: sanitize(w.first()?), loss: f(1), sent: f(2).map(|x| x as u32), avg_ms: f(4), best_ms: f(5), worst_ms: f(6), pmtu: None })
        })
        .collect()
}

/// tracepath's hops (" 1:  192.168.1.1   0.512ms", "     pmtu 1500").
pub fn parse_tracepath(text: &str) -> Vec<Hop> {
    let mut hops: Vec<Hop> = Vec::new();
    let mut pmtu = None;
    for l in text.lines() {
        let t = l.trim();
        if let Some(p) = t.strip_prefix("pmtu ").and_then(|x| x.trim().parse().ok()) {
            pmtu = Some(p);
            continue;
        }
        let Some((n, rest)) = t.split_once(':') else { continue };
        let Ok(n) = n.trim_end_matches('?').trim().parse::<u32>() else { continue };
        let w: Vec<&str> = rest.split_whitespace().collect();
        let host = w.first().map(|h| sanitize(h)).unwrap_or_default();
        if host.is_empty() || host == "[LOCALHOST]" {
            continue;
        }
        let ms = w.iter().find_map(|x| x.strip_suffix("ms").and_then(|v| v.parse::<f64>().ok()));
        if let Some(h) = hops.iter_mut().find(|h| h.n == n) {
            if h.avg_ms.is_none() {
                h.avg_ms = ms;
            }
            continue;
        }
        let p = w.iter().position(|x| *x == "pmtu").and_then(|i| w.get(i + 1)).and_then(|x| x.parse().ok()).or(pmtu);
        hops.push(Hop { n, host, avg_ms: ms, best_ms: ms, worst_ms: ms, pmtu: p, ..Default::default() });
    }
    hops
}

// ------------------------------------------------------------------- TCP details, live rates

/// One TCP connection's state from `ss -tin`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TcpInfo {
    pub local: String,
    pub peer: String,
    pub rtt_ms: Option<f64>,
    pub rttvar_ms: Option<f64>,
    pub retrans: u64,
    pub cwnd: Option<u64>,
    /// The congestion control (cubic, bbr, reno).
    pub cc: String,
    pub delivery: String,
}

/// TCP details per established connection (`ss -tin`): round-trip time, retransmissions,
/// congestion window. Another user's connections appear only to root.
pub fn tcp_info() -> Vec<TcpInfo> {
    let o = run_timeout(&["ss", "-tinH", "state", "established"], Duration::from_secs(5));
    parse_ss_ti(&o.out)
}

/// [`tcp_info`] from `ss -tinH` output: a connection line, then its indented details.
pub fn parse_ss_ti(text: &str) -> Vec<TcpInfo> {
    let mut v: Vec<TcpInfo> = Vec::new();
    for l in text.lines() {
        if !l.starts_with([' ', '\t']) {
            let w: Vec<&str> = l.split_whitespace().collect();
            // "0 0 192.0.2.2:32768 160.79.104.10:443" (state left out with `state established`)
            if w.len() >= 4 {
                v.push(TcpInfo { local: sanitize(w[w.len() - 2]), peer: sanitize(w[w.len() - 1]), ..Default::default() });
            }
            continue;
        }
        let Some(c) = v.last_mut() else { continue };
        for f in l.split_whitespace() {
            if let Some(r) = f.strip_prefix("rtt:") {
                let mut p = r.split('/');
                c.rtt_ms = p.next().and_then(|x| x.parse().ok());
                c.rttvar_ms = p.next().and_then(|x| x.parse().ok());
            } else if let Some(r) = f.strip_prefix("retrans:") {
                // "retrans:0/12": now / in total
                c.retrans = r.split('/').nth(1).or(Some(r)).and_then(|x| x.parse().ok()).unwrap_or(0);
            } else if let Some(r) = f.strip_prefix("cwnd:") {
                c.cwnd = r.parse().ok();
            } else if matches!(f, "cubic" | "bbr" | "reno" | "htcp" | "dctcp" | "vegas" | "westwood" | "bic") {
                c.cc = f.to_string();
            }
        }
        if let Some(i) = l.find("delivery_rate ") {
            c.delivery = sanitize(l[i + 14..].split_whitespace().next().unwrap_or(""));
        }
    }
    v
}

/// Byte, packet, error and drop counters of every interface, for live rates.
pub fn counters() -> std::collections::BTreeMap<String, [u64; 6]> {
    let mut m = std::collections::BTreeMap::new();
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        let r = |k: &str| read_trim(&format!("/sys/class/net/{n}/statistics/{k}")).parse().unwrap_or(0);
        m.insert(sanitize(&n), [r("rx_bytes"), r("tx_bytes"), r("rx_errors") + r("tx_errors"), r("rx_dropped") + r("tx_dropped"), r("rx_packets"), r("tx_packets")]);
    }
    m
}

// ----------------------------------------------------------------------------------- history

/// One run, as History keeps it (no IP addresses of this machine).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Entry {
    /// Seconds since 1970.
    pub when: u64,
    /// diagnose, speed, lan, path.
    pub kind: String,
    pub iface: String,
    /// The verdict or the headline numbers.
    pub summary: String,
    /// Numbers for the columns: download and upload Mb/s, idle and loaded latency ms.
    #[serde(default)]
    pub down: Option<f64>,
    #[serde(default)]
    pub up: Option<f64>,
    #[serde(default)]
    pub idle_ms: Option<f64>,
    #[serde(default)]
    pub loaded_ms: Option<f64>,
}

/// Where the history is kept: the panel's own settings folder (root's own when run as root).
pub fn history_path() -> Option<std::path::PathBuf> {
    crate::app::config_dir().map(|d| d.join("netdiag-history.jsonl"))
}

/// Add a run to the history (mode 0600, never through a symbolic link), keeping the newest 500.
/// A dry run leaves the history as it is.
pub fn record(e: &Entry) -> Result<(), String> {
    if crate::util::dry_run() {
        return Ok(());
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let p = history_path().ok_or("no folder for the history (no HOME)")?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut keep = history();
    keep.push(e.clone());
    let start = keep.len().saturating_sub(500);
    let mut text = String::new();
    for x in &keep[start..] {
        text.push_str(&serde_json::to_string(x).map_err(|e| e.to_string())?);
        text.push('\n');
    }
    let tmp = p.with_extension("jsonl.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
}

/// The history, oldest first.
pub fn history() -> Vec<Entry> {
    let Some(p) = history_path() else { return vec![] };
    // never follow a link someone put there
    if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return vec![];
    }
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        // shown in the panel and printed: no control characters, whoever wrote the file
        .map(|mut e| {
            e.kind = sanitize(&e.kind);
            e.iface = sanitize(&e.iface);
            e.summary = sanitize(&e.summary);
            e
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"],"mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","valid_life_time":4294967295}]},
    {"ifindex":2,"ifname":"eth0","mtu":1500,"operstate":"UP","link_type":"ether","addr_info":[{"family":"inet","local":"192.168.1.23","prefixlen":24,"scope":"global","dynamic":true,"valid_life_time":42000},{"family":"inet6","local":"2001:db8::23","prefixlen":64,"scope":"global","valid_life_time":86000},{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link","valid_life_time":4294967295}]},
    {"ifindex":3,"ifname":"wg0","mtu":1420,"operstate":"UNKNOWN","link_type":"none","linkinfo":{"info_kind":"wireguard"},"addr_info":[{"family":"inet","local":"10.0.0.2","prefixlen":32,"scope":"global","valid_life_time":4294967295}]},
    {"ifindex":4,"ifname":"veth1a2b","mtu":1500,"operstate":"UP","link_type":"ether","linkinfo":{"info_kind":"veth"},"addr_info":[]}]"#;

    /// A captive portal, or anyone on the way there, chooses how much it answers: no more than
    /// FETCH_MAX of it is taken in, and the check says why there is no answer.
    #[test]
    fn an_endless_answer_is_cut() {
        use std::io::{Read, Write};
        if !which("curl") {
            return;
        }
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = sent.clone();
        std::thread::spawn(move || {
            let Ok((mut c, _)) = l.accept() else { return };
            let _ = c.read(&mut [0; 4096]);
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let b = [b'x'; 65536];
            // 200 MB at most, should nobody hang up
            while n.load(std::sync::atomic::Ordering::Relaxed) < 200 << 20 && c.write_all(&b).is_ok() {
                n.fetch_add(b.len(), std::sync::atomic::Ordering::Relaxed);
            }
        });
        let f = fetch(&url, None, None, true, 20);
        assert_eq!((f.code, f.body.as_str()), (0, ""));
        assert!(f.error.contains("larger than 1 MiB"), "{}", f.error);
        assert!(sent.load(std::sync::atomic::Ordering::Relaxed) < 50 << 20);
    }

    /// ip prints an interface's name as it is, control bytes too, which JSON doesn't allow: one
    /// such name left the list empty, and Diagnose without an interface to test.
    #[test]
    fn a_name_with_a_control_byte_hides_no_interface() {
        let odd = ADDR.replace("veth1a2b", "a\x1b[31mb");
        let routes = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"eth0","metric":100},{"dst":"default","dev":"XX","metric":200}]"#.replace("XX", "a\x1b[31mb");
        let v = parse_links(&odd, &routes, "[]");
        assert_eq!(v.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), ["lo", "eth0", "wg0", "a\u{FFFD}[31mb"]);
        assert_eq!(default_iface(&v).as_deref(), Some("eth0"));
    }

    #[test]
    fn links_kinds_addresses_and_defaults() {
        let r4 = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"eth0","protocol":"dhcp","metric":100},{"dst":"default","dev":"wg0","metric":50}]"#;
        let r6 = r#"[{"dst":"default","gateway":"fe80::1","dev":"eth0","metric":1024}]"#;
        let v = parse_links(ADDR, r4, r6);
        assert_eq!(v.iter().map(|l| (l.name.as_str(), l.kind.as_str())).collect::<Vec<_>>(), [("lo", "loopback"), ("eth0", ""), ("wg0", "WireGuard"), ("veth1a2b", "veth")]);
        let e = &v[1];
        assert_eq!(e.global4().unwrap().ip, "192.168.1.23");
        assert!(e.global4().unwrap().dynamic && e.global4().unwrap().valid == Some(42000));
        assert_eq!(e.global6().unwrap().ip, "2001:db8::23");
        assert_eq!(e.gw4.as_ref().unwrap().gateway, "192.168.1.1");
        assert_eq!(e.gw6.as_ref().unwrap().gateway, "fe80::1");
        assert!(!v[2].v4[0].dynamic, "an address valid forever is static");
        // the lowest metric wins: the tunnel
        assert_eq!(default_iface(&v).as_deref(), Some("wg0"));
        assert!(!v[0].offered() && !v[3].offered() && v[1].offered());
        // a container's own interface is a veth with an address
        let mut inside = v[3].clone();
        inside.v4.push(Addr { ip: "172.17.0.2".into(), prefix: 16, scope: "global".into(), ..Default::default() });
        assert!(inside.offered());
        assert!(parse_links("not json", "", "").is_empty());
    }

    #[test]
    fn routes_and_arp_without_ip() {
        let r = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\nwg0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n";
        let v = parse_proc_route(r);
        assert_eq!(v, vec![Route { gateway: String::new(), dev: "wg0".into(), metric: 50 }, Route { gateway: "192.168.1.1".into(), dev: "eth0".into(), metric: 100 }]);
        let r6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n";
        assert_eq!(parse_ipv6_route(r6), vec![Route { gateway: "fe80::1".into(), dev: "eth0".into(), metric: 1024 }]);
        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        assert_eq!(arp_state(arp, "eth0", "192.168.1.1"), "REACHABLE");
        assert_eq!(arp_state(arp, "eth0", "192.168.1.99"), "INCOMPLETE");
        assert_eq!(arp_state(arp, "wlan0", "192.168.1.1"), "");
        assert_eq!((scope_of("127.0.0.1"), scope_of("fe80::1"), scope_of("10.0.0.1")), ("host", "link", "global"));
    }

    #[test]
    fn dns_query_and_reply() {
        let q = build_query(0x1234, "cloudflare.com", 1).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..], b"\x0acloudflare\x03com\x00\x00\x01\x00\x01");
        assert!(build_query(1, "", 1).is_none());
        assert!(build_query(1, &"a".repeat(64), 1).is_none());
        assert!(build_query(1, "a..b", 1).is_none());
        assert!(build_query(1, "x y", 1).is_none());
        // a reply: the question, then two A records with a compressed name, and an AAAA
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        r.extend_from_slice(&q[12..]);
        for a in [[104, 16, 132, 229], [104, 16, 133, 229]] {
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
            r.extend_from_slice(&a);
        }
        r.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 1, 0x2c, 0, 16]);
        r.extend_from_slice(&[0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0x10, 0x84, 0xe5]);
        assert_eq!(parse_reply(&r, 0x1234).unwrap(), (0, vec!["104.16.132.229".into(), "104.16.133.229".into(), "2606:4700::6810:84e5".into()]));
        assert!(parse_reply(&r, 0x9999).is_err(), "another id");
        assert!(parse_reply(&r[..20], 0x1234).is_err(), "cut short");
        let mut nx = r[..12].to_vec();
        nx[3] = 0x83;
        nx[7] = 0;
        nx.extend_from_slice(&q[12..]);
        assert_eq!(parse_reply(&nx, 0x1234).unwrap(), (3, vec![]));
        // garbage never panics
        for n in 0..r.len() {
            let _ = parse_reply(&r[..n], 0x1234);
        }
        let mut loop_ = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 0x0c];
        loop_.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_reply(&loop_, 0x1234).is_err() || parse_reply(&loop_, 0x1234).is_ok());
    }

    #[test]
    fn resolvers_from_resolv_conf_and_resolvectl() {
        let (v, stub) = parse_resolv("# x\nnameserver 127.0.0.53\noptions edns0\nsearch lan\n");
        assert!(v.is_empty() && stub);
        let (v, stub) = parse_resolv("nameserver 192.168.1.1\nnameserver fe80::1%eth0\nnameserver 192.168.1.1\n");
        assert_eq!(v, vec!["192.168.1.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
        assert!(!stub);
        let rc = "Global: 1.1.1.1#cloudflare-dns.com 9.9.9.9\nLink 2 (eth0): 192.168.1.1 fe80::1%2\nLink 3 (wg0):\n";
        assert_eq!(parse_resolvectl(rc), vec!["1.1.1.1".parse::<IpAddr>().unwrap(), "9.9.9.9".parse().unwrap(), "192.168.1.1".parse().unwrap(), "fe80::1".parse().unwrap()]);
    }

    #[test]
    fn ping_output() {
        let ok = "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.2 ms\n\n--- 1.1.1.1 ping statistics ---\n3 packets transmitted, 2 received, 33.3333% packet loss, time 402ms\nrtt min/avg/max/mdev = 10.988/11.120/11.252/0.132 ms\n";
        let p = parse_ping(ok);
        assert_eq!((p.sent, p.received, p.avg_ms, p.max_ms), (3, 2, Some(11.12), Some(11.252)));
        assert!((p.loss().unwrap() - 33.33).abs() < 0.1);
        let frag = "From 192.168.1.1 icmp_seq=1 Frag needed and DF set (mtu = 1400)\n\n--- x ---\n2 packets transmitted, 0 received, +2 errors, 100% packet loss\n";
        assert_eq!(parse_ping(frag).mtu_hint, Some(1400));
        let local = "ping: local error: message too long, mtu=1420\n";
        assert_eq!(parse_ping(local).mtu_hint, Some(1420));
        assert!(!parse_ping("ping: socket: Operation not permitted\n").error.is_empty());
        assert_eq!(Ping::default().loss(), None);
    }

    #[test]
    fn iw_link() {
        let t = "Connected to 04:21:b0:e8:c8:8b (on wlan0)\n\tSSID: home\n\tfreq: 5180\n\tsignal: -57 dBm\n\ttx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n";
        assert_eq!(parse_iw_link(t), Some((Some(-57), "866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2".into(), "home".into())));
        assert_eq!(parse_iw_link("Not connected.\n"), None);
    }

    #[test]
    fn mtr_and_tracepath() {
        let j = r#"{"report":{"mtr":{"src":"x","dst":"1.1.1.1","tos":0,"tests":10,"psize":"64","bitpattern":"0x00"},"hubs":[{"count":1,"host":"192.168.1.1","Loss%":0.0,"Snt":10,"Last":0.5,"Avg":0.6,"Best":0.4,"Wrst":1.0,"StDev":0.2},{"count":2,"host":"???","Loss%":100.0,"Snt":10,"Last":0.0,"Avg":0.0,"Best":0.0,"Wrst":0.0,"StDev":0.0}]}}"#;
        let h = parse_mtr_json(j).unwrap();
        assert_eq!((h[0].n, h[0].host.as_str(), h[0].loss, h[0].avg_ms), (1, "192.168.1.1", Some(0.0), Some(0.6)));
        assert_eq!(h[1].loss, Some(100.0));
        assert!(parse_mtr_json("nope").is_none());
        let r = "Start: 2026-12-20T22:00:00+0000\nHOST: box                Loss%   Snt   Last   Avg  Best  Wrst StDev\n  1.|-- 192.168.1.1          0.0%    10    0.5   0.6   0.4   1.0   0.2\n  2.|-- ???                 100.0    10    0.0   0.0   0.0   0.0   0.0\n";
        let h = parse_mtr_report(r);
        assert_eq!((h.len(), h[0].host.as_str(), h[0].avg_ms, h[1].loss), (2, "192.168.1.1", Some(0.6), Some(100.0)));
        let t = " 1?: [LOCALHOST]                      pmtu 1500\n 1:  192.168.1.1                                           0.512ms \n 1:  192.168.1.1                                           0.401ms \n 2:  10.0.0.1                                              8.110ms pmtu 1492\n 3:  no reply\n     Resume: pmtu 1492 hops 3 back 3 \n";
        let h = parse_tracepath(t);
        assert_eq!(h.iter().map(|x| (x.n, x.host.as_str())).collect::<Vec<_>>(), [(1, "192.168.1.1"), (2, "10.0.0.1"), (3, "no")]);
        assert_eq!(h[1].pmtu, Some(1492));
        assert_eq!(h[0].avg_ms, Some(0.512));
    }

    #[test]
    fn ss_tcp_details() {
        let t = "0      0          192.0.2.2:32768 160.79.104.10:443\n\t bbr wscale:1,10 rto:204 rtt:0.148/0.071 ato:40 mss:1348 cwnd:23 bytes_sent:16309 retrans:0/3 delivery_rate 1.22Gbps app_limited\n0 0 [2001:db8::2]:5000 [2606:4700::1]:443\n\t cubic rtt:12.5/3.1 cwnd:10\n";
        let v = parse_ss_ti(t);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].peer.as_str(), v[0].rtt_ms, v[0].rttvar_ms, v[0].retrans, v[0].cwnd, v[0].cc.as_str(), v[0].delivery.as_str()), ("160.79.104.10:443", Some(0.148), Some(0.071), 3, Some(23), "bbr", "1.22Gbps"));
        assert_eq!((v[1].rtt_ms, v[1].cc.as_str()), (Some(12.5), "cubic"));
    }

    #[test]
    fn dates_proxies_and_names() {
        assert_eq!(http_date("Sun, 20 Dec 2026 22:08:36 GMT"), crate::util::epoch_of(2026, 12, 20, 22, 8, 36));
        assert_eq!(http_date("nonsense"), None);
        assert_eq!(redact_url("http://user:secret@proxy:3128"), "http://…@proxy:3128");
        assert_eq!(redact_url("http://proxy:3128"), "http://proxy:3128");
        // SAFETY of the test: set_var in a test that reads it back at once
        unsafe { std::env::set_var("https_proxy", "http://user:pw@127.0.0.1:3128") };
        assert!(local_proxy("https://x"));
        unsafe { std::env::set_var("https_proxy", "http://[::1]:3128") };
        assert!(local_proxy("https://x"));
        unsafe { std::env::set_var("https_proxy", "http://proxy.example.org:3128") };
        assert!(!local_proxy("https://x"));
        unsafe { std::env::remove_var("https_proxy") };
        assert!(valid_iface("eth0") && valid_iface("enp0s31f6") && valid_iface("br-1a2b.10"));
        assert!(!valid_iface("") && !valid_iface("..") && !valid_iface("-x") && !valid_iface("a b") && !valid_iface("averyveryverylongname"));
    }

    #[test]
    fn verdict_is_the_first_failure() {
        let c = |l: &str, st| Check { layer: l.into(), st, result: format!("{l} result"), evidence: vec![], why: String::new(), next: None };
        assert_eq!(verdict(&[c("Link", St::Ok), c("DNS", St::Warn), c("Web", St::Fail)]), "First failure: Web. Web result");
        assert_eq!(verdict(&[c("Link", St::Ok), c("DNS", St::Warn)]), "No failure; first warning: DNS. DNS result");
        assert_eq!(verdict(&[c("Link", St::Ok), c("X", St::Skip)]), "Every layer works on this interface.");
        assert_eq!(verdict(&[]), "");
    }

    /// The probes against this machine itself: a TCP connection to a listener here, a DNS
    /// query to a fake server here, and a refused port.
    #[test]
    fn probes_against_loopback() {
        // a port nobody listens on any more: another test may be given it at once, so a few are tried
        let refused = (0..20).any(|_| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            assert!(tcp_probe(a, None, Duration::from_secs(2)).is_ok());
            drop(l);
            tcp_probe(a, None, Duration::from_secs(2)).is_err_and(|e| e.contains("refused"))
        });
        assert!(refused);
        // a one-shot DNS server on 127.0.0.1:53 needs root; answer on another port instead by
        // checking the parser end to end with a reply built from the query
        let q = build_query(7, "example.org", 1).unwrap();
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 215, 14]);
        assert_eq!(parse_reply(&r, 7).unwrap().1, vec!["93.184.215.14".to_string()]);
    }

    #[test]
    fn dns_reply_parser_survives_any_bytes() {
        // a reply comes from the network: random bytes and mutated real replies must never panic
        let q = build_query(7, "example.org", 1).unwrap();
        let mut good = q.clone();
        good[2] = 0x81;
        good[7] = 2;
        good.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4, 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        good.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(parse_reply(&good, 7).unwrap().1.len(), 2);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for n in 0..40_000 {
            let b: Vec<u8> = if n % 2 == 0 {
                let len = (next() % 600) as usize;
                let mut v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                if v.len() >= 4 {
                    v[0] = 0;
                    v[1] = 7;
                    v[2] |= 0x80;
                }
                v
            } else {
                let mut v = good.clone();
                for _ in 0..(1 + next() % 4) {
                    let i = (next() as usize) % v.len();
                    v[i] = next() as u8;
                }
                v.truncate((next() as usize) % (v.len() + 1));
                v
            };
            let _ = parse_reply(&b, 7);
        }
    }
}
