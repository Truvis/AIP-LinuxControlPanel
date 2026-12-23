// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Network › Capture: packets off the wire (or out of a pcap or pcapng file), each decoded into a
//! line, and summed up into conversations, hosts, names and protocols.
//!
//! Capture is an AF_PACKET socket in cooked mode (packet(7): SOCK_DGRAM, "the link-level header
//! removed", the protocol, interface, link type, direction and source address in sockaddr_ll),
//! so every kind of link (Ethernet, loopback, tun, WireGuard) arrives the same way, starting at
//! the network layer. It needs CAP_NET_RAW (root). MSG_TRUNC gives each packet's length on the
//! wire even where fewer bytes are kept; PACKET_STATISTICS the kernel's drops. Promiscuous mode
//! (PACKET_MR_PROMISC) is only taken when asked for, and goes with the socket.
//!
//! The decoders read bytes that anyone on the network chose, inside a process that may be root:
//! safe Rust only, every offset checked (`get`), loops bounded, every name escaped before it is
//! shown. What they recognise: ARP, IPv4 and IPv6 (extension headers, fragments), TCP, UDP,
//! ICMP and ICMPv6, and in the payload DNS, mDNS and LLMNR (RFC 1035, name compression), TLS
//! records and the ClientHello and ServerHello (RFC 8446 4.1.2; server_name, RFC 6066 3; ALPN,
//! RFC 7301; supported_versions), HTTP/1 requests and responses (RFC 9112), DHCP (RFC 2131,
//! 2132), SSH's identification line (RFC 4253 4.2), NTP and QUIC's long header (RFC 9000 17.2:
//! the version and packet type; the server name inside a QUIC Initial is encrypted and isn't
//! read).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::sys::netegress;

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LOOP: u32 = 108;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_IPV6: u32 = 229;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// The most of a packet kept (libpcap's own largest snapshot length).
pub const SNAP_MAX: usize = 262_144;
/// Directions, as sll_pkttype gives them (linux/if_packet.h; the same numbers as SLL2's).
pub const DIR_NAMES: [&str; 5] = ["in", "bcast", "mcast", "other", "out"];
/// ARPHRD_ETHER and ARPHRD_LOOPBACK (linux/if_arp.h).
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;

/// A packet, from its network-layer header on.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Packet {
    pub sec: i64,
    pub nsec: u32,
    /// The interface's index (on a capture here; the pcapng interface number from a file).
    pub ifindex: i32,
    /// The link type (ARPHRD_*), 0 where not known.
    pub hatype: u16,
    /// 0 to us, 1 broadcast, 2 multicast, 3 to someone else, 4 from us; 255 not known.
    pub pkttype: u8,
    /// The protocol (an EtherType): 0x0800 IPv4, 0x86dd IPv6, 0x0806 ARP...
    pub proto: u16,
    /// The link-layer source address.
    pub addr: Vec<u8>,
    /// The bytes kept, from the network layer on.
    pub data: Vec<u8>,
    /// Its length on the wire, from the network layer on.
    pub len: u32,
}

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?]))
}

fn v4(b: &[u8], i: usize) -> Option<Ipv4Addr> {
    let s = b.get(i..i + 4)?;
    Some(Ipv4Addr::new(s[0], s[1], s[2], s[3]))
}

fn v6(b: &[u8], i: usize) -> Option<Ipv6Addr> {
    let s: [u8; 16] = b.get(i..i + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(s))
}

/// aa:bb:cc:dd:ee:ff.
pub fn mac(a: &[u8]) -> String {
    a.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

/// Bytes from the wire as text to show: printable ASCII kept, the rest (and backslash) as \xHH.
pub fn esc(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        if (0x20..0x7f).contains(&c) && c != b'\\' {
            s.push(c as char);
        } else {
            let _ = write!(s, "\\x{c:02x}");
        }
    }
    s
}

/// A frame as a capture file holds it, for its link type: the packet from the network layer on.
pub fn from_link(link: u32, f: &[u8], orig: u32) -> Packet {
    let mut p = Packet { pkttype: 255, ..Default::default() };
    let mut head = 0usize;
    match link {
        LINKTYPE_ETHERNET if f.len() >= 14 => {
            p.addr = f[6..12].to_vec();
            p.hatype = ARPHRD_ETHER;
            if f[0] & 1 == 1 {
                p.pkttype = if f[0..6] == [0xff; 6] { 1 } else { 2 };
            }
            let mut t = be16(f, 12).unwrap_or(0);
            head = 14;
            // 802.1Q and 802.1ad tags, two at most
            for _ in 0..2 {
                if matches!(t, 0x8100 | 0x88a8 | 0x9100) && f.len() >= head + 4 {
                    t = be16(f, head + 2).unwrap_or(0);
                    head += 4;
                }
            }
            // an 802.3 length rather than a type: LLC follows
            p.proto = if t < 0x0600 { 0x0004 } else { t };
        }
        LINKTYPE_LINUX_SLL if f.len() >= 16 => {
            p.pkttype = be16(f, 0).unwrap_or(255).min(255) as u8;
            p.hatype = be16(f, 2).unwrap_or(0);
            let n = (be16(f, 4).unwrap_or(0) as usize).min(8);
            p.addr = f[6..6 + n].to_vec();
            p.proto = be16(f, 14).unwrap_or(0);
            head = 16;
        }
        LINKTYPE_LINUX_SLL2 if f.len() >= 20 => {
            p.proto = be16(f, 0).unwrap_or(0);
            p.ifindex = be32(f, 4).unwrap_or(0) as i32;
            p.hatype = be16(f, 8).unwrap_or(0);
            p.pkttype = f[10];
            let n = (f[11] as usize).min(8);
            p.addr = f[12..12 + n].to_vec();
            head = 20;
        }
        LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 => {
            p.proto = match f.first().map(|b| b >> 4) {
                Some(4) => 0x0800,
                Some(6) => 0x86dd,
                _ => 0,
            };
        }
        // the address family, in the writer's byte order (NULL) or big-endian (LOOP): 2 is IPv4,
        // 10, 24, 28 and 30 are IPv6 on Linux and the BSDs
        LINKTYPE_NULL | LINKTYPE_LOOP if f.len() >= 4 => {
            let le = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
            let be = u32::from_be_bytes([f[0], f[1], f[2], f[3]]);
            let fam = if link == LINKTYPE_LOOP || le > 0xffff { be } else { le };
            p.proto = match fam {
                2 => 0x0800,
                10 | 24 | 28 | 30 => 0x86dd,
                _ => 0,
            };
            head = 4;
        }
        _ => {}
    }
    p.data = f.get(head..).unwrap_or(&[]).to_vec();
    p.len = orig.saturating_sub(head as u32);
    p
}

/// One layer of a decoded packet, for the detail view.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Layer {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

/// What a packet says, as far as the decoders go.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Decoded {
    /// The highest protocol recognised: "DNS", "TLS", "TCP", "ARP"...
    pub proto: String,
    /// The source and destination: an address, with the port for TCP and UDP.
    pub src: String,
    pub dst: String,
    /// The line to show.
    pub info: String,
    /// Names seen: ("dns", query), ("sni", TLS server name), ("http", Host), ("dhcp", host name).
    pub names: Vec<(String, String)>,
    #[serde(skip)]
    pub ip: Option<(IpAddr, IpAddr)>,
    #[serde(skip)]
    pub ports: Option<(u16, u16)>,
    /// The IP protocol number (6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6), 0 for none.
    #[serde(skip)]
    pub l4: u8,
    /// 4 or 6; 0 for no IP.
    #[serde(skip)]
    pub l3: u8,
    /// The application protocol recognised ("dns", "tls", "http", ...), "" for none.
    #[serde(skip)]
    pub app: &'static str,
    #[serde(skip)]
    pub layers: Vec<Layer>,
}

impl Decoded {
    fn layer(&mut self, name: &str, fields: Vec<(&str, String)>) {
        self.layers.push(Layer { name: name.into(), fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect() });
    }
}

fn endpoint(ip: IpAddr, port: Option<u16>) -> String {
    match (ip, port) {
        (IpAddr::V6(a), Some(p)) => format!("[{a}]:{p}"),
        (a, Some(p)) => format!("{a}:{p}"),
        (a, None) => a.to_string(),
    }
}

/// IP protocol numbers' names.
fn ip_proto_name(n: u8) -> String {
    match n {
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        41 => "IPv6-in-IPv4".into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        51 => "AH".into(),
        58 => "ICMPv6".into(),
        89 => "OSPF".into(),
        103 => "PIM".into(),
        112 => "VRRP".into(),
        132 => "SCTP".into(),
        n => format!("IP proto {n}"),
    }
}

/// Decode a packet.
pub fn decode(p: &Packet) -> Decoded {
    let mut d = Decoded::default();
    let mut proto = p.proto;
    let mut b: &[u8] = &p.data;
    // a VLAN tag left in (cooked captures put it in auxiliary data; files may keep it)
    for _ in 0..2 {
        if matches!(proto, 0x8100 | 0x88a8) && b.len() >= 4 {
            d.layer("VLAN", vec![("id", (be16(b, 0).unwrap_or(0) & 0x0fff).to_string())]);
            proto = be16(b, 2).unwrap_or(0);
            b = &b[4..];
        }
    }
    match proto {
        0x0800 => ipv4(b, &mut d),
        0x86dd => ipv6(b, &mut d),
        0x0806 => arp(b, &mut d),
        0x88cc => {
            d.proto = "LLDP".into();
            d.info = "link layer discovery".into();
        }
        0x888e => {
            d.proto = "EAPOL".into();
            d.info = "802.1X authentication".into();
        }
        0x8035 => d.proto = "RARP".into(),
        0x0004 => {
            d.proto = "LLC".into();
            d.info = match (b.first(), b.get(1)) {
                (Some(0x42), Some(0x42)) => "spanning tree (STP)".into(),
                _ => "802.2 LLC".into(),
            };
        }
        t => {
            d.proto = format!("0x{t:04x}");
            d.info = format!("{} bytes", p.len);
        }
    }
    if d.src.is_empty() && !p.addr.is_empty() {
        d.src = mac(&p.addr);
    }
    d
}

fn ipv4(b: &[u8], d: &mut Decoded) {
    d.proto = "IPv4".into();
    let (Some(&vh), Some(src), Some(dst)) = (b.first(), v4(b, 12), v4(b, 16)) else {
        d.info = "IPv4 header cut short".into();
        return;
    };
    let ihl = usize::from(vh & 0x0f) * 4;
    if vh >> 4 != 4 || ihl < 20 || b.len() < ihl {
        d.info = "malformed IPv4 header".into();
        return;
    }
    let total = usize::from(be16(b, 2).unwrap_or(0));
    // 0 for a large (BIG TCP) packet on the way out; less than captured for Ethernet padding
    let end = if total >= ihl { total.min(b.len()) } else { b.len() };
    let flags = be16(b, 6).unwrap_or(0);
    let (off, more) = (usize::from(flags & 0x1fff) * 8, flags & 0x2000 != 0);
    let proto = b[9];
    d.l3 = 4;
    d.ip = Some((IpAddr::V4(src), IpAddr::V4(dst)));
    d.src = src.to_string();
    d.dst = dst.to_string();
    d.layer(
        "IPv4",
        vec![
            ("source", src.to_string()),
            ("destination", dst.to_string()),
            ("protocol", ip_proto_name(proto)),
            ("TTL", b[8].to_string()),
            ("length", total.to_string()),
            ("ID", format!("0x{:04x}", be16(b, 4).unwrap_or(0))),
            ("flags", format!("{}{}", if flags & 0x4000 != 0 { "DF " } else { "" }, if more { "MF" } else { "" }).trim().to_string()),
            ("fragment offset", off.to_string()),
        ],
    );
    if off > 0 {
        d.info = format!("fragment of {} at offset {off}{}", ip_proto_name(proto), if more { "" } else { " (the last)" });
        return;
    }
    transport(proto, &b[ihl..end], d);
}

fn ipv6(b: &[u8], d: &mut Decoded) {
    d.proto = "IPv6".into();
    let (Some(src), Some(dst)) = (v6(b, 8), v6(b, 24)) else {
        d.info = "IPv6 header cut short".into();
        return;
    };
    if b[0] >> 4 != 6 {
        d.info = "malformed IPv6 header".into();
        return;
    }
    let plen = usize::from(be16(b, 4).unwrap_or(0));
    let end = if plen > 0 { (40 + plen).min(b.len()) } else { b.len() };
    d.l3 = 6;
    d.ip = Some((IpAddr::V6(src), IpAddr::V6(dst)));
    d.src = src.to_string();
    d.dst = dst.to_string();
    let mut next = b[6];
    let mut pos = 40;
    let mut chain = vec![];
    // extension headers, eight at most
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let (Some(&n), Some(&l)) = (b.get(pos), b.get(pos + 1)) else { break };
                chain.push(match next {
                    0 => "hop-by-hop",
                    43 => "routing",
                    _ => "destination options",
                });
                next = n;
                pos += (usize::from(l) + 1) * 8;
            }
            44 => {
                let (Some(&n), Some(fo)) = (b.get(pos), be16(b, pos + 2)) else { break };
                chain.push("fragment");
                if fo >> 3 != 0 {
                    d.layer("IPv6", vec![("source", src.to_string()), ("destination", dst.to_string()), ("hop limit", b[7].to_string()), ("extension headers", chain.join(", "))]);
                    d.info = format!("fragment of {} at offset {}", ip_proto_name(n), (fo >> 3) * 8);
                    return;
                }
                next = n;
                pos += 8;
            }
            51 => {
                let (Some(&n), Some(&l)) = (b.get(pos), b.get(pos + 1)) else { break };
                chain.push("AH");
                next = n;
                pos += (usize::from(l) + 2) * 4;
            }
            _ => break,
        }
    }
    d.layer(
        "IPv6",
        vec![
            ("source", src.to_string()),
            ("destination", dst.to_string()),
            ("next header", ip_proto_name(next)),
            ("hop limit", b[7].to_string()),
            ("payload length", plen.to_string()),
            ("extension headers", if chain.is_empty() { "none".into() } else { chain.join(", ") }),
        ],
    );
    if next == 59 {
        d.info = "no next header".into();
        return;
    }
    transport(next, b.get(pos..end).unwrap_or(&[]), d);
}

/// In the order Wireshark lists them: [SYN, ACK], [FIN, PSH, ACK].
const TCP_FLAGS: [(u8, &str); 8] = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")];

fn transport(proto: u8, b: &[u8], d: &mut Decoded) {
    d.l4 = proto;
    let (src_ip, dst_ip) = d.ip.unwrap_or((IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    match proto {
        6 => {
            d.proto = "TCP".into();
            let (Some(sp), Some(dp), Some(seq), Some(ack), Some(&offb), Some(&fl), Some(win)) = (be16(b, 0), be16(b, 2), be32(b, 4), be32(b, 8), b.get(12), b.get(13), be16(b, 14)) else {
                d.info = "TCP header cut short".into();
                return;
            };
            let off = usize::from(offb >> 4) * 4;
            let flags: Vec<&str> = TCP_FLAGS.iter().filter(|(m, _)| fl & m != 0).map(|x| x.1).collect();
            let payload = if off >= 20 { b.get(off..).unwrap_or(&[]) } else { &[] };
            d.ports = Some((sp, dp));
            d.src = endpoint(src_ip, Some(sp));
            d.dst = endpoint(dst_ip, Some(dp));
            d.layer("TCP", vec![("source port", sp.to_string()), ("destination port", dp.to_string()), ("flags", flags.join(", ")), ("sequence", seq.to_string()), ("acknowledgement", ack.to_string()), ("window", win.to_string()), ("header length", off.to_string()), ("payload", format!("{} bytes", payload.len()))]);
            d.info = format!("{sp} → {dp} [{}] len {}", flags.join(", "), payload.len());
            if !payload.is_empty() {
                app_tcp(sp, dp, payload, d);
            }
        }
        17 => {
            d.proto = "UDP".into();
            let (Some(sp), Some(dp), Some(ulen)) = (be16(b, 0), be16(b, 2), be16(b, 4)) else {
                d.info = "UDP header cut short".into();
                return;
            };
            let end = if usize::from(ulen) >= 8 { usize::from(ulen).min(b.len()) } else { b.len() };
            let payload = b.get(8..end).unwrap_or(&[]);
            d.ports = Some((sp, dp));
            d.src = endpoint(src_ip, Some(sp));
            d.dst = endpoint(dst_ip, Some(dp));
            d.layer("UDP", vec![("source port", sp.to_string()), ("destination port", dp.to_string()), ("length", ulen.to_string())]);
            d.info = format!("{sp} → {dp} len {}", payload.len());
            app_udp(sp, dp, payload, d);
        }
        1 => icmp(b, d),
        58 => icmp6(b, d),
        n => {
            d.proto = ip_proto_name(n);
            d.info = format!("{} bytes", b.len());
        }
    }
}

fn app_tcp(sp: u16, dp: u16, b: &[u8], d: &mut Decoded) {
    let port = |p: u16| sp == p || dp == p;
    if port(53) && b.len() > 14 {
        // DNS over TCP: a two-octet length first (only where a message starts the segment)
        if usize::from(be16(b, 0).unwrap_or(0)) + 2 >= b.len() && dns(&b[2..], d, "DNS") {
            return;
        }
    }
    if b.len() >= 5 && (20..=24).contains(&b[0]) && b[1] == 3 && b[2] <= 4 && tls(b, d) {
        return;
    }
    if b.starts_with(b"SSH-") {
        let line = b.split(|c| *c == b'\n').next().unwrap_or(b);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        d.proto = "SSH".into();
        d.app = "ssh";
        d.info = esc(&line[..line.len().min(120)]);
        d.layer("SSH", vec![("identification", d.info.clone())]);
        return;
    }
    http(b, d);
}

fn app_udp(sp: u16, dp: u16, b: &[u8], d: &mut Decoded) {
    let port = |p: u16| sp == p || dp == p;
    let done = if port(53) {
        dns(b, d, "DNS")
    } else if port(5353) {
        dns(b, d, "mDNS")
    } else if port(5355) {
        dns(b, d, "LLMNR")
    } else if port(67) || port(68) {
        dhcp(b, d)
    } else if port(123) {
        ntp(b, d)
    } else {
        false
    };
    if !done {
        quic(b, port(443) || port(8443), d);
    }
}

/// A DNS name at `pos`, following compression pointers (16 jumps at most, 255 characters).
fn dns_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut after = None;
    let mut jumps = 0;
    loop {
        let l = *b.get(pos)?;
        match l & 0xc0 {
            0xc0 => {
                let to = (usize::from(l & 0x3f) << 8) | usize::from(*b.get(pos + 1)?);
                after.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
                pos = to;
            }
            0 if l == 0 => {
                pos += 1;
                break;
            }
            0 => {
                let lab = b.get(pos + 1..pos + 1 + usize::from(l))?;
                if !out.is_empty() {
                    out.push('.');
                }
                // a dot inside a label isn't a separator: escaped like any other odd byte
                for &c in lab {
                    if c == b'.' {
                        out.push_str("\\x2e");
                    } else {
                        out.push_str(&esc(&[c]));
                    }
                }
                if out.len() > 255 * 4 {
                    return None;
                }
                pos += 1 + usize::from(l);
            }
            _ => return None,
        }
    }
    Some((if out.is_empty() { ".".into() } else { out }, after.unwrap_or(pos)))
}

fn dns_type(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        13 => "HINFO".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        35 => "NAPTR".into(),
        41 => "OPT".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        47 => "NSEC".into(),
        48 => "DNSKEY".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        99 => "SPF".into(),
        252 => "AXFR".into(),
        255 => "ANY".into(),
        257 => "CAA".into(),
        t => format!("TYPE{t}"),
    }
}

const RCODES: [&str; 11] = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"];

/// DNS (and mDNS, LLMNR: the same messages); false where it doesn't look like one.
fn dns(b: &[u8], d: &mut Decoded, label: &str) -> bool {
    let (Some(id), Some(fl), Some(qd), Some(an)) = (be16(b, 0), be16(b, 2), be16(b, 4), be16(b, 6)) else { return false };
    if qd > 64 || an > 512 {
        return false;
    }
    let response = fl & 0x8000 != 0;
    let opcode = (fl >> 11) & 0x0f;
    let rcode = usize::from(fl & 0x0f);
    let mut pos = 12;
    let mut questions = vec![];
    for _ in 0..qd.min(16) {
        let Some((name, p)) = dns_name(b, pos) else { return false };
        let Some(t) = be16(b, p) else { return false };
        pos = p + 4;
        questions.push((name, t));
    }
    let mut answers = vec![];
    for _ in 0..an.min(32) {
        let Some((name, p)) = dns_name(b, pos) else { break };
        let (Some(t), Some(ttl), Some(rdlen)) = (be16(b, p), be32(b, p + 4), be16(b, p + 8)) else { break };
        let r = p + 10;
        let rd = usize::from(rdlen);
        if r + rd > b.len() {
            break;
        }
        let v = match t {
            1 if rd == 4 => v4(b, r).map(|a| a.to_string()),
            28 if rd == 16 => v6(b, r).map(|a| a.to_string()),
            2 | 5 | 12 => dns_name(b, r).map(|x| x.0),
            15 => dns_name(b, r + 2).map(|x| format!("{} {}", be16(b, r).unwrap_or(0), x.0)),
            33 => dns_name(b, r + 6).map(|x| format!("{}:{}", x.0, be16(b, r + 4).unwrap_or(0))),
            16 => b.get(r + 1..r + 1 + usize::from(*b.get(r).unwrap_or(&0)).min(rd.saturating_sub(1))).map(|s| format!("\"{}\"", esc(&s[..s.len().min(80)]))),
            _ => Some(format!("{rd} bytes")),
        };
        answers.push((name, t, ttl, v.unwrap_or_default()));
        pos = r + rd;
    }
    d.proto = label.into();
    d.app = "dns";
    let q = questions.iter().map(|(n, t)| format!("{} {n}", dns_type(*t))).collect::<Vec<_>>().join(", ");
    let rc = RCODES.get(rcode).map(|s| s.to_string()).unwrap_or(format!("rcode {rcode}"));
    d.info = if !response {
        format!("{}query 0x{id:04x} {q}", if opcode == 0 { "" } else { "(opcode) " })
    } else if rcode != 0 {
        format!("response 0x{id:04x} {q} {rc}")
    } else if answers.is_empty() {
        format!("response 0x{id:04x} {q} (no answer)")
    } else {
        let a: Vec<String> = answers.iter().take(4).map(|(_, t, _, v)| if matches!(*t, 1 | 28) { v.clone() } else { format!("{} {v}", dns_type(*t)) }).collect();
        format!("response 0x{id:04x} {q} → {}{}", a.join(", "), if answers.len() > 4 { format!(" (+{})", answers.len() - 4) } else { String::new() })
    };
    for (n, _) in &questions {
        if n != "." {
            d.names.push(("dns".into(), n.clone()));
        }
    }
    let mut f: Vec<(&str, String)> = vec![("ID", format!("0x{id:04x}")), ("kind", if response { format!("response, {rc}") } else { "query".into() }), ("questions", q.clone())];
    for (n, t, ttl, v) in answers.iter().take(16) {
        f.push(("answer", format!("{n} {} {v} (TTL {ttl})", dns_type(*t))));
    }
    d.layer(label, f);
    true
}

fn tls_version(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        v if v & 0x0f0f == 0x0a0a => "GREASE".into(),
        v => format!("0x{v:04x}"),
    }
}

fn cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256".into(),
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384".into(),
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256".into(),
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384".into(),
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305".into(),
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305".into(),
        0x009c => "RSA-AES128-GCM-SHA256 (no forward secrecy)".into(),
        0x002f => "RSA-AES128-SHA (no forward secrecy)".into(),
        c => format!("0x{c:04x}"),
    }
}

/// TLS: the first record of the segment; for a handshake, the ClientHello's server name, ALPN
/// and versions offered, or the ServerHello's version and cipher.
fn tls(b: &[u8], d: &mut Decoded) -> bool {
    let (ct, ver, rlen) = (b[0], be16(b, 1).unwrap_or(0), usize::from(be16(b, 3).unwrap_or(0)));
    if rlen == 0 || rlen > 18_432 {
        return false;
    }
    d.proto = "TLS".into();
    d.app = "tls";
    let rec = &b[5..(5 + rlen).min(b.len())];
    d.info = match ct {
        20 => "Change Cipher Spec".into(),
        21 => format!("Alert{}", if rlen == 2 { format!(" level {} description {}", rec.first().unwrap_or(&0), rec.get(1).unwrap_or(&0)) } else { " (encrypted)".into() }),
        23 => format!("Application Data, {rlen} bytes"),
        24 => "Heartbeat".into(),
        _ => String::new(),
    };
    let mut f: Vec<(&str, String)> = vec![("record", format!("{}, {}, {rlen} bytes", match ct {
        20 => "change_cipher_spec",
        21 => "alert",
        22 => "handshake",
        23 => "application_data",
        _ => "heartbeat",
    }, tls_version(ver)))];
    if ct == 22 {
        let (ht, body) = (rec.first().copied().unwrap_or(0), rec.get(4..).unwrap_or(&[]));
        match ht {
            1 | 2 => {
                let hello = hello(body, ht == 1);
                if ht == 1 {
                    let offers13 = hello.versions.contains(&0x0304);
                    d.info = format!(
                        "Client Hello{}{}{}",
                        hello.sni.as_ref().map(|s| format!(" SNI {s}")).unwrap_or_else(|| " (no SNI)".into()),
                        if hello.alpn.is_empty() { String::new() } else { format!(" ALPN {}", hello.alpn.join(",")) },
                        if offers13 { " (TLS 1.3 offered)" } else { "" }
                    );
                    if let Some(s) = &hello.sni {
                        d.names.push(("sni".into(), s.clone()));
                        f.push(("server name", s.clone()));
                    }
                    f.push(("ALPN", hello.alpn.join(", ")));
                    f.push(("versions offered", hello.versions.iter().map(|v| tls_version(*v)).filter(|v| v != "GREASE").collect::<Vec<_>>().join(", ")));
                    f.push(("cipher suites", hello.ciphers.to_string()));
                } else {
                    let v = hello.versions.first().copied().unwrap_or(hello.legacy);
                    d.info = format!("Server Hello {} {}{}", tls_version(v), cipher_name(hello.cipher), if hello.alpn.is_empty() { String::new() } else { format!(" ALPN {}", hello.alpn.join(",")) });
                    f.push(("version", tls_version(v)));
                    f.push(("cipher", cipher_name(hello.cipher)));
                }
                f.push(("handshake", if ht == 1 { "ClientHello".into() } else { "ServerHello".into() }));
            }
            11 => d.info = "Certificate".into(),
            12 => d.info = "Server Key Exchange".into(),
            14 => d.info = "Server Hello Done".into(),
            16 => d.info = "Client Key Exchange".into(),
            4 => d.info = "New Session Ticket".into(),
            _ => d.info = "Handshake (encrypted or continued)".into(),
        }
    }
    d.layer("TLS", f);
    true
}

#[derive(Default)]
struct Hello {
    legacy: u16,
    sni: Option<String>,
    alpn: Vec<String>,
    versions: Vec<u16>,
    ciphers: usize,
    cipher: u16,
}

/// A ClientHello's or ServerHello's body (after the four-octet handshake header).
fn hello(b: &[u8], client: bool) -> Hello {
    let mut h = Hello { legacy: be16(b, 0).unwrap_or(0), ..Default::default() };
    let mut pos = 34;
    let Some(&sid) = b.get(pos) else { return h };
    pos += 1 + usize::from(sid);
    if client {
        let Some(cs) = be16(b, pos) else { return h };
        h.ciphers = usize::from(cs) / 2;
        pos += 2 + usize::from(cs);
        let Some(&comp) = b.get(pos) else { return h };
        pos += 1 + usize::from(comp);
    } else {
        h.cipher = be16(b, pos).unwrap_or(0);
        pos += 3;
    }
    let Some(elen) = be16(b, pos) else { return h };
    pos += 2;
    let end = (pos + usize::from(elen)).min(b.len());
    // 64 extensions at most
    for _ in 0..64 {
        let (Some(t), Some(l)) = (be16(b, pos), be16(b, pos + 2)) else { break };
        let (s, e) = (pos + 4, pos + 4 + usize::from(l));
        if e > end {
            // cut short: what is there of the server name is still worth reading
            if t == 0
                && let Some(x) = b.get(s..end)
            {
                h.sni = server_name(x);
            }
            break;
        }
        let x = &b[s..e];
        match t {
            0 if client => h.sni = server_name(x),
            16 => {
                let mut i = 2;
                while let Some(&n) = x.get(i) {
                    let Some(p) = x.get(i + 1..i + 1 + usize::from(n)) else { break };
                    h.alpn.push(esc(p));
                    i += 1 + usize::from(n);
                    if h.alpn.len() >= 8 {
                        break;
                    }
                }
            }
            43 if client => h.versions = x.get(1..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(16).map(|c| u16::from_be_bytes(*c)).collect(),
            43 => h.versions = be16(x, 0).into_iter().collect(),
            _ => {}
        }
        pos = e;
    }
    h
}

/// The host_name in a server_name extension.
fn server_name(x: &[u8]) -> Option<String> {
    let mut i = 2;
    for _ in 0..4 {
        let (Some(&t), Some(l)) = (x.get(i), be16(x, i + 1)) else { return None };
        let n = x.get(i + 3..(i + 3 + usize::from(l)).min(x.len()))?;
        if t == 0 {
            return Some(esc(&n[..n.len().min(255)]));
        }
        i += 3 + usize::from(l);
    }
    None
}

const METHODS: [&str; 10] = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND"];

/// HTTP/1: a request line and its Host, or a status line.
fn http(b: &[u8], d: &mut Decoded) -> bool {
    let head = &b[..b.len().min(4096)];
    let line_end = head.iter().position(|c| *c == b'\n').unwrap_or(head.len());
    let line = head[..line_end].strip_suffix(b"\r").unwrap_or(&head[..line_end]);
    let request = METHODS.iter().any(|m| line.starts_with(m.as_bytes()) && line.get(m.len()) == Some(&b' ')) && line.windows(6).any(|w| w == b" HTTP/");
    let response = line.starts_with(b"HTTP/1.") && line.get(8) == Some(&b' ');
    if !request && !response {
        return false;
    }
    d.proto = "HTTP".into();
    d.app = "http";
    let text = esc(&line[..line.len().min(200)]);
    let mut f: Vec<(&str, String)> = vec![(if request { "request" } else { "status" }, text.clone())];
    let mut host = None;
    for h in head[line_end..].split(|c| *c == b'\n').skip(1).take(64) {
        let h = h.strip_suffix(b"\r").unwrap_or(h);
        if h.is_empty() {
            break;
        }
        let Some(colon) = h.iter().position(|c| *c == b':') else { continue };
        let (k, v) = (&h[..colon], h[colon + 1..].trim_ascii());
        let key = String::from_utf8_lossy(k).to_ascii_lowercase();
        if matches!(key.as_str(), "host" | "user-agent" | "content-type" | "content-length" | "server" | "location") {
            let v = esc(&v[..v.len().min(200)]);
            if key == "host" {
                host = Some(v.clone());
            }
            f.push((if key == "host" { "host" } else if key == "user-agent" { "user agent" } else if key == "content-type" { "content type" } else if key == "content-length" { "content length" } else if key == "server" { "server" } else { "location" }, v));
        }
    }
    d.info = match &host {
        Some(h) if request => format!("{text} (Host {h})"),
        _ => text,
    };
    if let Some(h) = host {
        d.names.push(("http".into(), h));
    }
    d.layer("HTTP", f);
    true
}

const DHCP_TYPES: [&str; 9] = ["", "DISCOVER", "OFFER", "REQUEST", "DECLINE", "ACK", "NAK", "RELEASE", "INFORM"];

/// DHCP (BOOTP with the magic cookie): the message type, the client, the address, the host name.
fn dhcp(b: &[u8], d: &mut Decoded) -> bool {
    if b.len() < 240 || b[236..240] != [0x63, 0x82, 0x53, 0x63] {
        return false;
    }
    let hlen = usize::from(b[2]).min(16);
    let chaddr = mac(&b[28..28 + hlen]);
    let yiaddr = v4(b, 16).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let (mut kind, mut host, mut asked, mut server) = (0u8, None, None, None);
    let mut pos = 240;
    for _ in 0..128 {
        let Some(&code) = b.get(pos) else { break };
        match code {
            0 => {
                pos += 1;
                continue;
            }
            255 => break,
            _ => {}
        }
        let Some(&l) = b.get(pos + 1) else { break };
        let Some(v) = b.get(pos + 2..pos + 2 + usize::from(l)) else { break };
        match code {
            53 => kind = *v.first().unwrap_or(&0),
            12 => host = Some(esc(&v[..v.len().min(64)])),
            50 if l == 4 => asked = v4(v, 0),
            54 if l == 4 => server = v4(v, 0),
            _ => {}
        }
        pos += 2 + usize::from(l);
    }
    d.proto = "DHCP".into();
    d.app = "dhcp";
    let name = DHCP_TYPES.get(usize::from(kind)).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or(format!("type {kind}"));
    let h = host.as_ref().map(|h| format!(" ({h})")).unwrap_or_default();
    d.info = match kind {
        1 => format!("DISCOVER from {chaddr}{h}"),
        3 => format!("REQUEST from {chaddr}{h}{}", asked.map(|a| format!(" for {a}")).unwrap_or_default()),
        2 | 5 => format!("{name} {yiaddr} to {chaddr}"),
        _ => format!("{name} {chaddr}{h}"),
    };
    if let Some(h) = &host {
        d.names.push(("dhcp".into(), h.clone()));
    }
    d.layer("DHCP", vec![("message", name), ("client", chaddr), ("your address", yiaddr.to_string()), ("host name", host.unwrap_or_default()), ("requested", asked.map(|a| a.to_string()).unwrap_or_default()), ("server", server.map(|a| a.to_string()).unwrap_or_default())]);
    true
}

fn ntp(b: &[u8], d: &mut Decoded) -> bool {
    if b.len() < 48 {
        return false;
    }
    let (vn, mode) = ((b[0] >> 3) & 7, b[0] & 7);
    if !(1..=4).contains(&vn) {
        return false;
    }
    d.proto = "NTP".into();
    d.app = "ntp";
    let m = match mode {
        1 => "symmetric active",
        2 => "symmetric passive",
        3 => "client",
        4 => "server",
        5 => "broadcast",
        6 => "control",
        _ => "reserved",
    };
    d.info = format!("NTPv{vn} {m}{}", if mode == 4 { format!(", stratum {}", b[1]) } else { String::new() });
    d.layer("NTP", vec![("version", vn.to_string()), ("mode", m.into()), ("stratum", b[1].to_string())]);
    true
}

/// QUIC's long header (RFC 9000 17.2; version 2, RFC 9369, numbers its types differently), or a
/// short header on port 443.
fn quic(b: &[u8], port443: bool, d: &mut Decoded) {
    let Some(&first) = b.first() else { return };
    if first & 0x80 != 0 {
        let Some(ver) = be32(b, 1) else { return };
        let kind = (first >> 4) & 3;
        let t = match ver {
            0 => "Version Negotiation",
            1 => ["Initial", "0-RTT", "Handshake", "Retry"][usize::from(kind)],
            0x6b33_43cf => ["Retry", "Initial", "0-RTT", "Handshake"][usize::from(kind)],
            v if v & 0x0f0f_0f0f == 0x0a0a_0a0a => "(version GREASE)",
            _ if port443 => "packet of an unknown version",
            _ => return,
        };
        let dcid = usize::from(*b.get(5).unwrap_or(&0));
        d.proto = "QUIC".into();
        d.app = "quic";
        let v = match ver {
            1 => "v1".into(),
            0x6b33_43cf => "v2".into(),
            0 => String::new(),
            v => format!("0x{v:08x}"),
        };
        d.info = format!("{t} {v}, DCID {dcid} bytes (the server name is encrypted)").replace("  ", " ");
        d.layer("QUIC", vec![("header", "long".into()), ("version", v), ("packet type", t.into()), ("destination connection ID", format!("{dcid} bytes"))]);
    } else if port443 && first & 0x40 != 0 {
        d.proto = "QUIC".into();
        d.app = "quic";
        d.info = "1-RTT (short header)".into();
        d.layer("QUIC", vec![("header", "short".into())]);
    }
}

fn icmp(b: &[u8], d: &mut Decoded) {
    d.proto = "ICMP".into();
    let (Some(&t), Some(&c)) = (b.first(), b.get(1)) else {
        d.info = "ICMP header cut short".into();
        return;
    };
    let echo = |what: &str| format!("{what} id {} seq {}", be16(b, 4).unwrap_or(0), be16(b, 6).unwrap_or(0));
    // the packet an error answers: its protocol, destination and port
    let quoted = || {
        let q = b.get(8..).unwrap_or(&[]);
        let (Some(&vh), Some(dst)) = (q.first(), v4(q, 16)) else { return String::new() };
        let ihl = usize::from(vh & 0x0f) * 4;
        let p = q.get(9).copied().unwrap_or(0);
        match (p, be16(q, ihl + 2)) {
            (6 | 17, Some(port)) => format!(" for {} {dst}:{port}", ip_proto_name(p).to_lowercase()),
            _ => format!(" for {dst}"),
        }
    };
    d.info = match t {
        0 => echo("echo reply"),
        8 => echo("echo request"),
        3 => format!(
            "{} unreachable{}{}",
            match c {
                0 => "network",
                1 => "host",
                2 => "protocol",
                3 => "port",
                4 => "fragmentation needed:",
                9 | 10 | 13 => "administratively",
                _ => "destination",
            },
            if c == 4 { format!(" MTU {}", be16(b, 6).unwrap_or(0)) } else { String::new() },
            quoted()
        ),
        5 => format!("redirect to {}", v4(b, 4).map(|a| a.to_string()).unwrap_or_default()),
        11 => format!("{}{}", if c == 0 { "TTL exceeded in transit" } else { "fragment reassembly time exceeded" }, quoted()),
        t => format!("type {t} code {c}"),
    };
    d.layer("ICMP", vec![("type", t.to_string()), ("code", c.to_string()), ("meaning", d.info.clone())]);
}

fn icmp6(b: &[u8], d: &mut Decoded) {
    d.proto = "ICMPv6".into();
    let (Some(&t), Some(&c)) = (b.first(), b.get(1)) else {
        d.info = "ICMPv6 header cut short".into();
        return;
    };
    let target = || v6(b, 8).map(|a| a.to_string()).unwrap_or_default();
    d.info = match t {
        1 => format!("destination unreachable (code {c})"),
        2 => format!("packet too big, MTU {}", be32(b, 4).unwrap_or(0)),
        3 => "hop limit exceeded".into(),
        128 => format!("echo request id {} seq {}", be16(b, 4).unwrap_or(0), be16(b, 6).unwrap_or(0)),
        129 => format!("echo reply id {} seq {}", be16(b, 4).unwrap_or(0), be16(b, 6).unwrap_or(0)),
        130 => "multicast listener query".into(),
        131 | 143 => "multicast listener report".into(),
        132 => "multicast listener done".into(),
        133 => "router solicitation".into(),
        134 => "router advertisement".into(),
        135 => format!("neighbor solicitation for {}", target()),
        136 => format!("neighbor advertisement {}", target()),
        137 => "redirect".into(),
        t => format!("type {t} code {c}"),
    };
    d.layer("ICMPv6", vec![("type", t.to_string()), ("code", c.to_string()), ("meaning", d.info.clone())]);
}

fn arp(b: &[u8], d: &mut Decoded) {
    d.proto = "ARP".into();
    let (Some(op), Some(&hl), Some(&pl)) = (be16(b, 6), b.get(4), b.get(5)) else {
        d.info = "ARP cut short".into();
        return;
    };
    if hl != 6 || pl != 4 || b.len() < 28 {
        d.info = format!("ARP op {op} (hardware length {hl}, protocol length {pl})");
        return;
    }
    let (sha, spa, tha, tpa) = (mac(&b[8..14]), v4(b, 14).unwrap_or(Ipv4Addr::UNSPECIFIED), mac(&b[18..24]), v4(b, 24).unwrap_or(Ipv4Addr::UNSPECIFIED));
    d.ip = Some((IpAddr::V4(spa), IpAddr::V4(tpa)));
    d.src = sha.clone();
    d.dst = if op == 1 { "broadcast".into() } else { tha.clone() };
    d.info = match op {
        1 if spa == tpa => format!("gratuitous: {spa} is at {sha}"),
        1 if spa.is_unspecified() => format!("probe: is {tpa} in use?"),
        1 => format!("who has {tpa}? tell {spa}"),
        2 => format!("{spa} is at {sha}"),
        op => format!("op {op}"),
    };
    d.layer("ARP", vec![("operation", if op == 1 { "request".into() } else if op == 2 { "reply".into() } else { op.to_string() }), ("sender", format!("{spa} {sha}")), ("target", format!("{tpa} {tha}"))]);
}

/// Lines of hex and text: "0000  45 00 00 3c ...  E..<".
pub fn hexdump(b: &[u8], max: usize) -> Vec<String> {
    b[..b.len().min(max)]
        .chunks(16)
        .enumerate()
        .map(|(i, c)| {
            let hex: Vec<String> = c.iter().map(|x| format!("{x:02x}")).collect();
            let txt: String = c.iter().map(|&x| if (0x20..0x7f).contains(&x) { x as char } else { '.' }).collect();
            format!("{:04x}  {:<47}  {txt}", i * 16, hex.join(" "))
        })
        .collect()
}

// ---------------------------------------------------------------- filters

/// Which end an address or port is matched at.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    Either,
    Src,
    Dst,
}

/// A filter: tcpdump's simple words, and the application protocols decoded.
#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
    Host(End, IpAddr),
    Net(End, IpAddr, u8),
    Port(End, u16, u16),
    Proto(String),
}

/// The protocol words a filter knows.
pub const FILTER_PROTOS: [&str; 15] = ["ip", "ip6", "tcp", "udp", "icmp", "icmp6", "arp", "dns", "tls", "http", "dhcp", "ssh", "quic", "ntp", "mdns"];

/// Parse a filter: `host A`, `src|dst host A`, `net A/N`, `port N`, `portrange N-M`, `src|dst
/// port N`, a protocol word, combined with `and` (or nothing), `or`, `not` and parentheses
/// (`&&`, `||`, `!` too). Addresses are numbers: nothing is looked up. Empty: no filter.
pub fn parse_filter(s: &str) -> Result<Option<Filter>, String> {
    let spaced = s.replace('(', " ( ").replace(')', " ) ");
    let toks: Vec<String> = spaced
        .split_whitespace()
        .map(|t| match t {
            "&&" => "and".into(),
            "||" => "or".into(),
            "!" => "not".into(),
            t => t.to_ascii_lowercase(),
        })
        .collect();
    if toks.is_empty() {
        return Ok(None);
    }
    if toks.len() > 64 {
        return Err("a filter of 64 words at most".into());
    }
    let mut i = 0;
    let f = or_expr(&toks, &mut i, 0)?;
    if i < toks.len() {
        return Err(format!("{}: not expected here", crate::util::sanitize(&toks[i])));
    }
    Ok(Some(f))
}

fn or_expr(t: &[String], i: &mut usize, depth: usize) -> Result<Filter, String> {
    let mut a = and_expr(t, i, depth)?;
    while t.get(*i).map(String::as_str) == Some("or") {
        *i += 1;
        let b = and_expr(t, i, depth)?;
        a = Filter::Or(Box::new(a), Box::new(b));
    }
    Ok(a)
}

fn and_expr(t: &[String], i: &mut usize, depth: usize) -> Result<Filter, String> {
    let mut a = unary(t, i, depth)?;
    loop {
        match t.get(*i).map(String::as_str) {
            Some("and") => *i += 1,
            // juxtaposition is "and" too: "tcp port 443"
            Some(w) if w != "or" && w != ")" => {}
            _ => break,
        }
        let b = unary(t, i, depth)?;
        a = Filter::And(Box::new(a), Box::new(b));
    }
    Ok(a)
}

fn unary(t: &[String], i: &mut usize, depth: usize) -> Result<Filter, String> {
    if depth > 16 {
        return Err("parentheses nested too deep".into());
    }
    let w = t.get(*i).cloned().ok_or("the filter ends too soon")?;
    *i += 1;
    let next = |i: &mut usize| -> Result<String, String> {
        let v = t.get(*i).cloned().ok_or_else(|| format!("{w} needs a value"))?;
        *i += 1;
        Ok(v)
    };
    match w.as_str() {
        "not" => Ok(Filter::Not(Box::new(unary(t, i, depth + 1)?))),
        "(" => {
            let f = or_expr(t, i, depth + 1)?;
            if t.get(*i).map(String::as_str) != Some(")") {
                return Err("a ( without its )".into());
            }
            *i += 1;
            Ok(f)
        }
        "src" | "dst" => {
            let end = if w == "src" { End::Src } else { End::Dst };
            let mut kind = next(i)?;
            if kind.parse::<IpAddr>().is_ok() {
                *i -= 1;
                kind = "host".into();
            }
            prim(&kind, end, &next(i)?)
        }
        "host" | "net" | "port" | "portrange" => prim(&w, End::Either, &next(i)?),
        p if FILTER_PROTOS.contains(&p) => Ok(Filter::Proto(p.into())),
        other => Err(format!("{}: not a filter word (host, net, port, portrange, src, dst, and, or, not, {})", crate::util::sanitize(other), FILTER_PROTOS.join(", "))),
    }
}

fn prim(kind: &str, end: End, v: &str) -> Result<Filter, String> {
    let bad = || format!("{kind} {}: not valid", crate::util::sanitize(v));
    match kind {
        "host" => v.parse::<IpAddr>().map(|a| Filter::Host(end, a)).map_err(|_| format!("host {}: an IP address (names aren't looked up)", crate::util::sanitize(v))),
        "net" => {
            let (a, n) = v.split_once('/').ok_or_else(bad)?;
            let a: IpAddr = a.parse().map_err(|_| bad())?;
            let n: u8 = n.parse().map_err(|_| bad())?;
            if n > if a.is_ipv4() { 32 } else { 128 } {
                return Err(bad());
            }
            Ok(Filter::Net(end, a, n))
        }
        "port" => v.parse::<u16>().map(|p| Filter::Port(end, p, p)).map_err(|_| bad()),
        "portrange" => {
            let (a, b) = v.split_once('-').ok_or_else(bad)?;
            let (a, b): (u16, u16) = (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?);
            if a > b {
                return Err(bad());
            }
            Ok(Filter::Port(end, a, b))
        }
        _ => Err(format!("{kind}: src and dst go with host, net or port")),
    }
}

fn in_net(a: IpAddr, net: IpAddr, n: u8) -> bool {
    match (a, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => n == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - u32::from(n)) == 0,
        (IpAddr::V6(a), IpAddr::V6(b)) => n == 0 || (u128::from(a) ^ u128::from(b)) >> (128 - u32::from(n)) == 0,
        _ => false,
    }
}

/// Whether a decoded packet passes a filter.
pub fn matches(f: &Filter, d: &Decoded) -> bool {
    let ends = |end: End, ok: &dyn Fn(IpAddr) -> bool| match d.ip {
        Some((s, t)) => match end {
            End::Either => ok(s) || ok(t),
            End::Src => ok(s),
            End::Dst => ok(t),
        },
        None => false,
    };
    match f {
        Filter::And(a, b) => matches(a, d) && matches(b, d),
        Filter::Or(a, b) => matches(a, d) || matches(b, d),
        Filter::Not(a) => !matches(a, d),
        Filter::Host(end, a) => ends(*end, &|x| x == *a),
        Filter::Net(end, a, n) => ends(*end, &|x| in_net(x, *a, *n)),
        Filter::Port(end, lo, hi) => match d.ports {
            Some((s, t)) => {
                let r = |p: u16| (*lo..=*hi).contains(&p);
                match end {
                    End::Either => r(s) || r(t),
                    End::Src => r(s),
                    End::Dst => r(t),
                }
            }
            None => false,
        },
        Filter::Proto(p) => match p.as_str() {
            "ip" => d.l3 == 4,
            "ip6" => d.l3 == 6,
            "tcp" => d.l4 == 6,
            "udp" => d.l4 == 17,
            "icmp" => d.l4 == 1,
            "icmp6" => d.l4 == 58,
            "arp" => d.proto == "ARP",
            "mdns" => d.proto == "mDNS",
            app => d.app == app,
        },
    }
}

// ---------------------------------------------------------------- summaries

/// A conversation: one protocol between two endpoints, both ways.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Flow {
    pub proto: String,
    /// The endpoint seen sending first, and the other.
    pub a: String,
    pub b: String,
    pub packets_ab: u64,
    pub packets_ba: u64,
    pub bytes_ab: u64,
    pub bytes_ba: u64,
    pub first: f64,
    pub last: f64,
    /// The local program, where one was named.
    pub program: String,
    /// The first name seen in it (a TLS server name, an HTTP host, a DNS query).
    pub name: String,
}

/// A host: what it sent and received.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Host {
    pub sent: u64,
    pub received: u64,
    pub packets: u64,
}

/// A name seen: how often, when, by whom.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Name {
    pub kind: String,
    pub name: String,
    pub count: u64,
    pub first: f64,
    pub last: f64,
    /// The address that asked (the client end).
    pub client: String,
    pub program: String,
}

/// Everything a capture adds up, with caps: an unknown flood can't grow it without end.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub first: f64,
    pub last: f64,
    /// Per protocol (the decoded label): packets, bytes.
    pub protos: BTreeMap<String, (u64, u64)>,
    pub flows: HashMap<String, Flow>,
    pub hosts: HashMap<String, Host>,
    pub names: HashMap<String, Name>,
    /// Flows, hosts and names left out once the caps were reached.
    pub untracked: u64,
}

const FLOWS_MAX: usize = 10_000;
const HOSTS_MAX: usize = 5_000;
const NAMES_MAX: usize = 5_000;

impl Stats {
    pub fn add(&mut self, p: &Packet, d: &Decoded, program: &str) {
        let t = p.sec as f64 + f64::from(p.nsec) / 1e9;
        let len = u64::from(p.len);
        if self.packets == 0 {
            self.first = t;
        }
        self.packets += 1;
        self.bytes += len;
        self.last = self.last.max(t);
        let e = self.protos.entry(d.proto.clone()).or_default();
        e.0 += 1;
        e.1 += len;
        if let Some((s, r)) = d.ip {
            // a host talking to itself (loopback) counts its packet once
            let ends: &[(IpAddr, bool)] = if s == r { &[] } else { &[(r, false)] };
            for &(ip, sent) in [(s, true)].iter().chain(ends) {
                let k = ip.to_string();
                if !self.hosts.contains_key(&k) && self.hosts.len() >= HOSTS_MAX {
                    self.untracked += 1;
                    continue;
                }
                let h = self.hosts.entry(k).or_default();
                h.packets += 1;
                if sent {
                    h.sent += len;
                }
                if !sent || s == r {
                    h.received += len;
                }
            }
        }
        if !d.src.is_empty() && !d.dst.is_empty() && d.l4 != 0 {
            let label = match d.l4 {
                6 => "TCP",
                17 => "UDP",
                _ => &d.proto,
            }
            .to_string();
            let (fwd, back) = (format!("{label} {} {}", d.src, d.dst), format!("{label} {} {}", d.dst, d.src));
            let (key, ab) = if self.flows.contains_key(&back) { (back, false) } else { (fwd, true) };
            if !self.flows.contains_key(&key) && self.flows.len() >= FLOWS_MAX {
                self.untracked += 1;
            } else {
                let f = self.flows.entry(key).or_insert_with(|| Flow { proto: label.clone(), a: d.src.clone(), b: d.dst.clone(), first: t, ..Default::default() });
                if ab {
                    f.packets_ab += 1;
                    f.bytes_ab += len;
                } else {
                    f.packets_ba += 1;
                    f.bytes_ba += len;
                }
                f.last = f.last.max(t);
                // named by the application protocol once one is recognised: "TCP TLS", "UDP DNS"
                if (f.proto == "TCP" || f.proto == "UDP") && !d.app.is_empty() {
                    f.proto = format!("{label} {}", d.proto);
                }
                if f.program.is_empty() && !program.is_empty() {
                    f.program = program.to_string();
                }
                if f.name.is_empty()
                    && let Some((_, n)) = d.names.first()
                {
                    f.name = n.clone();
                }
            }
        }
        for (kind, name) in &d.names {
            let k = format!("{kind} {name}");
            if !self.names.contains_key(&k) && self.names.len() >= NAMES_MAX {
                self.untracked += 1;
                continue;
            }
            let n = self.names.entry(k).or_insert_with(|| Name { kind: kind.clone(), name: name.clone(), first: t, ..Default::default() });
            n.count += 1;
            n.last = n.last.max(t);
            if n.client.is_empty() {
                // the asking end: the source of a query or a ClientHello or request, the
                // destination of a response
                let response = d.info.starts_with("response") || d.info.starts_with("OFFER") || d.info.starts_with("ACK");
                n.client = d.ip.map(|(s, r)| if response { r } else { s }.to_string()).unwrap_or_default();
            }
            if n.program.is_empty() && !program.is_empty() {
                n.program = program.to_string();
            }
        }
    }
}

// ---------------------------------------------------------------- live capture

/// From linux/if_packet.h (libc carries them too, in a module that moved between versions).
const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
const PACKET_STATISTICS: libc::c_int = 6;
const PACKET_MR_PROMISC: libc::c_int = 1;

/// struct packet_mreq.
#[repr(C)]
struct PacketMreq {
    mr_ifindex: libc::c_int,
    mr_type: libc::c_ushort,
    mr_alen: libc::c_ushort,
    mr_address: [libc::c_uchar; 8],
}

/// struct tpacket_stats.
#[repr(C)]
#[derive(Default)]
struct TpacketStats {
    tp_packets: libc::c_uint,
    tp_drops: libc::c_uint,
}

/// The interfaces here by index: name and link type.
pub fn interfaces() -> BTreeMap<i32, (String, u16)> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let read = |f: &str| std::fs::read_to_string(e.path().join(f)).ok().and_then(|s| s.trim().parse::<i64>().ok());
        if let (Some(i), Some(t)) = (read("ifindex"), read("type")) {
            m.insert(i as i32, (name, t as u16));
        }
    }
    m
}

/// A packet socket, capturing.
pub struct Live {
    fd: std::os::fd::OwnedFd,
    buf: Vec<u8>,
    snap: usize,
    /// Loopback interfaces: a packet sent on one is seen going out and coming in; the outgoing
    /// copy is left out, as libpcap does.
    lo: Vec<i32>,
    pub drops: u64,
    pub kernel_packets: u64,
}

fn os_err(what: &str) -> String {
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EPERM) {
        format!("{what}: capturing packets needs root (CAP_NET_RAW)")
    } else {
        format!("{what}: {e}")
    }
}

impl Live {
    /// Capture on `iface` (all of them when None), keeping `snap` bytes of each packet.
    pub fn open(iface: Option<&str>, promisc: bool, snap: usize) -> Result<Live, String> {
        let ifs = interfaces();
        let ifindex = match iface {
            Some(n) => *ifs.iter().find(|(_, (name, _))| name == n).map(|x| x.0).ok_or_else(|| format!("no interface {}", crate::util::sanitize(n)))?,
            None => 0,
        };
        if promisc && ifindex == 0 {
            return Err("promiscuous mode needs one interface".into());
        }
        // SAFETY: plain socket(2); the descriptor is owned at once.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(os_err("packet socket"));
        }
        // SAFETY: raw is a new descriptor nothing else owns.
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
        let set = |level: libc::c_int, name: libc::c_int, val: *const libc::c_void, len: usize| -> bool {
            // SAFETY: val points at len readable bytes for the duration of the call.
            unsafe { libc::setsockopt(raw, level, name, val, len as libc::socklen_t) == 0 }
        };
        // a larger receive buffer (root may exceed rmem_max), so a burst isn't dropped
        let rcv: libc::c_int = 8 << 20;
        if !set(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&rcv as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>()) {
            set(libc::SOL_SOCKET, libc::SO_RCVBUF, (&rcv as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>());
        }
        let tv = libc::timeval { tv_sec: 0, tv_usec: 200_000 };
        set(libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>());
        if promisc {
            let m = PacketMreq { mr_ifindex: ifindex, mr_type: PACKET_MR_PROMISC as libc::c_ushort, mr_alen: 0, mr_address: [0; 8] };
            if !set(libc::SOL_PACKET, PACKET_ADD_MEMBERSHIP, (&m as *const PacketMreq).cast(), std::mem::size_of::<PacketMreq>()) {
                return Err(os_err("promiscuous mode"));
            }
        }
        // created with protocol 0, it received nothing; bound with ETH_P_ALL it starts now, on
        // the interface asked for only
        // SAFETY: sockaddr_ll is plain data; zeroed is a valid value.
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = ifindex;
        // SAFETY: sll is a valid sockaddr_ll of the size given.
        if unsafe { libc::bind(raw, (&sll as *const libc::sockaddr_ll).cast(), std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t) } != 0 {
            return Err(os_err("bind"));
        }
        let lo = ifs.iter().filter(|(_, (_, t))| *t == ARPHRD_LOOPBACK).map(|(i, _)| *i).collect();
        let snap = snap.clamp(64, SNAP_MAX);
        Ok(Live { fd, buf: vec![0; snap], snap, lo, drops: 0, kernel_packets: 0 })
    }

    /// The next packet; None when none came for 200 ms.
    pub fn next_packet(&mut self) -> Result<Option<Packet>, String> {
        use std::os::fd::AsRawFd;
        loop {
            // SAFETY: as above.
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: buf is writable for its length; sll and slen are valid out-parameters.
            let n = unsafe { libc::recvfrom(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), libc::MSG_TRUNC, (&mut sll as *mut libc::sockaddr_ll).cast(), &mut slen) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                return match e.kind() {
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted => Ok(None),
                    _ => Err(format!("capture: {e}")),
                };
            }
            if sll.sll_pkttype == 4 && self.lo.contains(&sll.sll_ifindex) {
                continue;
            }
            let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: ts is a valid out-parameter.
            unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
            let kept = (n as usize).min(self.snap);
            let halen = usize::from(sll.sll_halen).min(8);
            return Ok(Some(Packet {
                sec: ts.tv_sec,
                nsec: ts.tv_nsec as u32,
                ifindex: sll.sll_ifindex,
                hatype: sll.sll_hatype,
                pkttype: sll.sll_pkttype,
                proto: u16::from_be(sll.sll_protocol),
                addr: sll.sll_addr[..halen].to_vec(),
                data: self.buf[..kept].to_vec(),
                len: n as u32,
            }));
        }
    }

    /// Add the kernel's counts since the last call (reading them resets them).
    pub fn update_stats(&mut self) {
        use std::os::fd::AsRawFd;
        let mut st = TpacketStats::default();
        let mut len = std::mem::size_of::<TpacketStats>() as libc::socklen_t;
        // SAFETY: st and len are valid out-parameters of the sizes given.
        if unsafe { libc::getsockopt(self.fd.as_raw_fd(), libc::SOL_PACKET, PACKET_STATISTICS, (&mut st as *mut TpacketStats).cast(), &mut len) } == 0 {
            self.drops += u64::from(st.tp_drops);
            self.kernel_packets += u64::from(st.tp_packets);
        }
    }
}

// ---------------------------------------------------------------- the program behind a packet

/// Per (IP protocol, local port): the address bound (None: any) and the program.
type SockMap = HashMap<(u8, u16), Vec<(Option<IpAddr>, String)>>;

/// Local sockets by protocol and port: the address they are bound to (None: any) and the
/// program, from one `ss -tuanp`.
#[derive(Default)]
pub struct Owners {
    socks: SockMap,
    pub read_at: Option<std::time::Instant>,
}

impl Owners {
    /// Read them now (`proc`: /proc, for the programs' names).
    pub fn read(ss_text: &str, proc: &std::path::Path) -> Owners {
        let mut names: HashMap<u32, String> = HashMap::new();
        let mut socks: SockMap = HashMap::new();
        for s in netegress::parse_ss(ss_text) {
            let Some(pid) = s.pid else { continue };
            let prog = names.entry(pid).or_insert_with(|| netegress::identify(proc, pid).map(|w| w.program).unwrap_or(s.name.clone())).clone();
            let l4 = if s.proto == "tcp" { 6 } else { 17 };
            let ip = s.local.0.parse::<IpAddr>().ok().filter(|a| !a.is_unspecified());
            let v = socks.entry((l4, s.local.1)).or_default();
            if !v.iter().any(|x| x.0 == ip && x.1 == prog) {
                v.push((ip, prog));
            }
        }
        Owners { socks, read_at: Some(std::time::Instant::now()) }
    }

    /// Read them from this system.
    pub fn system() -> Owners {
        if !crate::util::which("ss") {
            return Owners { read_at: Some(std::time::Instant::now()), ..Default::default() };
        }
        let out = crate::util::run_timeout(&["ss", "-tuanpH"], std::time::Duration::from_secs(5)).out;
        Owners::read(&out, std::path::Path::new("/proc"))
    }

    /// The program at this end of a TCP or UDP packet: the source going out, the destination
    /// coming in, either from a file (direction unknown).
    pub fn lookup(&self, d: &Decoded, pkttype: u8) -> String {
        let (Some((sip, dip)), Some((sp, dp))) = (d.ip, d.ports) else { return String::new() };
        let ends: Vec<(IpAddr, u16)> = match pkttype {
            4 => vec![(sip, sp)],
            0..=2 => vec![(dip, dp)],
            _ => vec![(sip, sp), (dip, dp)],
        };
        for (ip, port) in &ends {
            if let Some(v) = self.socks.get(&(d.l4, *port))
                && let Some(x) = v.iter().find(|(a, _)| a.is_none() || *a == Some(*ip)).or(v.first())
            {
                return x.1.clone();
            }
        }
        String::new()
    }
}

// ---------------------------------------------------------------- running a capture

/// What to capture and for how long.
#[derive(Clone, Debug)]
pub struct Setup {
    /// One interface, or all of them (None).
    pub iface: Option<String>,
    pub filter: Option<Filter>,
    /// Stop after this many seconds (0: only when stopped, or at `count`).
    pub seconds: u64,
    /// Stop after this many packets pass the filter (0: no limit).
    pub count: u64,
    /// Bytes kept of each packet.
    pub snap: usize,
    pub promisc: bool,
    /// Write the packets that pass the filter to this new pcap file.
    pub write: Option<std::path::PathBuf>,
    /// The file's largest size, in bytes.
    pub size: u64,
}

impl Default for Setup {
    fn default() -> Setup {
        Setup { iface: None, filter: None, seconds: 30, count: 0, snap: 65_535, promisc: false, write: None, size: 100 << 20 }
    }
}

/// How a capture ended.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Ended {
    /// Packets read, and those that passed the filter.
    pub read: u64,
    pub passed: u64,
    /// Packets the kernel dropped (its buffer was full).
    pub dropped: u64,
    /// The file written, the packets in it, and whether it reached its size limit.
    pub file: Option<(String, u64, bool)>,
    pub why: String,
    /// How long it ran (live), or the time the packets span (a file).
    pub secs: f64,
}

/// The program behind each packet: every socket from one `ss` at the start and every five
/// seconds; a port missed in between is looked up at once, by itself (its socket's inode in
/// /proc/net, then the one process holding it), so a client that lives a few milliseconds is
/// still named. A port nobody here holds (forwarded traffic) isn't looked up again for two
/// seconds, and no more than 50 lookups a second are made.
struct Names {
    owners: Owners,
    missed: HashMap<(u8, u16), std::time::Instant>,
    budget: (std::time::Instant, u32),
}

impl Names {
    fn new() -> Names {
        Names { owners: Owners::system(), missed: HashMap::new(), budget: (std::time::Instant::now(), 0) }
    }

    fn lookup(&mut self, d: &Decoded, pkttype: u8) -> String {
        let (Some((sip, dip)), Some((sp, dp))) = (d.ip, d.ports) else { return String::new() };
        if self.owners.read_at.is_none_or(|t| t.elapsed().as_secs() >= 5) {
            self.owners = Owners::system();
            self.missed.clear();
        }
        let p = self.owners.lookup(d, pkttype);
        if !p.is_empty() {
            return p;
        }
        let ends: Vec<(IpAddr, u16)> = match pkttype {
            4 => vec![(sip, sp)],
            0..=2 => vec![(dip, dp)],
            _ => vec![(sip, sp), (dip, dp)],
        };
        for (ip, port) in ends {
            let key = (d.l4, port);
            if self.missed.get(&key).is_some_and(|t| t.elapsed().as_secs() < 2) {
                continue;
            }
            if self.budget.0.elapsed().as_secs() >= 1 {
                self.budget = (std::time::Instant::now(), 0);
            }
            if self.budget.1 >= 50 {
                return String::new();
            }
            self.budget.1 += 1;
            match find_owner(d.l4, ip, port) {
                Some(prog) => {
                    self.owners.socks.entry(key).or_default().push((Some(ip), prog.clone()));
                    return prog;
                }
                None => {
                    if self.missed.len() > 10_000 {
                        self.missed.clear();
                    }
                    self.missed.insert(key, std::time::Instant::now());
                }
            }
        }
        String::new()
    }
}

/// The program holding the local socket on `port` (TCP 6 or UDP 17), from /proc: the socket's
/// inode in /proc/net/tcp or udp (and their IPv6 tables), then the process with a descriptor on
/// it. Done while the packet is fresh, as fast as it can be: a client that sends one datagram
/// and exits within a millisecond can still be gone.
fn find_owner(l4: u8, _ip: IpAddr, port: u16) -> Option<String> {
    let files: [&str; 2] = if l4 == 6 { ["/proc/net/tcp", "/proc/net/tcp6"] } else { ["/proc/net/udp", "/proc/net/udp6"] };
    let hex = format!(":{port:04X} ");
    let mut inodes = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for line in text.lines().skip(1) {
            // sl local_address rem_address st ... inode: the port ends the local address
            let mut w = line.split_whitespace();
            let (Some(local), Some(inode)) = (w.nth(1), w.nth(7)) else { continue };
            if format!("{local} ").ends_with(&hex) && let Ok(i) = inode.parse::<u64>() && i != 0 {
                inodes.push(i);
            }
        }
    }
    if inodes.is_empty() {
        return None;
    }
    let want: Vec<String> = inodes.iter().map(|i| format!("socket:[{i}]")).collect();
    // newest first: a client that lives a few milliseconds is nearly always among the last started
    let mut pids = crate::sys::proc::pids();
    pids.sort_unstable_by(|a, b| b.cmp(a));
    for pid in pids {
        let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for e in rd.flatten() {
            if std::fs::read_link(e.path()).is_ok_and(|t| want.iter().any(|w| t.as_os_str() == w.as_str())) {
                return netegress::identify(std::path::Path::new("/proc"), pid as u32).map(|w| w.program);
            }
        }
    }
    None
}

/// Capture live, calling `each` for every packet that passes the filter (with its decoding and
/// the local program behind it), until the time or the count runs out, `stop` is set, or
/// capturing fails. `tick` runs about once a second with the kernel's drop count so far.
pub fn run_live(s: &Setup, stop: &std::sync::atomic::AtomicBool, each: &mut dyn FnMut(&Packet, &Decoded, &str), tick: &mut dyn FnMut(u64)) -> Result<Ended, String> {
    let mut live = Live::open(s.iface.as_deref(), s.promisc, s.snap)?;
    // capturing is sniffing (ATT&CK T1040): the system log says when, where and by whom, so a
    // capture that wasn't meant is there to be found
    let what = format!(
        "packet capture on {}{}{} by uid {}{}",
        s.iface.as_deref().unwrap_or("every interface"),
        if s.promisc { " (promiscuous)" } else { "" },
        s.write.as_ref().map(|p| format!(", saved to {}", p.display())).unwrap_or_default(),
        // SAFETY: getuid has no preconditions.
        unsafe { libc::getuid() },
        // SAFETY: as above.
        match unsafe { libc::getuid() } {
            0 => std::env::var("SUDO_USER").map(|u| format!(" (sudo from {})", crate::util::sanitize(&u))).unwrap_or_default(),
            _ => String::new(),
        }
    );
    syslog(&format!("started: {what}"));
    let mut file = match &s.write {
        Some(p) => Some((p.display().to_string(), crate::sys::pcapfile::Writer::create(p, s.snap as u32, s.size)?)),
        None => None,
    };
    let mut names = Names::new();
    let start = std::time::Instant::now();
    let mut last_tick = start;
    let mut end = Ended::default();
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            end.why = "stopped".into();
            break;
        }
        if s.seconds > 0 && start.elapsed().as_secs() >= s.seconds {
            end.why = format!("{} s", s.seconds);
            break;
        }
        if last_tick.elapsed().as_millis() >= 1000 {
            last_tick = std::time::Instant::now();
            live.update_stats();
            if let Some((_, w)) = &mut file {
                let _ = w.flush();
            }
            tick(live.drops);
        }
        let Some(p) = live.next_packet()? else { continue };
        end.read += 1;
        let d = decode(&p);
        if s.filter.as_ref().is_some_and(|f| !matches(f, &d)) {
            continue;
        }
        end.passed += 1;
        if let Some((path, w)) = &mut file
            && let Err(e) = w.write(&p)
        {
            return Err(format!("{path}: {e}"));
        }
        let prog = names.lookup(&d, p.pkttype);
        each(&p, &d, &prog);
        if s.count > 0 && end.passed >= s.count {
            end.why = format!("{} packets", s.count);
            break;
        }
    }
    live.update_stats();
    end.dropped = live.drops;
    end.secs = start.elapsed().as_secs_f64();
    syslog(&format!("ended after {:.0} s, {} packet(s) passed: {what}", end.secs, end.passed));
    if let Some((path, mut w)) = file {
        w.flush().map_err(|e| format!("{path}: {e}"))?;
        end.file = Some((path, w.packets, w.full));
    }
    Ok(end)
}

/// Read a pcap or pcapng file the same way: `each` for every packet that passes the filter, up
/// to `count` (0: all). The note says why reading stopped early, if it did.
pub fn run_file(path: &std::path::Path, filter: Option<&Filter>, count: u64, stop: &std::sync::atomic::AtomicBool, each: &mut dyn FnMut(&Packet, &Decoded, &str)) -> Result<(Ended, Option<String>), String> {
    let mut r = crate::sys::pcapfile::Reader::open(path)?;
    let mut end = Ended::default();
    let (mut first, mut last) = (f64::MAX, f64::MIN);
    while let Some(p) = r.next_packet() {
        let t = p.sec as f64 + f64::from(p.nsec) / 1e9;
        first = first.min(t);
        last = last.max(t);
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            end.why = "stopped".into();
            break;
        }
        end.read += 1;
        let d = decode(&p);
        if filter.is_some_and(|f| !matches(f, &d)) {
            continue;
        }
        end.passed += 1;
        each(&p, &d, "");
        if count > 0 && end.passed >= count {
            end.why = format!("{count} packets");
            break;
        }
    }
    if end.why.is_empty() {
        end.why = "the end of the file".into();
    }
    end.secs = if last >= first { last - first } else { 0.0 };
    let unknown: Vec<String> = r.links.iter().filter(|l| ![LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LOOP, LINKTYPE_LINUX_SLL, LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_LINUX_SLL2].contains(l)).map(|l| l.to_string()).collect();
    let note = match (r.note, unknown.is_empty()) {
        (Some(n), _) => Some(n),
        (None, false) => Some(format!("link type {} isn't decoded: those packets show as their bytes only", unknown.join(", "))),
        _ => None,
    };
    Ok((end, note))
}

/// A line to the system log as ctrlpanel-capture (notice).
fn syslog(msg: &str) {
    let Ok(m) = std::ffi::CString::new(crate::util::sanitize(msg)) else { return };
    // SAFETY: the identifier is a static C string, the format a static "%s" given one string.
    unsafe {
        libc::openlog(c"ctrlpanel-capture".as_ptr(), libc::LOG_PID, libc::LOG_AUTH);
        libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), m.as_ptr());
        libc::closelog();
    }
}

/// The time of day of a packet, here: 14:03:07.123456.
pub fn clock(sec: i64, nsec: u32) -> String {
    // SAFETY: tm is plain data, filled by localtime_r from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t: libc::time_t = sec;
    // SAFETY: both pointers are valid for the call.
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:02}:{:02}:{:02}.{:06}", tm.tm_hour, tm.tm_min, tm.tm_sec, nsec / 1000)
}

/// The direction of a packet, in a word.
pub fn dir(pkttype: u8) -> &'static str {
    DIR_NAMES.get(usize::from(pkttype)).copied().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        let total = (20 + l4.len()) as u16;
        let mut v = vec![0x45, 0, (total >> 8) as u8, total as u8, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0];
        v.extend_from_slice(&src);
        v.extend_from_slice(&dst);
        v.extend_from_slice(l4);
        v
    }

    fn udp(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let l = (8 + payload.len()) as u16;
        [sp.to_be_bytes().to_vec(), dp.to_be_bytes().to_vec(), l.to_be_bytes().to_vec(), vec![0, 0], payload.to_vec()].concat()
    }

    fn tcp(sp: u16, dp: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        [sp.to_be_bytes().to_vec(), dp.to_be_bytes().to_vec(), vec![0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0], payload.to_vec()].concat()
    }

    fn pkt(proto: u16, data: Vec<u8>) -> Packet {
        Packet { proto, len: data.len() as u32, data, pkttype: 4, ..Default::default() }
    }

    fn dns_query(name: &str, t: u16) -> Vec<u8> {
        let mut v = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.extend_from_slice(&[0, (t >> 8) as u8, t as u8, 0, 1]);
        v
    }

    /// A ClientHello with SNI, ALPN and supported_versions, as one TLS record.
    pub(crate) fn client_hello(sni: &str) -> Vec<u8> {
        let sn = [vec![0], (sni.len() as u16).to_be_bytes().to_vec(), sni.as_bytes().to_vec()].concat();
        let sni_ext = [vec![0, 0], ((sn.len() + 2) as u16).to_be_bytes().to_vec(), (sn.len() as u16).to_be_bytes().to_vec(), sn].concat();
        let alpn_list = [vec![2], b"h2".to_vec(), vec![8], b"http/1.1".to_vec()].concat();
        let alpn = [vec![0, 16], ((alpn_list.len() + 2) as u16).to_be_bytes().to_vec(), (alpn_list.len() as u16).to_be_bytes().to_vec(), alpn_list].concat();
        let sv = vec![0, 43, 0, 5, 4, 0x03, 0x04, 0x03, 0x03];
        let exts = [vec![0x0a, 0x0a, 0, 0], sni_ext, alpn, sv].concat();
        let body = [vec![3, 3], vec![7; 32], vec![0], vec![0, 4, 0x13, 0x01, 0x13, 0x02], vec![1, 0], (exts.len() as u16).to_be_bytes().to_vec(), exts].concat();
        let hs = [vec![1, 0], ((body.len()) as u16).to_be_bytes().to_vec(), body].concat();
        [vec![22, 3, 1], (hs.len() as u16).to_be_bytes().to_vec(), hs].concat()
    }

    #[test]
    fn dns_tls_http_ssh_decode() {
        // a DNS query and its answer, with a compression pointer
        let q = ip4([10, 0, 0, 2], [10, 0, 0, 1], 17, &udp(40000, 53, &dns_query("www.example.com", 1)));
        let d = decode(&pkt(0x0800, q));
        assert_eq!((d.proto.as_str(), d.src.as_str(), d.dst.as_str(), d.info.as_str(), d.app), ("DNS", "10.0.0.2:40000", "10.0.0.1:53", "query 0xabcd A www.example.com", "dns"));
        assert_eq!(d.names, vec![("dns".to_string(), "www.example.com".to_string())]);
        let mut r = dns_query("www.example.com", 1);
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 93, 184, 216, 34]);
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 1], [10, 0, 0, 2], 17, &udp(53, 40000, &r))));
        assert_eq!(d.info, "response 0xabcd A www.example.com → 93.184.216.34");
        // NXDOMAIN; a pointer loop is no name, not a hang
        let mut nx = dns_query("nope.invalid", 1);
        nx[2] = 0x81;
        nx[3] = 0x83;
        assert!(decode(&pkt(0x0800, ip4([1, 1, 1, 1], [10, 0, 0, 2], 17, &udp(53, 1, &nx)))).info.ends_with("NXDOMAIN"));
        let mut looped = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
        assert!(dns_name(&looped, 12).is_none());
        looped[13] = 200;
        assert!(dns_name(&looped, 12).is_none());
        // a name with odd bytes is escaped, never passed through
        let mut odd = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 0x1b, b'[', b'2', b'J', 1, b'.', 0, 0, 1, 0, 1];
        assert_eq!(dns_name(&odd, 12).unwrap().0, "\\x1b[2J.\\x2e");
        odd[12] = 0x80;
        assert!(dns_name(&odd, 12).is_none());
        // TLS ClientHello: SNI, ALPN, 1.3 offered; GREASE left out of the versions
        let ch = ip4([10, 0, 0, 2], [93, 184, 216, 34], 6, &tcp(51000, 443, 0x18, &client_hello("example.com")));
        let d = decode(&pkt(0x0800, ch));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("TLS", "Client Hello SNI example.com ALPN h2,http/1.1 (TLS 1.3 offered)"));
        assert_eq!(d.names, vec![("sni".to_string(), "example.com".to_string())]);
        // a ClientHello cut off in its server name still gives what's there
        let full = client_hello("averyveryverylongname.example.com");
        let cut = &full[..full.len() - 40];
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [1, 2, 3, 4], 6, &tcp(51000, 443, 0x18, cut))));
        assert!(d.info.starts_with("Client Hello SNI avery"), "{}", d.info);
        // HTTP request with its Host; a response; SSH's identification
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.org\r\nUser-Agent: curl/8\r\n\r\n";
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &tcp(51001, 80, 0x18, req))));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("HTTP", "GET /index.html HTTP/1.1 (Host example.org)"));
        assert_eq!(d.names, vec![("http".to_string(), "example.org".to_string())]);
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 1], [10, 0, 0, 2], 6, &tcp(80, 51001, 0x18, b"HTTP/1.1 404 Not Found\r\nServer: x\r\n\r\n"))));
        assert_eq!(d.info, "HTTP/1.1 404 Not Found");
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 1], [10, 0, 0, 2], 6, &tcp(22, 51002, 0x18, b"SSH-2.0-OpenSSH_9.6\r\n"))));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("SSH", "SSH-2.0-OpenSSH_9.6"));
        // plain TCP
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &tcp(51003, 8080, 0x02, &[]))));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("TCP", "51003 → 8080 [SYN] len 0"));
    }

    #[test]
    fn arp_icmp_dhcp_quic_ipv6_decode() {
        let arp = [vec![0, 1, 8, 0, 6, 4, 0, 1], vec![2, 0, 0, 0, 0, 1], vec![10, 0, 0, 2], vec![0; 6], vec![10, 0, 0, 1]].concat();
        let d = decode(&pkt(0x0806, arp));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("ARP", "who has 10.0.0.1? tell 10.0.0.2"));
        let echo = ip4([10, 0, 0, 2], [10, 0, 0, 1], 1, &[8, 0, 0, 0, 0, 7, 0, 3]);
        assert_eq!(decode(&pkt(0x0800, echo)).info, "echo request id 7 seq 3");
        // port unreachable, quoting a UDP packet to 10.0.0.1:53
        let inner = ip4([10, 0, 0, 2], [10, 0, 0, 1], 17, &udp(4000, 53, &[]));
        let unr = ip4([10, 0, 0, 1], [10, 0, 0, 2], 1, &[[3, 3, 0, 0, 0, 0, 0, 0].to_vec(), inner].concat());
        assert_eq!(decode(&pkt(0x0800, unr)).info, "port unreachable for udp 10.0.0.1:53");
        // DHCP REQUEST with a host name and the address asked for
        let mut bootp = vec![0u8; 240];
        bootp[0] = 1;
        bootp[2] = 6;
        bootp[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        bootp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        bootp.extend_from_slice(&[53, 1, 3, 12, 5, b'h', b'o', b's', b't', b'1', 50, 4, 10, 0, 0, 9, 255]);
        let d = decode(&pkt(0x0800, ip4([0, 0, 0, 0], [255, 255, 255, 255], 17, &udp(68, 67, &bootp))));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("DHCP", "REQUEST from 02:00:00:00:00:09 (host1) for 10.0.0.9"));
        // QUIC v1 Initial on 443; not QUIC elsewhere without a known version
        let q = [vec![0xc3, 0, 0, 0, 1, 8], vec![1; 8], vec![0; 20]].concat();
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [1, 1, 1, 1], 17, &udp(50000, 443, &q))));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("QUIC", "Initial v1, DCID 8 bytes (the server name is encrypted)"));
        let junk = [vec![0xc3, 1, 2, 3, 4], vec![0; 20]].concat();
        assert_eq!(decode(&pkt(0x0800, ip4([10, 0, 0, 2], [1, 1, 1, 1], 17, &udp(50000, 9999, &junk)))).proto, "UDP");
        // IPv6 with a hop-by-hop header, then ICMPv6 neighbor solicitation
        let mut v6p = vec![0x60, 0, 0, 0, 0, 32, 0, 255];
        v6p.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6p.extend_from_slice(&[0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, 2]);
        v6p.extend_from_slice(&[58, 0, 0, 0, 0, 0, 0, 0]);
        v6p.extend_from_slice(&[135, 0, 0, 0, 0, 0, 0, 0, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let d = decode(&pkt(0x86dd, v6p));
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("ICMPv6", "neighbor solicitation for fe80::2"));
        // a fragment isn't read past its IP header; garbage doesn't panic
        let mut frag = ip4([10, 0, 0, 2], [10, 0, 0, 1], 17, &udp(1, 2, &[]));
        frag[6] = 0;
        frag[7] = 10;
        assert!(decode(&pkt(0x0800, frag)).info.starts_with("fragment of UDP at offset 80"));
        for proto in [0x0800, 0x86dd, 0x0806, 0x8100, 0x1234] {
            for n in 0..64usize {
                let _ = decode(&pkt(proto, (0..n).map(|i| (i * 37 + n) as u8).collect()));
            }
        }
    }

    #[test]
    fn link_types_from_files() {
        let ipv4 = ip4([10, 0, 0, 2], [10, 0, 0, 1], 1, &[8, 0, 0, 0, 0, 1, 0, 1]);
        let eth = [vec![0xff; 6], vec![2, 0, 0, 0, 0, 1], vec![0x81, 0, 0, 5, 8, 0], ipv4.clone()].concat();
        let p = from_link(LINKTYPE_ETHERNET, &eth, eth.len() as u32);
        assert_eq!((p.proto, p.pkttype, p.data.clone(), p.len), (0x0800, 1, ipv4.clone(), ipv4.len() as u32));
        let sll = [vec![0, 4, 0, 1, 0, 6], vec![2, 0, 0, 0, 0, 1, 0, 0], vec![8, 0], ipv4.clone()].concat();
        let p = from_link(LINKTYPE_LINUX_SLL, &sll, sll.len() as u32);
        assert_eq!((p.proto, p.pkttype, p.addr.len()), (0x0800, 4, 6));
        let p = from_link(LINKTYPE_RAW, &ipv4, ipv4.len() as u32);
        assert_eq!(p.proto, 0x0800);
        let null = [vec![2, 0, 0, 0], ipv4.clone()].concat();
        assert_eq!(from_link(LINKTYPE_NULL, &null, null.len() as u32).proto, 0x0800);
        let lp = [vec![0, 0, 0, 30], ipv4.clone()].concat();
        assert_eq!(from_link(LINKTYPE_LOOP, &lp, lp.len() as u32).proto, 0x86dd);
        // short frames: no panic, nothing recognised
        for link in [0, 1, 101, 108, 113, 276, 999] {
            for n in 0..24 {
                let _ = decode(&from_link(link, &vec![0x45; n], n as u32));
            }
        }
    }

    #[test]
    fn filters() {
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [93, 184, 216, 34], 6, &tcp(51000, 443, 0x18, &client_hello("example.com")))));
        let f = |s: &str| parse_filter(s).unwrap().unwrap();
        for (s, want) in [
            ("tcp", true),
            ("udp", false),
            ("tcp port 443", true),
            ("tcp and port 443", true),
            ("src port 443", false),
            ("dst port 443", true),
            ("portrange 400-500", true),
            ("host 10.0.0.2", true),
            ("src 10.0.0.2", true),
            ("dst host 10.0.0.2", false),
            ("net 93.184.0.0/16", true),
            ("net 10.0.0.0/8 and not port 22", true),
            ("tls", true),
            ("dns or http", false),
            ("not (dns or http)", true),
            ("! udp && (port 80 || port 443)", true),
            ("ip6", false),
            ("net 0.0.0.0/0", true),
        ] {
            assert_eq!(matches(&f(s), &d), want, "{s}");
        }
        assert_eq!(parse_filter("   ").unwrap(), None);
        for bad in ["host example.com", "port 70000", "net 10.0.0.0/40", "(tcp", "tcp )", "frobnicate", "portrange 9-1", "src", "and"] {
            assert!(parse_filter(bad).is_err(), "{bad}");
        }
        assert!(parse_filter(&"( ".repeat(20)).is_err());
    }

    #[test]
    fn stats_flows_names_owners() {
        let mut st = Stats::default();
        let out = pkt(0x0800, ip4([10, 0, 0, 2], [93, 184, 216, 34], 6, &tcp(51000, 443, 0x18, &client_hello("example.com"))));
        let mut back = pkt(0x0800, ip4([93, 184, 216, 34], [10, 0, 0, 2], 6, &tcp(443, 51000, 0x10, &[])));
        back.pkttype = 0;
        let ss = "tcp ESTAB 0 0 10.0.0.2:51000 93.184.216.34:443 users:((\"curl\",pid=999999,fd=5))\nudp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:((\"dhclient\",pid=999998,fd=6))\n";
        let own = Owners::read(ss, std::path::Path::new("/nonexistent"));
        for p in [&out, &back, &out] {
            let d = decode(p);
            let prog = own.lookup(&d, p.pkttype);
            assert_eq!(prog, "curl");
            st.add(p, &d, &prog);
        }
        assert_eq!(st.flows.len(), 1);
        let f = st.flows.values().next().unwrap();
        assert_eq!((f.proto.as_str(), f.a.as_str(), f.b.as_str(), f.packets_ab, f.packets_ba, f.program.as_str(), f.name.as_str()), ("TCP TLS", "10.0.0.2:51000", "93.184.216.34:443", 2, 1, "curl", "example.com"));
        let n = &st.names["sni example.com"];
        assert_eq!((n.count, n.client.as_str()), (2, "10.0.0.2"));
        assert_eq!(st.hosts["10.0.0.2"].packets, 3);
        assert_eq!(st.protos["TLS"].0, 2);
        // a port nobody here has: no program
        let other = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], 6, &tcp(40000, 22, 0x02, &[]))));
        assert_eq!(own.lookup(&other, 4), "");
        // the caps hold
        let mut st = Stats::default();
        for i in 0..(FLOWS_MAX as u32 + 50) {
            let p = pkt(0x0800, ip4([10, 0, (i >> 8) as u8, i as u8], [10, 1, 0, 1], 17, &udp(1000, 2000, &[])));
            st.add(&p, &decode(&p), "");
        }
        assert!(st.flows.len() == FLOWS_MAX && st.untracked >= 50);
    }

    #[test]
    fn hexdump_lines() {
        let h = hexdump(b"GET / HTTP/1.1\r\nHost: a\r\n", 64);
        assert_eq!(h[0], "0000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..");
        assert_eq!(h.len(), 2);
    }
}
