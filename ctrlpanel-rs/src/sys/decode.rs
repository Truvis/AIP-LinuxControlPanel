// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! What a packet says: the decoders of Network › Capture, and of every other reader of packets.
//!
//! They read bytes that anyone on the network chose: safe Rust only, every offset checked (`get`),
//! loops bounded, every name escaped before it is shown. They run in the process without rights
//! ([`crate::sys::capworker`]), never as root.
//!
//! Read here: ARP, IPv4 and IPv6 (extension headers, fragments), TCP, UDP, ICMP and ICMPv6. What a
//! payload is, [`crate::sys::proto`] says; written out here are DNS, mDNS and LLMNR (RFC 1035, name
//! compression), TLS records, the ClientHello (hello.rs) and ServerHello (RFC 8446 4.1.2), HTTP/1
//! requests and responses (RFC 9112), DHCP (RFC 2131, 2132), SSH's identification line (RFC 4253
//! 4.2), NTP and QUIC's long header with the ClientHello inside the first packet (quic.rs). The other
//! protocols of the table show what their recogniser notes.
//!
//! **Nothing that can be a secret is shown unless somebody asks for it** ([`Known::whole`]): the address
//! in an HTTP request ends at its `?`, and [`Decoded::open`] says how much of a packet's bytes are
//! headers, which are shown in any case; the payload behind them only when [`proto::may_show`] says so.
//!
//! [`decode_with`] writes a packet out for a person. [`head`] is for whoever looks at every packet: its ends,
//! ports and payload without an allocation, and what it says is what `decode_with` says.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::sys::hello::{self, Hello};
use crate::sys::{proto, quic};

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LOOP: u32 = 108;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_IPV6: u32 = 229;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// ARPHRD_ETHER (linux/if_arp.h).
const ARPHRD_ETHER: u16 = 1;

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
    /// The number of its VLAN: of the tag the kernel or [`from_link`] took off, or of the one still in
    /// the data. The outer one of two (QinQ), as that is the one the kernel takes off.
    pub vlan: Option<u16>,
}

/// The head of a packet, without any allocation: all that a list of flows needs.
#[derive(Clone, Copy, Debug)]
pub struct Head<'a> {
    pub l3: u8,
    pub l4: u8,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub sport: u16,
    pub dport: u16,
    pub flags: u8,
    pub seq: u32,
    /// the number expected next, where the flag ACK is set
    pub ack: u32,
    pub vlan: Option<u16>,
    /// what follows the TCP or UDP header, as far as it was captured
    pub payload: &'a [u8],
    /// how long that is on the wire (the IP length less the headers: right also when the packet was cut short)
    pub payload_len: u32,
    /// not the first piece of an IP packet in pieces: no ports are known
    pub piece: bool,
}

impl Head<'_> {
    /// Its ports, where it has any.
    pub fn ports(&self) -> Option<(u16, u16)> {
        (matches!(self.l4, TCP | UDP) && !self.piece && (self.sport, self.dport) != (0, 0)).then_some((self.sport, self.dport))
    }
}

const TCP: u8 = 6;
const UDP: u8 = 17;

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
    // the octets of the link layer's header
    let mut cut = 0usize;
    match link {
        LINKTYPE_ETHERNET if f.len() >= 14 => {
            p.addr = f[6..12].to_vec();
            p.hatype = ARPHRD_ETHER;
            if f[0] & 1 == 1 {
                p.pkttype = if f[0..6] == [0xff; 6] { 1 } else { 2 };
            }
            let mut t = be16(f, 12).unwrap_or(0);
            cut = 14;
            // 802.1Q and 802.1ad tags, two at most
            for _ in 0..2 {
                if matches!(t, 0x8100 | 0x88a8 | 0x9100) && f.len() >= cut + 4 {
                    p.vlan = p.vlan.or(be16(f, cut).map(|tci| tci & 0x0fff));
                    t = be16(f, cut + 2).unwrap_or(0);
                    cut += 4;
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
            cut = 16;
        }
        LINKTYPE_LINUX_SLL2 if f.len() >= 20 => {
            p.proto = be16(f, 0).unwrap_or(0);
            p.ifindex = be32(f, 4).unwrap_or(0) as i32;
            p.hatype = be16(f, 8).unwrap_or(0);
            p.pkttype = f[10];
            let n = (f[11] as usize).min(8);
            p.addr = f[12..12 + n].to_vec();
            cut = 20;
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
            cut = 4;
        }
        _ => {}
    }
    p.data = f.get(cut..).unwrap_or(&[]).to_vec();
    p.len = orig.saturating_sub(cut as u32);
    // a tag that a cooked capture left in the data
    p.vlan = head(&p).vlan;
    p
}

/// The head of a packet: the same ends, ports and protocol as [`decode_with`] (a test holds the two together).
/// What it can't read stays 0, None or empty. ARP has its two addresses, and l3 0. A piece of an IP packet
/// that isn't the first has the protocol of the whole, no payload to look at, and in `payload_len` what it
/// carries. No length is believed beyond the packet's own: the kernel drops an IP packet that claims more
/// (v6.12 net/ipv4/ip_input.c:515, net/ipv6/ip6_input.c:267), so `len` has to be the length on the wire.
pub fn head(p: &Packet) -> Head<'_> {
    let nothing = Head { l3: 0, l4: 0, src: None, dst: None, sport: 0, dport: 0, flags: 0, seq: 0, ack: 0, vlan: p.vlan, payload: &[], payload_len: 0, piece: false };
    let wire = p.len.max(p.data.len() as u32);
    let (mut proto, mut b, mut cut) = (p.proto, &p.data[..], 0);
    let mut h = nothing;
    // tags left in the data, as in decode
    for _ in 0..2 {
        if matches!(proto, 0x8100 | 0x88a8)
            && let Some((tag, rest)) = b.split_at_checked(4)
        {
            h.vlan = h.vlan.or(be16(tag, 0).map(|tci| tci & 0x0fff));
            proto = be16(tag, 2).unwrap_or(0);
            b = rest;
            cut += 4;
        }
    }
    network_head(&mut h, proto, b, wire - cut);
    if cut > 0 && h.src.is_none()
        && let Some(proto) = without_its_tag(p)
    {
        h = nothing;
        network_head(&mut h, proto, &p.data, wire);
    }
    h
}

/// Before Linux 6.11, on RHEL 8.10 and 9.6 too, a packet going out on a VLAN whose tag the network card
/// doesn't write comes with the tag's type although its data starts behind the tag (v6.10
/// net/packet/af_packet.c:3485 and 2155; v6.11 has vlan_get_protocol_dgram). Such a packet is IP, and
/// exactly as long as it says.
fn without_its_tag(p: &Packet) -> Option<u16> {
    match p.data.first()? >> 4 {
        4 if u32::from(be16(&p.data, 2)?) == p.len => Some(0x0800),
        6 if u32::from(be16(&p.data, 4)?) + 40 == p.len => Some(0x86dd),
        _ => None,
    }
}

/// The network layer, `wire` octets long, of which `b` was captured (`b` is never the longer one, here and
/// in what follows).
fn network_head<'a>(h: &mut Head<'a>, proto: u16, b: &'a [u8], wire: u32) {
    match proto {
        0x0800 => {
            let (Some(&vh), Some(total), Some(frag), Some(&l4), Some(src), Some(dst)) = (b.first(), be16(b, 2), be16(b, 6), b.get(9), v4(b, 12), v4(b, 16)) else { return };
            let ihl = usize::from(vh & 0x0f) * 4;
            if vh >> 4 != 4 || ihl < 20 || b.len() < ihl {
                return;
            }
            (h.l3, h.src, h.dst) = (4, Some(src.into()), Some(dst.into()));
            // 0 where the card cuts the packet up, less than captured for Ethernet padding
            let len = if usize::from(total) >= ihl { wire.min(total.into()) } else { wire };
            h.piece = frag & 0x1fff != 0;
            transport_head(h, l4, within(b, ihl, len), len.saturating_sub(ihl as u32));
        }
        0x86dd => {
            let (Some(&vh), Some(plen), Some(&first), Some(src), Some(dst)) = (b.first(), be16(b, 4), b.get(6), v6(b, 8), v6(b, 24)) else { return };
            if vh >> 4 != 6 {
                return;
            }
            (h.l3, h.src, h.dst) = (6, Some(src.into()), Some(dst.into()));
            let len = if plen > 0 { wire.min(40 + u32::from(plen)) } else { wire };
            let (mut next, mut pos) = (first, 40);
            // extension headers, eight at most, as in decode
            for _ in 0..8 {
                let (Some(&n), Some(&l)) = (b.get(pos), b.get(pos + 1)) else { break };
                pos += match next {
                    0 | 43 | 60 => (usize::from(l) + 1) * 8,
                    44 => {
                        let Some(frag) = be16(b, pos + 2) else { break };
                        h.piece = frag >> 3 != 0;
                        8
                    }
                    51 => (usize::from(l) + 2) * 4,
                    _ => break,
                };
                next = n;
                if h.piece {
                    break;
                }
            }
            // 59: no next header
            if h.piece || next != 59 {
                transport_head(h, next, within(b, pos, len), len.saturating_sub(pos as u32));
            }
        }
        // Ethernet and IPv4
        0x0806 if b.get(4..6) == Some(&[6, 4]) => {
            if let (Some(sender), Some(target)) = (v4(b, 14), v4(b, 24)) {
                (h.src, h.dst) = (Some(sender.into()), Some(target.into()));
            }
        }
        _ => {}
    }
}

/// What was captured of the octets from `from` to `to`.
fn within(b: &[u8], from: usize, to: u32) -> &[u8] {
    b.get(from..b.len().min(to as usize)).unwrap_or(&[])
}

/// The transport layer, `wire` octets long.
fn transport_head<'a>(h: &mut Head<'a>, l4: u8, b: &'a [u8], wire: u32) {
    h.l4 = l4;
    match l4 {
        6 | 17 if h.piece => h.payload_len = wire,
        // decode wants the header as far as the window
        6 => {
            let (Some(sport), Some(dport), Some(seq), Some(ack), Some(&off), Some(&flags), Some(_)) = (be16(b, 0), be16(b, 2), be32(b, 4), be32(b, 8), b.get(12), b.get(13), be16(b, 14)) else { return };
            (h.sport, h.dport, h.seq, h.ack, h.flags) = (sport, dport, seq, ack, flags);
            let off = u32::from(off >> 4) * 4;
            if off >= 20 {
                h.payload = within(b, off as usize, wire);
                h.payload_len = wire.saturating_sub(off);
            }
        }
        17 => {
            let (Some(sport), Some(dport), Some(ulen)) = (be16(b, 0), be16(b, 2), be16(b, 4)) else { return };
            (h.sport, h.dport) = (sport, dport);
            let len = if ulen >= 8 { wire.min(ulen.into()) } else { wire };
            h.payload = within(b, 8, len);
            h.payload_len = len.saturating_sub(8);
        }
        _ => {}
    }
}

/// How the name of the other end is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NameBy {
    Tls,
    Quic,
    Http,
    Dns,
}

/// What a recogniser of [`crate::sys::proto`] is told besides the bytes.
pub struct Ctx {
    pub l4: u8,
    pub sport: u16,
    pub dport: u16,
    /// From the side that began (None: not known).
    pub to_server: Option<bool>,
    /// What this connection was recognised as before.
    pub known: Option<&'static str>,
}

/// What was recognised. No text in it comes from a secret: `note` is made of words of our own.
#[derive(Clone, Debug)]
pub struct Seen {
    pub word: &'static str,
    /// The bytes said so, not only the port.
    pub sure: bool,
    pub note: String,
    pub names: Vec<(NameBy, String)>,
    pub answers: Vec<(IpAddr, String)>,
    /// The question a DNS message asks or answers: its ID and name, to match answers to questions.
    pub question: Option<(u16, String)>,
    pub reply: bool,
}

/// One application protocol.
pub struct App {
    /// The filter's word for it.
    pub word: &'static str,
    /// What the pages show.
    pub label: &'static str,
    pub tcp: &'static [u16],
    pub udp: &'static [u16],
    /// Nothing secret can be in its bytes: they may be shown to whoever looks at the packet.
    pub payload_ok: bool,
    pub test: fn(&[u8], &Ctx) -> Option<Seen>,
}

/// One layer of a decoded packet, for the detail view.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Names seen: ("dns", query, in small letters), ("sni", the server name in TLS or QUIC, as well),
    /// ("http", Host), ("dhcp", host name).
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
    /// It answers: what was asked for was asked by the other end.
    #[serde(skip)]
    pub reply: bool,
    /// The octets of the packet up to here are headers, read above. What follows can be a secret.
    #[serde(skip)]
    pub open: usize,
    /// What was recognised in the payload, for [`proto::may_show`].
    #[serde(skip)]
    pub seen: Option<Seen>,
}

/// What is known of a packet besides its bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Known<'a> {
    /// What its connection was recognised as, for sure, by other packets.
    pub app: Option<&'static str>,
    pub to_server: Option<bool>,
    /// The ClientHello that is whole with this packet, put together from it and others.
    pub hello: Option<&'a Hello>,
    /// Open a QUIC packet for the name inside. That takes 20 microseconds, so not for every packet that comes: a
    /// tracker of flows does it for the few that count, and gives the result as `hello`.
    pub unlock: bool,
    /// Somebody asked to see everything: request lines aren't cut at the `?`.
    pub whole: bool,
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
pub fn ip_proto_name(n: u8) -> String {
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

/// Decode a packet by itself, for the tests.
#[cfg(test)]
pub fn decode(p: &Packet) -> Decoded {
    decode_with(p, &Known { unlock: true, ..Known::default() })
}

/// The type of what a packet holds (an EtherType), behind two VLAN tags at most, and where that begins.
fn untagged(p: &Packet) -> (u16, usize) {
    let (mut proto, mut at) = (p.proto, 0);
    for _ in 0..2 {
        if matches!(proto, 0x8100 | 0x88a8)
            && let Some(t) = be16(&p.data, at + 2)
        {
            proto = t;
            at += 4;
        }
    }
    (proto, at)
}

/// Is it ARP, readable or not?
pub fn is_arp(p: &Packet) -> bool {
    untagged(p).0 == 0x0806
}

/// Decode a packet, with what is known of its connection.
pub fn decode_with(p: &Packet, k: &Known) -> Decoded {
    let mut d = Decoded::default();
    let (proto, at) = untagged(p);
    let tag = |d: &mut Decoded, id: u16, more: &str| d.layer("VLAN", vec![("id", format!("{}{more}", id & 0x0fff))]);
    // the one the kernel took off, or a file's link type; a cooked capture can have it in its data instead
    let first = if at > 0 { be16(&p.data, 0).map(|t| t & 0x0fff) } else { None };
    if let Some(v) = p.vlan
        && first != Some(v)
    {
        tag(&mut d, v, "");
    }
    for i in 0..at / 4 {
        tag(&mut d, be16(&p.data, i * 4).unwrap_or(0), "");
    }
    let tags = d.layers.len();
    network(p, proto, at, &mut d, k);
    if at > 0 && d.ip.is_none()
        && let Some(proto) = without_its_tag(p)
    {
        // what was taken for a tag is the IP header
        d = Decoded { layers: d.layers.drain(..tags - at / 4).collect(), ..Decoded::default() };
        network(p, proto, 0, &mut d, k);
    }
    if d.src.is_empty() && !p.addr.is_empty() {
        d.src = mac(&p.addr);
    }
    d.open = d.open.min(p.data.len());
    d
}

/// The network layer, which begins at `at`.
fn network(p: &Packet, proto: u16, at: usize, d: &mut Decoded, k: &Known) {
    let b = p.data.get(at..).unwrap_or(&[]);
    d.open = at;
    match proto {
        0x0800 => ipv4(b, at, d, k),
        0x86dd => ipv6(b, at, d, k),
        0x0806 => {
            d.open = p.data.len();
            arp(b, d);
        }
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
}

fn ipv4(b: &[u8], at: usize, d: &mut Decoded, k: &Known) {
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
    d.open = at + ihl;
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
    transport(proto, &b[ihl..end], at + ihl, d, k);
}

fn ipv6(b: &[u8], at: usize, d: &mut Decoded, k: &Known) {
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
    d.open = at + 40;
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
                    d.open = at + pos + 8;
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
    d.open = at + pos;
    transport(next, b.get(pos..end).unwrap_or(&[]), at + pos, d, k);
}

/// In the order Wireshark lists them: [SYN, ACK], [FIN, PSH, ACK].
const TCP_FLAGS: [(u8, &str); 8] = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")];

/// The transport layer, which begins at `at` in the packet.
fn transport(proto: u8, b: &[u8], at: usize, d: &mut Decoded, k: &Known) {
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
            d.open = at + off.max(20);
            d.ports = Some((sp, dp));
            d.src = endpoint(src_ip, Some(sp));
            d.dst = endpoint(dst_ip, Some(dp));
            d.layer("TCP", vec![("source port", sp.to_string()), ("destination port", dp.to_string()), ("flags", flags.join(", ")), ("sequence", seq.to_string()), ("acknowledgement", ack.to_string()), ("window", win.to_string()), ("header length", off.to_string()), ("payload", format!("{} bytes", payload.len()))]);
            d.info = format!("{sp} → {dp} [{}] len {}", flags.join(", "), payload.len());
            application(&Ctx { l4: TCP, sport: sp, dport: dp, to_server: k.to_server, known: k.app }, payload, d, k);
        }
        17 => {
            d.proto = "UDP".into();
            let (Some(sp), Some(dp), Some(ulen)) = (be16(b, 0), be16(b, 2), be16(b, 4)) else {
                d.info = "UDP header cut short".into();
                return;
            };
            let end = if usize::from(ulen) >= 8 { usize::from(ulen).min(b.len()) } else { b.len() };
            let payload = b.get(8..end).unwrap_or(&[]);
            d.open = at + 8;
            d.ports = Some((sp, dp));
            d.src = endpoint(src_ip, Some(sp));
            d.dst = endpoint(dst_ip, Some(dp));
            d.layer("UDP", vec![("source port", sp.to_string()), ("destination port", dp.to_string()), ("length", ulen.to_string())]);
            d.info = format!("{sp} → {dp} len {}", payload.len());
            application(&Ctx { l4: UDP, sport: sp, dport: dp, to_server: k.to_server, known: k.app }, payload, d, k);
        }
        1 => {
            // what an echo carries, or the packet an error quotes, isn't a header
            d.open = at + 8;
            icmp(b, d);
        }
        58 => {
            // the neighbours' messages and multicast's have addresses in them, and nothing else
            d.open = at + if matches!(b.first(), Some(130..=137 | 143)) { b.len() } else { 8 };
            icmp6(b, d);
        }
        n => {
            d.proto = ip_proto_name(n);
            d.info = format!("{} bytes", b.len());
        }
    }
}

/// What a payload is: the word of its protocol, "" for none, and what the recogniser saw. First its bytes
/// (proto.rs). Where they are too few to be sure, the looser marks count that this program has always
/// gone by: a TLS record's header on any port, a DNS message, a DHCP one or a clock's on its own port, QUIC's
/// long header. Such a payload has a name then, and its bytes stay hidden. A port alone is no mark.
fn recognised(cx: &Ctx, b: &[u8]) -> (&'static str, Option<Seen>) {
    if b.is_empty() {
        return ("", None);
    }
    let seen = proto::recognise(b, cx);
    match &seen {
        // MySQL, PostgreSQL, FTP or HTTP before, and from here on TLS
        Some(s) if s.sure && s.note == proto::INSIDE_TLS => return ("tls", proto::recognise(b, &Ctx { known: Some("tls"), ..*cx })),
        Some(s) if s.sure => return (s.word, seen),
        _ => {}
    }
    let port = |p: u16| cx.sport == p || cx.dport == p;
    let is_dns = |b: &[u8]| dns(b, &mut Decoded::default(), "");
    let word = if cx.l4 == TCP {
        match b {
            // two octets of length first (only where a message starts the segment)
            [l0, l1, m @ ..] if port(53) && m.len() > 12 && usize::from(u16::from_be_bytes([*l0, *l1])) >= m.len() && is_dns(m) => "dns",
            [20..=24, 3, 0..=4, l0, l1, ..] if (1..=18_432).contains(&u16::from_be_bytes([*l0, *l1])) => "tls",
            _ if b.starts_with(b"SSH-") => "ssh",
            _ if http_line(b).is_some() => "http",
            _ => "",
        }
    } else {
        match b {
            _ if port(53) && is_dns(b) => "dns",
            _ if port(5353) && is_dns(b) => "mdns",
            _ if port(5355) && is_dns(b) => "llmnr",
            _ if (port(67) || port(68)) && b.get(236..240) == Some(&[0x63, 0x82, 0x53, 0x63]) => "dhcp",
            [f, ..] if port(123) && b.len() >= 48 && (1..=4).contains(&(f >> 3 & 7)) => "ntp",
            _ if quic_long(b, port(443) || port(8443)).is_some() => "quic",
            _ => "",
        }
    };
    (word, seen)
}

/// What [`word`] finds.
pub struct Said {
    /// The protocol's word, "" for none: the same as [`Decoded::app`].
    pub word: &'static str,
    /// The names in it, as in [`Decoded::names`], and whether it answers. None: they are only known when it is
    /// written out.
    pub names: Option<(Vec<(&'static str, String)>, bool)>,
}

/// What a packet's payload is, without writing anything out.
pub fn word(h: &Head, k: &Known) -> Said {
    if !matches!(h.l4, TCP | UDP) || h.payload.is_empty() {
        return Said { word: "", names: Some((vec![], false)) };
    }
    let (word, seen) = recognised(&Ctx { l4: h.l4, sport: h.sport, dport: h.dport, to_server: k.to_server, known: k.app }, h.payload);
    let names = match word {
        "dns" | "mdns" | "llmnr" => seen.and_then(|s| Some((dns_names(message(h.l4, h.payload), &s)?, s.reply))),
        "http" | "dhcp" => None,
        _ => Some((vec![], false)),
    };
    Said { word, names }
}

/// A DNS message: over TCP two octets of length come first.
fn message(l4: u8, b: &[u8]) -> &[u8] {
    if l4 == TCP { b.get(2..).unwrap_or(&[]) } else { b }
}

/// The names that a DNS message asks for, as its recogniser gives them: that is four at most, and mDNS asks for more at once.
fn dns_names(m: &[u8], s: &Seen) -> Option<Vec<(&'static str, String)>> {
    (s.sure && be16(m, 4)? <= 4).then(|| s.names.iter().map(|n| ("dns", n.1.clone())).collect())
}

/// The application layer.
fn application(cx: &Ctx, b: &[u8], d: &mut Decoded, k: &Known) {
    let (word, seen) = recognised(cx, b);
    // the end of a ClientHello that began in another segment has no mark of its own
    let word = if word.is_empty() && k.hello.is_some() { if cx.l4 == TCP { "tls" } else { "quic" } } else { word };
    if word.is_empty() {
        d.seen = seen;
        return;
    }
    (d.app, d.proto, d.reply) = (word, proto::label(word).into(), seen.as_ref().is_some_and(|s| s.reply));
    match word {
        "dns" | "mdns" | "llmnr" => {
            let m = message(cx.l4, b);
            dns(m, d, proto::label(word));
            if let Some(names) = seen.as_ref().and_then(|s| dns_names(m, s)) {
                d.names = names.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
            }
        }
        "tls" => tls(b, d, k),
        "http" => http(b, d, k),
        "dhcp" => dhcp(b, d),
        "ntp" => ntp(b, d),
        "quic" => quic(b, d, k),
        "ssh" => {
            let line = b.split(|c| *c == b'\n').next().unwrap_or(b);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            d.info = esc(&line[..line.len().min(120)]);
            d.layer("SSH", vec![("identification", d.info.clone())]);
        }
        _ => {
            // what its recogniser says, and it says nothing that could be a secret
            let note = seen.as_ref().map_or("", |s| &s.note);
            if !note.is_empty() {
                d.info = note.to_string();
            }
            d.layer(proto::label(word), vec![("says", note.to_string()), ("payload", format!("{} bytes", b.len()))]);
        }
    }
    d.seen = seen;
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

/// DNS (and mDNS, LLMNR: the same messages); false where it doesn't look like one, and nothing is written then.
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
    d.reply = response;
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
            // as proto.rs writes them: capitals mean nothing in a name (RFC 1035 2.3.3)
            d.names.push(("dns".into(), n.to_ascii_lowercase().replace(' ', "\\x20")));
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

/// TLS: the first record of the segment; for a handshake, what the ClientHello asks for, or the
/// ServerHello's version and cipher.
fn tls(b: &[u8], d: &mut Decoded, k: &Known) {
    if let Some(h) = k.hello {
        // whole only now, and the segment can begin anywhere in it
        d.info = client_hello(h);
        d.layer("TLS", [vec![("handshake", "ClientHello, put together from more than one segment".into())], hello_fields(h)].concat());
        name(d, "sni", h.name.as_deref());
        return;
    }
    let (ct, ver, rlen) = (b[0], be16(b, 1).unwrap_or(0), usize::from(be16(b, 3).unwrap_or(0)));
    let rec = b.get(5..(5 + rlen).min(b.len())).unwrap_or(&[]);
    d.info = match ct {
        20 => "Change Cipher Spec".into(),
        21 => format!("Alert{}", if rlen == 2 { format!(" level {} description {}", rec.first().unwrap_or(&0), rec.get(1).unwrap_or(&0)) } else { " (encrypted)".into() }),
        23 => format!("Application Data, {rlen} bytes"),
        24 => "Heartbeat".into(),
        _ => String::new(),
    };
    let kind = match ct {
        20 => "change_cipher_spec",
        21 => "alert",
        22 => "handshake",
        23 => "application_data",
        _ => "heartbeat",
    };
    let mut f: Vec<(&str, String)> = vec![("record", format!("{kind}, {}, {rlen} bytes", tls_version(ver)))];
    if ct == 22 {
        let (ht, body) = (rec.first().copied().unwrap_or(0), rec.get(4..).unwrap_or(&[]));
        match ht {
            1 => {
                let more = offers(body, true);
                let h = hello::read(&hello::records(b)).unwrap_or_default();
                d.info = client_hello(&h);
                f.extend(hello_fields(&h));
                f.push(("versions offered", more.versions.iter().map(|v| tls_version(*v)).filter(|v| v != "GREASE").collect::<Vec<_>>().join(", ")));
                f.push(("cipher suites", more.ciphers.to_string()));
                f.push(("handshake", "ClientHello".into()));
                name(d, "sni", h.name.as_deref());
            }
            2 => {
                let h = offers(body, false);
                let v = h.versions.first().copied().unwrap_or(h.legacy);
                d.info = format!("Server Hello {} {}{}", tls_version(v), cipher_name(h.cipher), if h.alpn.is_empty() { String::new() } else { format!(" ALPN {}", h.alpn.join(",")) });
                f.push(("version", tls_version(v)));
                f.push(("cipher", cipher_name(h.cipher)));
                f.push(("handshake", "ServerHello".into()));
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
}

/// The line of a ClientHello. Half a name is another name, so one that is cut is left out, and said to be.
fn client_hello(h: &Hello) -> String {
    format!(
        "Client Hello{}{}{}{}",
        match &h.name {
            Some(n) => format!(" SNI {n}"),
            None if h.whole => " (no SNI)".into(),
            None => " (the rest is in another packet)".into(),
        },
        if h.alpn.is_empty() { String::new() } else { format!(" ALPN {}", h.alpn.join(",")) },
        if h.version == 0x0304 { " (TLS 1.3 offered)" } else { "" },
        if h.ech { " (ECH: the name can be that of a front)" } else { "" }
    )
}

fn hello_fields(h: &Hello) -> Vec<(&'static str, String)> {
    vec![("server name", h.name.clone().unwrap_or_default()), ("ALPN", h.alpn.join(", ")), ("highest version offered", if h.version == 0 { String::new() } else { h.version_word().into() }), ("Encrypted ClientHello", if h.ech { "offered: the server name can be that of a front".into() } else { String::new() })]
}

/// A name seen, if there is one.
fn name(d: &mut Decoded, kind: &str, name: Option<&str>) {
    d.names.extend(name.filter(|n| !n.is_empty()).map(|n| (kind.to_string(), n.to_string())));
}

#[derive(Default)]
struct Offers {
    legacy: u16,
    alpn: Vec<String>,
    versions: Vec<u16>,
    ciphers: usize,
    cipher: u16,
}

/// What a ClientHello's or ServerHello's body (after the four-octet handshake header) offers. The name is
/// hello.rs's to read.
fn offers(b: &[u8], client: bool) -> Offers {
    let mut h = Offers { legacy: be16(b, 0).unwrap_or(0), ..Default::default() };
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
            break;
        }
        let x = &b[s..e];
        match t {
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

const METHODS: [&str; 10] = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND"];

/// The first line of an HTTP/1 message, and whether it is a request; None where it is neither.
fn http_line(b: &[u8]) -> Option<(&[u8], bool)> {
    let line = b[..b.len().min(4096)].split(|c| *c == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let request = METHODS.iter().any(|m| line.starts_with(m.as_bytes()) && line.get(m.len()) == Some(&b' ')) && line.windows(6).any(|w| w == b" HTTP/");
    (request || line.starts_with(b"HTTP/1.") && line.get(8) == Some(&b' ')).then_some((line, request))
}

/// An address without what can be a secret in it: the user and password in front of the host, and what
/// follows the `?` or `#` (tokens stand there, also behind a `#` in the answer of a login page). `whole`: it doesn't
/// go on in the next segment; else what looks like a host can be a user with half a password.
fn without_secrets(url: &str, whole: bool) -> String {
    let (scheme, rest) = url.split_once("://").map_or(("", url), |(s, r)| (s, r));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let rest = match authority.rfind('@') {
        _ if !scheme.is_empty() && !whole && authority.len() == rest.len() => "...".to_string(),
        Some(at) if !scheme.is_empty() => format!("...{}", &rest[at..]),
        _ => rest.to_string(),
    };
    let end = rest.find(['?', '#']).map(|i| i + 1).filter(|i| *i < rest.len());
    format!("{scheme}{}{}{}", if scheme.is_empty() { "" } else { "://" }, &rest[..end.unwrap_or(rest.len())], if end.is_some() { "..." } else { "" })
}

/// HTTP/1: a request line and its Host, or a status line.
fn http(b: &[u8], d: &mut Decoded, k: &Known) {
    let head = &b[..b.len().min(4096)];
    let line = head.split(|c| *c == b'\n').next().unwrap_or(head);
    let after = head.get(line.len()..).unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let request = !line.starts_with(b"HTTP/");
    // as much of the line as is shown, and no more when somebody wants all of it than a frame has room for
    let long = if k.whole { 900 } else { 200 };
    let shown = |s: String| if s.len() > long { format!("{}...", &s[..long]) } else { s };
    let address = |v: &[u8], whole: bool| if k.whole { esc(v) } else { without_secrets(&esc(v), whole) };
    let text = if request && !line.starts_with(b"PRI ") {
        // METHOD address HTTP/1.1; the last part is missing when the address goes on in the next segment
        let mut w = line.splitn(2, |c| *c == b' ');
        let (method, rest) = (w.next().unwrap_or(&[]), w.next().unwrap_or(&[]));
        let version = rest.windows(6).rposition(|w| w == b" HTTP/").unwrap_or(rest.len());
        shown(format!("{} {}", esc(method), address(&rest[..version], version < rest.len()))) + &esc(&rest[version..rest.len().min(version + 10)])
    } else {
        shown(esc(line))
    };
    let mut f: Vec<(&str, String)> = vec![(if request { "request" } else { "status" }, text.clone())];
    let mut host = None;
    for h in after.split_inclusive(|c| *c == b'\n').skip(1).take(64) {
        let ended = h.ends_with(b"\n");
        let h = h.strip_suffix(b"\n").unwrap_or(h);
        let h = h.strip_suffix(b"\r").unwrap_or(h);
        if h.is_empty() {
            break;
        }
        let Some(colon) = h.iter().position(|c| *c == b':') else { continue };
        let (key, v) = (String::from_utf8_lossy(&h[..colon]).to_ascii_lowercase(), h[colon + 1..].trim_ascii());
        let name = match key.as_str() {
            "host" => "host",
            "user-agent" => "user agent",
            "content-type" => "content type",
            "content-length" => "content length",
            "server" => "server",
            "location" => "location",
            _ => continue,
        };
        let v = shown(if name == "location" { address(v, ended) } else { esc(v) });
        if name == "host" {
            host = Some(v.clone());
        }
        f.push((name, v));
    }
    d.reply = !request;
    d.info = match &host {
        Some(h) if request => format!("{text} (Host {h})"),
        _ => text,
    };
    name(d, "http", host.as_deref());
    d.layer("HTTP", f);
}

const DHCP_TYPES: [&str; 9] = ["", "DISCOVER", "OFFER", "REQUEST", "DECLINE", "ACK", "NAK", "RELEASE", "INFORM"];

/// DHCP (BOOTP with the magic cookie): the message type, the client, the address, the host name.
fn dhcp(b: &[u8], d: &mut Decoded) {
    if b.len() < 240 {
        return;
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
    d.reply = b[0] == 2;
    let kind_name = DHCP_TYPES.get(usize::from(kind)).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or(format!("type {kind}"));
    let h = host.as_ref().map(|h| format!(" ({h})")).unwrap_or_default();
    d.info = match kind {
        1 => format!("DISCOVER from {chaddr}{h}"),
        3 => format!("REQUEST from {chaddr}{h}{}", asked.map(|a| format!(" for {a}")).unwrap_or_default()),
        2 | 5 => format!("{kind_name} {yiaddr} to {chaddr}"),
        _ => format!("{kind_name} {chaddr}{h}"),
    };
    name(d, "dhcp", host.as_deref());
    d.layer("DHCP", vec![("message", kind_name), ("client", chaddr), ("your address", yiaddr.to_string()), ("host name", host.unwrap_or_default()), ("requested", asked.map(|a| a.to_string()).unwrap_or_default()), ("server", server.map(|a| a.to_string()).unwrap_or_default())]);
}

fn ntp(b: &[u8], d: &mut Decoded) {
    if b.len() < 48 {
        return;
    }
    let (vn, mode) = ((b[0] >> 3) & 7, b[0] & 7);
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
}

/// QUIC's long header (RFC 9000 17.2; version 2, RFC 9369, numbers its types differently): the version
/// and what kind of packet. A version nobody knows counts on QUIC's own ports only.
fn quic_long(b: &[u8], own_port: bool) -> Option<(u32, &'static str)> {
    let (first, version) = (*b.first()?, be32(b, 1)?);
    if first & 0x80 == 0 {
        return None;
    }
    let kind = usize::from(first >> 4 & 3);
    Some((version, match version {
        0 => "Version Negotiation",
        1 => ["Initial", "0-RTT", "Handshake", "Retry"][kind],
        quic::V2 => ["Retry", "Initial", "0-RTT", "Handshake"][kind],
        v if v & 0x0f0f_0f0f == 0x0a0a_0a0a => "(version GREASE)",
        _ if own_port => "packet of an unknown version",
        _ => return None,
    }))
}

/// QUIC: its long header, and the ClientHello inside a client's first packet, which anybody can open. Or a
/// short header, in a connection known as QUIC.
fn quic(b: &[u8], d: &mut Decoded, k: &Known) {
    let Some((version, kind)) = quic_long(b, true) else {
        d.info = "1-RTT (short header)".into();
        d.layer("QUIC", vec![("header", "short".into())]);
        return;
    };
    let v = match version {
        1 => "v1".into(),
        quic::V2 => "v2".into(),
        0 => String::new(),
        v => format!("0x{v:08x}"),
    };
    let dcid = usize::from(*b.get(5).unwrap_or(&0));
    // one packet by itself: the hello inside, if all of it is there
    let alone = (k.unlock && k.hello.is_none()).then(|| inside(b)).flatten();
    let hello = k.hello.or(alone.as_ref());
    d.info = format!("{kind} {v}, DCID {dcid} bytes").replace("  ", " ").replace(" ,", ",");
    let mut f = vec![("header", "long".to_string()), ("version", v), ("packet type", kind.into()), ("destination connection ID", format!("{dcid} bytes"))];
    if let Some(h) = hello {
        d.info = format!("{}, {}", d.info, client_hello(h));
        f.push(("handshake", "ClientHello".into()));
        f.extend(hello_fields(h));
        name(d, "sni", h.name.as_deref());
    }
    d.layer("QUIC", f);
}

/// The ClientHello in a client's first datagram, as far as it is there.
fn inside(b: &[u8]) -> Option<Hello> {
    let l = quic::long_header(b, b.len())?;
    let plain = quic::open_client(b, &l, &l.dcid)?;
    let mut pieces = hello::Pieces::default();
    for (at, data) in quic::crypto(&plain)? {
        pieces.put(at, data);
    }
    hello::read(pieces.head())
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn ip4(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        let total = (20 + l4.len()) as u16;
        let mut v = vec![0x45, 0, (total >> 8) as u8, total as u8, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0];
        v.extend_from_slice(&src);
        v.extend_from_slice(&dst);
        v.extend_from_slice(l4);
        v
    }

    pub(crate) fn udp(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let l = (8 + payload.len()) as u16;
        [sp.to_be_bytes().to_vec(), dp.to_be_bytes().to_vec(), l.to_be_bytes().to_vec(), vec![0, 0], payload.to_vec()].concat()
    }

    pub(crate) fn tcp(sp: u16, dp: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        [sp.to_be_bytes().to_vec(), dp.to_be_bytes().to_vec(), vec![0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0], payload.to_vec()].concat()
    }

    pub(crate) fn pkt(proto: u16, data: Vec<u8>) -> Packet {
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
        // a ClientHello cut off in its server name gives none: half a name is another name
        let full = client_hello("averyveryverylongname.example.com");
        let cut = &full[..full.len() - 40];
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 2], [1, 2, 3, 4], 6, &tcp(51000, 443, 0x18, cut))));
        assert_eq!((d.info.as_str(), d.names.len()), ("Client Hello (the rest is in another packet)", 0));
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
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("QUIC", "Initial v1, DCID 8 bytes"));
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
    fn hexdump_lines() {
        let h = hexdump(b"GET / HTTP/1.1\r\nHost: a\r\n", 64);
        assert_eq!(h[0], "0000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a  GET / HTTP/1.1..");
        assert_eq!(h.len(), 2);
    }

    fn ip6(next: u8, l4: &[u8]) -> Vec<u8> {
        let ends = [[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]].concat();
        [vec![0x60, 0, 0, 0], (l4.len() as u16).to_be_bytes().to_vec(), vec![next, 64], ends, l4.to_vec()].concat()
    }

    /// An IPv4 packet with its fragment field (in units of 8 octets, 0x2000 for more to come) set.
    fn in_pieces(mut ip: Vec<u8>, frag: u16) -> Vec<u8> {
        ip[6..8].copy_from_slice(&frag.to_be_bytes());
        ip
    }

    /// An IPv4 packet that claims another length.
    fn claiming(mut ip: Vec<u8>, len: u16) -> Vec<u8> {
        ip[2..4].copy_from_slice(&len.to_be_bytes());
        ip
    }

    /// A packet of every kind that a head is read from, and some it can't read.
    pub(crate) fn samples() -> Vec<(u16, Vec<u8>)> {
        let (a, b) = ([10, 0, 0, 2], [10, 0, 0, 1]);
        let query = udp(4000, 53, &dns_query("www.example.com", 1));
        let mut options = ip4(a, b, 6, &[&[1, 1, 1, 0][..], &tcp(5000, 80, 0x18, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")].concat());
        options[0] = 0x46;
        let mut tcp_options = tcp(5000, 443, 0x02, &[&[2, 4, 5, 0xb4, 1, 1, 4, 2][..], b"early"].concat());
        tcp_options[12] = 0x70;
        let mut offset_4 = tcp(5000, 443, 0x10, b"x");
        offset_4[12] = 0x40;
        let v4 = vec![
            ip4(a, b, 17, &query),
            ip4(a, b, 6, &tcp(5000, 443, 0x18, &client_hello("example.com"))),
            options,
            ip4(a, b, 6, &tcp_options),
            ip4(a, b, 6, &offset_4),
            in_pieces(ip4(a, b, 17, &udp(4000, 9, &[7; 1400])), 0x2000),
            in_pieces(ip4(a, b, 17, &[7; 200]), 185),
            in_pieces(ip4(a, b, 6, &[7; 20]), 0x2001),
            in_pieces(ip4(a, b, 1, &[7; 20]), 1),
            [ip4(a, b, 17, &udp(1, 2, b"z")), vec![0; 17]].concat(),
            claiming(ip4(a, b, 6, &tcp(1, 2, 0x10, b"large")), 0),
            claiming(ip4(a, b, 17, &udp(1, 2, b"small")), 65_535),
            claiming(ip4(a, b, 17, &udp(1, 2, b"small")), 19),
            ip4(a, b, 17, &[0, 1, 0, 2, 0, 7, 0, 0, 5, 5]),
            ip4(a, b, 1, &[8, 0, 0, 0, 0, 7, 0, 3]),
            ip4(a, b, 132, &[1; 30]),
        ];
        let v6 = vec![
            ip6(17, &query),
            ip6(6, &tcp(5000, 80, 0x11, b"bye")),
            ip6(0, &[&[60, 0, 1, 4, 0, 0, 0, 0, 17, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..], &query].concat()),
            ip6(43, &[&[6, 0, 4, 0, 0, 0, 0, 0][..], &tcp(1, 2, 2, &[])].concat()),
            ip6(44, &[&[17, 0, 0, 1, 0, 0, 0, 9][..], &udp(5, 6, &[1; 64])].concat()),
            ip6(44, &[&[17, 0, 0, 0x48, 0, 0, 0, 9][..], &[1; 64]].concat()),
            ip6(51, &[&[6, 4][..], &[0; 22], &tcp(9, 10, 0x10, b"signed")].concat()),
            ip6(58, &[135, 0, 0, 0, 0, 0, 0, 0, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            ip6(59, &[]),
            // eight extension headers are read, not nine
            ip6(60, &[&[60, 0, 1, 4, 0, 0, 0, 0].repeat(7)[..], &[17, 0, 1, 4, 0, 0, 0, 0], &query].concat()),
            ip6(60, &[&[60, 0, 1, 4, 0, 0, 0, 0].repeat(8)[..], &[17, 0, 1, 4, 0, 0, 0, 0], &query].concat()),
            ip6(60, &[17, 255, 1, 1]),
        ];
        let arp = [&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1][..], &a, &[0; 6], &b].concat();
        let others = vec![(0x0806, arp), (0x88cc, vec![2, 7, 4, 1]), (0x1234, vec![0x45; 30]), (0x0800, vec![])];
        v4.into_iter().map(|d| (0x0800, d)).chain(v6.into_iter().map(|d| (0x86dd, d))).chain(others).collect()
    }

    /// A packet as each kind of link puts it into a capture file: the link type, the frame and its VLAN.
    pub(crate) fn frames(proto: u16, data: &[u8]) -> Vec<(u32, Vec<u8>, Option<u16>)> {
        let kind = proto.to_be_bytes();
        let macs = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
        let mut all = vec![
            (LINKTYPE_ETHERNET, [&macs[..], &kind, data].concat(), None),
            (LINKTYPE_ETHERNET, [&macs[..], &[0x81, 0, 0x60, 5], &kind, data].concat(), Some(5)),
            (LINKTYPE_ETHERNET, [&macs[..], &[0x88, 0xa8, 0, 100, 0x81, 0, 0, 7], &kind, data].concat(), Some(100)),
            (LINKTYPE_ETHERNET, [&macs[..], &[0x91, 0, 0, 100, 0x81, 0, 0, 7, 0x81, 0, 0, 8], &kind, data].concat(), Some(100)),
            (LINKTYPE_LINUX_SLL, [&[0, 4, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0][..], &kind, data].concat(), None),
            (LINKTYPE_LINUX_SLL, [&[0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0x81, 0, 0xaf, 0xff][..], &kind, data].concat(), Some(4095)),
            (LINKTYPE_LINUX_SLL2, [&kind[..], &[0, 0, 0, 0, 0, 3, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0], data].concat(), None),
            (LINKTYPE_LINUX_SLL2, [&[0x88, 0xa8, 0, 0, 0, 0, 0, 3, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0, 9, 0x81, 0, 0, 7][..], &kind, data].concat(), Some(9)),
        ];
        if matches!(proto, 0x0800 | 0x86dd) && !data.is_empty() {
            let family = if proto == 0x0800 { 2 } else { 10 };
            all.push((LINKTYPE_RAW, data.to_vec(), None));
            all.push((if proto == 0x0800 { LINKTYPE_IPV4 } else { LINKTYPE_IPV6 }, data.to_vec(), None));
            all.push((LINKTYPE_NULL, [&[family, 0, 0, 0][..], data].concat(), None));
            all.push((LINKTYPE_NULL, [&[0, 0, 0, family][..], data].concat(), None));
            all.push((LINKTYPE_LOOP, [&[0, 0, 0, family][..], data].concat(), None));
        }
        all
    }

    /// The head says what decode says, for any packet.
    pub(crate) fn agree(p: &Packet) {
        let (d, h) = (decode(p), head(p));
        let field = |layer: &str, name: &str| d.layers.iter().find(|l| l.name == layer).and_then(|l| l.fields.iter().find(|f| f.0 == name)).map(|f| f.1.clone());
        let same = || -> Result<(), &'static str> {
            let is = |ok: bool, what: &'static str| if ok { Ok(()) } else { Err(what) };
            is(h.payload.len() <= h.payload_len as usize && h.payload_len <= p.len.max(p.data.len() as u32), "no more was captured than sent")?;
            is(h.src.zip(h.dst) == d.ip && h.src.is_some() == h.dst.is_some(), "ends")?;
            is((h.sport, h.dport) == d.ports.unwrap_or_default(), "ports")?;
            is(h.vlan == p.vlan.or(field("VLAN", "id").and_then(|v| v.parse().ok())) || d.ip.is_some() && without_its_tag(p).is_some(), "VLAN")?;
            is(h.payload.is_empty() || p.data.get(d.open..).is_some_and(|b| b.starts_with(h.payload)), "where the payload begins")?;
            let w = word(&h, &Known::default());
            is(w.word == d.app, "application protocol")?;
            is(w.names.is_none_or(|(n, reply)| d.app == "tls" || d.app == "quic" || (n.is_empty() || reply == d.reply) && n.iter().map(|(k, n)| (k.to_string(), n.clone())).eq(d.names.iter().cloned())), "names")?;
            is(h.l3 == d.l3, "network protocol")?;
            if h.piece {
                return is(d.l4 == 0 && d.info.starts_with(&format!("fragment of {} at offset ", ip_proto_name(h.l4))) && h.payload.is_empty(), "piece");
            }
            is(h.l4 == d.l4 && !d.info.starts_with("fragment of"), "transport protocol")?;
            if let Some(n) = field("TCP", "payload") {
                let flags: Vec<&str> = TCP_FLAGS.iter().filter(|(m, _)| h.flags & m != 0).map(|x| x.1).collect();
                is(n == format!("{} bytes", h.payload.len()), "TCP payload")?;
                is(field("TCP", "sequence") == Some(h.seq.to_string()) && field("TCP", "flags") == Some(flags.join(", ")), "TCP header")?;
            }
            is(d.proto != "UDP" || d.ports.is_none() || d.info.ends_with(&format!(" len {}", h.payload.len())), "UDP payload")
        };
        if let Err(what) = same() {
            panic!("{what}: {p:02x?}\n{d:?}\n{h:?}");
        }
    }

    #[test]
    fn a_head_says_what_decode_says() {
        let mut r = crate::fuzz_tests::Rng(0x9E37_79B9);
        for (proto, data) in samples() {
            let whole = Packet { proto, len: data.len() as u32, data: data.clone(), ..Default::default() };
            let h = head(&whole);
            for (link, frame, vlan) in frames(proto, &data) {
                // the same packet, whatever the link
                let (p, len) = (from_link(link, &frame, frame.len() as u32), frame.len());
                let g = head(&p);
                assert_eq!((g.vlan, p.vlan), (vlan, vlan), "link type {link}: {frame:02x?}");
                assert_eq!((g.src, g.dst, g.sport, g.dport, g.l4, g.payload, g.payload_len, g.piece), (h.src, h.dst, h.sport, h.dport, h.l4, h.payload, h.payload_len, h.piece), "link type {link}: {frame:02x?}");
                // cut after every octet, the length on the wire known or not
                for n in 0..=len {
                    agree(&from_link(link, &frame[..n], len as u32));
                    agree(&from_link(link, &frame[..n], n as u32));
                }
                // damaged
                for _ in 0..40 * crate::fuzz_tests::scale() {
                    let mut f = frame.clone();
                    for _ in 0..1 + r.below(4) {
                        let i = r.below(len);
                        f[i] = r.next() as u8;
                    }
                    agree(&from_link(link, &f[..if r.below(3) == 0 { r.below(len + 1) } else { len }], r.below(2 * len) as u32));
                }
            }
        }
        // noise, with a type that has it read
        for _ in 0..20_000 * crate::fuzz_tests::scale() {
            let mut data: Vec<u8> = (0..r.below(120)).map(|_| r.next() as u8).collect();
            if let Some(b) = data.first_mut() {
                *b = [0x45, 0x46, 0x60, *b][r.below(4)];
            }
            agree(&Packet { proto: [0x0800, 0x86dd, 0x8100, 0x88a8, 0x0806][r.below(5)], len: r.below(200) as u32, data, ..Default::default() });
        }
    }

    #[test]
    fn what_a_head_holds() {
        let show = |p: &Packet| {
            let h = head(p);
            let end = |a: Option<IpAddr>, port| a.map(|a| endpoint(a, Some(port))).unwrap_or("-".into());
            let vlan = h.vlan.map(|v| format!(" vlan {v}")).unwrap_or_default();
            format!("{}/{} {} > {} flags {:x} seq {}{vlan} payload {} of {}{}", h.l3, h.l4, end(h.src, h.sport), end(h.dst, h.dport), h.flags, h.seq, h.payload.len(), h.payload_len, if h.piece { ", a piece" } else { "" })
        };
        let of = |proto, data: Vec<u8>| show(&pkt(proto, data));
        let (a, b) = ([10, 0, 0, 2], [10, 0, 0, 1]);
        // IPv4 options of 4 octets, TCP options of 8
        let mut t = [&[1, 1, 1, 0][..], &tcp(5000, 80, 0x18, &[&[1; 8][..], b"hi"].concat())].concat();
        t[4 + 12] = 0x70;
        let mut ip = ip4(a, b, 6, &t);
        ip[0] = 0x46;
        assert_eq!(of(0x0800, ip), "4/6 10.0.0.2:5000 > 10.0.0.1:80 flags 18 seq 1 payload 2 of 2");
        // cut short after 4 octets of 100; padded to Ethernet's 46
        let long = ip4(a, b, 17, &udp(1, 2, &[7; 100]));
        assert_eq!(show(&Packet { proto: 0x0800, len: 128, data: long[..32].to_vec(), ..Default::default() }), "4/17 10.0.0.2:1 > 10.0.0.1:2 flags 0 seq 0 payload 4 of 100");
        assert_eq!(of(0x0800, [ip4(a, b, 17, &udp(1, 2, b"z")), vec![0; 17]].concat()), "4/17 10.0.0.2:1 > 10.0.0.1:2 flags 0 seq 0 payload 1 of 1");
        // more claimed than there is: a small packet can't count as a large one
        let mut claims = claiming(ip4(a, b, 17, &udp(1, 2, b"small")), 65_535);
        claims[24..26].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(of(0x0800, claims), "4/17 10.0.0.2:1 > 10.0.0.1:2 flags 0 seq 0 payload 5 of 5");
        // larger than an IP length can say (BIG TCP): 0 stands there
        let big = claiming(ip4(a, b, 6, &tcp(1, 2, 0x10, b"start")), 0);
        assert_eq!(show(&Packet { proto: 0x0800, len: 100_040, data: big, ..Default::default() }), "4/6 10.0.0.2:1 > 10.0.0.1:2 flags 10 seq 1 payload 5 of 100000");
        let mut big = ip6(6, &tcp(1, 2, 0x10, b"start"));
        big[4..6].copy_from_slice(&[0, 0]);
        assert_eq!(show(&Packet { proto: 0x86dd, len: 100_060, data: big, ..Default::default() }), "6/6 [fe80::1]:1 > [2001:db8::2]:2 flags 10 seq 1 payload 5 of 100000");
        // in pieces: the first has the ports, the others only what they carry
        let mut first = udp(1, 2, &[7; 1472]);
        first[4..6].copy_from_slice(&3000u16.to_be_bytes());
        assert_eq!(of(0x0800, in_pieces(ip4(a, b, 17, &first), 0x2000)), "4/17 10.0.0.2:1 > 10.0.0.1:2 flags 0 seq 0 payload 1472 of 1472");
        assert_eq!(of(0x0800, in_pieces(ip4(a, b, 17, &[7; 1520]), 185)), "4/17 10.0.0.2:0 > 10.0.0.1:0 flags 0 seq 0 payload 0 of 1520, a piece");
        let ext = [&[60, 0, 1, 4, 0, 0, 0, 0, 17, 0, 1, 4, 0, 0, 0, 0][..], &udp(1, 2, b"abc")].concat();
        assert_eq!(of(0x86dd, ip6(0, &ext)), "6/17 [fe80::1]:1 > [2001:db8::2]:2 flags 0 seq 0 payload 3 of 3");
        assert_eq!(of(0x86dd, ip6(44, &[&[17, 0, 0, 0x48, 0, 0, 0, 9][..], &[1; 64]].concat())), "6/17 [fe80::1]:0 > [2001:db8::2]:0 flags 0 seq 0 payload 0 of 64, a piece");
        assert_eq!(of(0x86dd, ip6(51, &[&[6, 4][..], &[0; 22], &tcp(9, 10, 0x10, b"x")].concat())), "6/6 [fe80::1]:9 > [2001:db8::2]:10 flags 10 seq 1 payload 1 of 1");
        // two tags in the data: the outer one, but the one the kernel took off stands outside of both
        let tagged = [&[0, 100, 0x81, 0, 0, 7, 8, 0][..], &long].concat();
        let mut p = pkt(0x88a8, tagged);
        assert_eq!(show(&p), "4/17 10.0.0.2:1 > 10.0.0.1:2 flags 0 seq 0 vlan 100 payload 100 of 100");
        p.vlan = Some(3);
        assert_eq!(head(&p).vlan, Some(3));
        // and no more than two are read
        agree(&pkt(0x8100, [&[0, 1, 0x81, 0, 0, 2, 0x81, 0, 0, 3, 8, 0][..], &long].concat()));
        // the tag's type, but the data starts behind the tag
        for (data, l3) in [(long, 4), (ip6(17, &udp(1, 2, &[7; 100])), 6)] {
            let p = pkt(0x8100, data);
            let h = head(&p);
            assert_eq!((h.l3, h.sport, h.dport, h.vlan, h.payload_len), (l3, 1, 2, None, 100));
            assert_eq!(head(&Packet { vlan: Some(5), ..p }).vlan, Some(5));
        }
        let arp = [&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1][..], &a, &[0; 6], &b].concat();
        assert_eq!(of(0x0806, arp), "0/0 10.0.0.2:0 > 10.0.0.1:0 flags 0 seq 0 payload 0 of 0");
        assert_eq!(of(0x88cc, vec![2, 7, 4]), "0/0 - > - flags 0 seq 0 payload 0 of 0");
    }

    /// A packet from a client to a server's port.
    pub(crate) fn sent(l4: u8, port: u16, payload: &[u8]) -> Packet {
        pkt(0x0800, ip4([10, 0, 0, 2], [10, 0, 0, 1], l4, &if l4 == 6 { tcp(5000, port, 0x18, payload) } else { udp(5000, port, payload) }))
    }

    /// Everything that is written out of a packet, in one text.
    fn text(d: &Decoded) -> String {
        format!("{} {} {:?} {:?}", d.proto, d.info, d.names, d.layers)
    }

    /// The path stays, what follows the ? doesn't, nor a password in front of a host. Unless somebody asked for it.
    #[test]
    fn a_request_keeps_its_secrets() {
        for (request, line) in [
            ("GET /login?token=CANARY HTTP/1.1", "GET /login?... HTTP/1.1"),
            ("GET /login? HTTP/1.1", "GET /login? HTTP/1.1"),
            ("GET http://user:CANARY@proxy.example/a?b=CANARY HTTP/1.1", "GET http://...@proxy.example/a?... HTTP/1.1"),
            ("CONNECT example.com:443 HTTP/1.1", "CONNECT example.com:443 HTTP/1.1"),
            ("GET /a#CANARY HTTP/1.0", "GET /a#... HTTP/1.0"),
            ("POST /a@b/c?x=1&y=CANARY HTTP/1.1", "POST /a@b/c?... HTTP/1.1"),
            ("PRI * HTTP/2.0", "PRI * HTTP/2.0"),
        ] {
            let p = sent(6, 80, format!("{request}\r\nHost: a.example\r\nReferer: http://x/?CANARY\r\nCookie: CANARY\r\n\r\npassword=CANARY").as_bytes());
            let d = decode(&p);
            assert!(d.app == "http" && d.info.starts_with(line) && !text(&d).contains("CANARY"), "{line}: {}", text(&d));
            let all = decode_with(&p, &Known { whole: true, ..Known::default() });
            assert!(all.info.starts_with(request) && !all.info.contains("password"), "{}", all.info);
        }
        let d = decode(&sent(6, 80, format!("GET http://user:CANARY{}", "x".repeat(600)).as_bytes()));
        assert!(!text(&d).contains("CANARY"), "{}", text(&d));
        // a long address that goes on in the next segment, and the answer that sends the browser elsewhere
        let d = decode(&sent(6, 80, format!("GET /a?{}", "CANARY".repeat(200)).as_bytes()));
        assert_eq!((d.app, d.info.as_str()), ("http", "GET /a?..."));
        let d = decode(&pkt(0x0800, ip4([10, 0, 0, 1], [10, 0, 0, 2], 6, &tcp(80, 5000, 0x18, b"HTTP/1.1 302 Found\r\nLocation: https://app.example/cb#access_token=CANARY\r\n\r\n"))));
        assert!(d.info == "HTTP/1.1 302 Found" && d.reply && text(&d).contains("https://app.example/cb#...") && !text(&d).contains("CANARY"), "{}", text(&d));
    }

    /// What the table knows besides the nine written out here shows what its recogniser notes, and never a secret.
    #[test]
    fn the_protocols_of_the_table() {
        let hex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        // MQTT with a login, SNMP with a community (both from the specifications), Redis
        for (l4, port, b, want, secrets) in [
            (6, 1883, hex("101a00044d51545404c2003c0001610003626f620006736563726574"), "MQTT", ["bob", "secret"]),
            (6, 9, hex("101a00044d51545404c2003c0001610003626f620006736563726574"), "MQTT", ["bob", "secret"]),
            (17, 161, hex("302902010104067075626c6963a01c020401020304020100020100300e300c06082b060102010101000500"), "SNMP", ["public", "1.3.6"]),
            (6, 6379, b"*2\r\n$4\r\nAUTH\r\n$6\r\nCANARY\r\n".to_vec(), "Redis", ["CANARY", "$6"]),
        ] {
            let p = sent(l4, port, &b);
            let d = decode(&p);
            assert!(d.proto == want && !d.info.contains(" → ") && proto::label(d.app) == want, "{}", text(&d));
            assert!(!proto::may_show(d.seen.as_ref()) && !secrets.iter().any(|s| text(&d).contains(s)), "{}", text(&d));
            assert_eq!(&p.data[d.open..], &b[..], "all of the payload can be held back");
        }
        // the start of TLS inside another protocol is TLS
        let p = sent(6, 3306, &client_hello("db.example"));
        for known in [None, Some("mysql"), Some("http")] {
            let d = decode_with(&p, &Known { app: known, ..Known::default() });
            assert!(d.app == "tls" && d.info.contains("SNI db.example") && proto::may_show(d.seen.as_ref()), "{known:?}: {}", d.info);
        }
    }

    /// One octet on port 443 proves nothing. In a connection that began as QUIC it does; and a WireGuard packet there is one.
    #[test]
    fn quic_is_what_began_as_quic() {
        let short = [&[0x40][..], &[7; 40]].concat();
        let p = sent(17, 443, &short);
        assert_eq!((decode(&p).proto.as_str(), decode(&p).app), ("UDP", ""));
        let d = decode_with(&p, &Known { app: Some("quic"), ..Known::default() });
        assert_eq!((d.proto.as_str(), d.info.as_str()), ("QUIC", "1-RTT (short header)"));
        let handshake = [&[1, 0, 0, 0][..], &[9; 144]].concat();
        assert_eq!(decode(&sent(17, 443, &handshake)).proto, "WireGuard");
        // a version nobody knows, and one made up on purpose (RFC 9000 15): on QUIC's port, and on any
        let long = |v: u32| [&[0xc3][..], &v.to_be_bytes(), &[8], &[1; 30]].concat();
        assert!(decode(&sent(17, 443, &long(0x5130_3436))).info.starts_with("packet of an unknown version 0x51303436"));
        assert_eq!((decode(&sent(17, 9, &long(0x5130_3436))).app, decode(&sent(17, 9, &long(0x1a2a_3a4a))).app), ("", "quic"));
    }

    /// The name inside a client's first QUIC packet, which anybody can open: the packet of RFC 9001 A.2.
    #[test]
    fn a_quic_packet_says_its_name() {
        let p = sent(17, 9_000, &quic::tests::hex(quic::tests::CLIENT1));
        let d = decode(&p);
        assert_eq!(d.info, "Initial v1, DCID 8 bytes, Client Hello SNI example.com ALPN alpn (TLS 1.3 offered)");
        assert_eq!(d.names, [("sni".to_string(), "example.com".to_string())]);
        assert!(proto::may_show(d.seen.as_ref()));
        // not for each packet of a flood: there a tracker of flows opens the few that count
        assert_eq!(decode_with(&p, &Known::default()).info, "Initial v1, DCID 8 bytes");
        // the hello was whole with this packet only: it has the name, whatever the segment itself looks like
        let hello = Hello { whole: true, name: Some("two.example".into()), version: 0x0304, ..Default::default() };
        for l4 in [6, 17] {
            let d = decode_with(&sent(l4, 443, &[0x99; 60]), &Known { hello: Some(&hello), ..Known::default() });
            assert!(d.app == if l4 == 6 { "tls" } else { "quic" } && d.names == [("sni".to_string(), "two.example".to_string())], "{}", text(&d));
        }
    }

    /// Headers end where the payload begins, also behind options, tags and in what isn't TCP or UDP.
    #[test]
    fn where_the_headers_end() {
        let (a, b) = ([10, 0, 0, 2], [10, 0, 0, 1]);
        let open = |proto, data: Vec<u8>| decode(&pkt(proto, data)).open;
        assert_eq!(open(0x0800, ip4(a, b, 1, &[8, 0, 0, 0, 0, 7, 0, 3, b'h', b'i'])), 28, "an echo can carry anything");
        assert_eq!(open(0x0800, ip4(a, b, 89, &[2; 60])), 20, "OSPF can have its password in it");
        assert_eq!(open(0x0800, in_pieces(ip4(a, b, 17, &[7; 200]), 185)), 20);
        assert_eq!(open(0x8100, [&[0, 5, 8, 0][..], &ip4(a, b, 17, &udp(1, 2, b"abc"))].concat()), 32);
        assert_eq!(open(0x86dd, ip6(58, &[135; 32])), 72, "a neighbour's message has only addresses");
        assert_eq!((open(0x888e, vec![1; 50]), open(0x1234, vec![1; 50]), open(0x0806, vec![0; 28])), (0, 0, 28));
        // shorter than its headers claim
        assert_eq!(open(0x0800, ip4(a, b, 6, &tcp(1, 2, 0x10, &[])[..12])), 20);
    }

    /// mDNS asks for many names at once: all of them are there, and a DNS server's clients that write them in changing capitals
    /// (against forged answers) ask for one name.
    #[test]
    fn every_name_that_is_asked_for() {
        let mut m = vec![0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0];
        for i in 0..9 {
            m.extend([4, b'_', b's', b'V', b'a' + i, 5, b'l', b'o', b'c', b'a', b'l', 0, 0, 12, 0, 1]);
        }
        let names: Vec<_> = ('a'..='i').map(|c| ("dns".to_string(), format!("_sv{c}.local"))).collect();
        assert_eq!(decode(&sent(17, 5353, &m)).names, names);
        assert!(word(&head(&sent(17, 5353, &m)), &Known::default()).names.is_none(), "not with the recogniser alone");
        let d = decode(&sent(17, 53, &dns_query("wWw.eXample.COM", 1)));
        assert_eq!((d.info.as_str(), d.names[0].1.as_str()), ("query 0xabcd A wWw.eXample.COM", "www.example.com"));
    }

    /// The number of the VLAN is a layer, whether the kernel took the tag off or it is in the data; and a packet that says tag, but
    /// begins at the IP header, is read (Linux before 6.11).
    #[test]
    fn tags() {
        let ip = ip4([10, 0, 0, 2], [10, 0, 0, 1], 17, &udp(5, 6, b"abc"));
        let vlans = |p: &Packet| decode(p).layers.iter().filter(|l| l.name == "VLAN").map(|l| l.fields[0].1.clone()).collect::<Vec<_>>();
        let tagged = [&[0x20, 7, 8, 0][..], &ip].concat();
        assert_eq!(vlans(&Packet { vlan: Some(100), ..pkt(0x0800, ip.clone()) }), ["100"]);
        assert_eq!(vlans(&Packet { vlan: Some(100), ..pkt(0x8100, tagged.clone()) }), ["100", "7"]);
        assert_eq!(vlans(&Packet { vlan: Some(7), ..pkt(0x8100, tagged) }), ["7"]);
        let p = Packet { vlan: Some(9), ..pkt(0x8100, ip) };
        let d = decode(&p);
        assert_eq!((d.src.as_str(), d.proto.as_str(), d.open, vlans(&p)), ("10.0.0.2:5", "UDP", 28, vec!["9".to_string()]));
    }

    /// CTRLPANEL_PCAPS=folder cargo test a_folder_of_captures -- --ignored
    #[test]
    #[ignore = "reads the capture files in the folder CTRLPANEL_PCAPS names"]
    fn a_folder_of_captures() {
        let Some(dir) = std::env::var_os("CTRLPANEL_PCAPS") else { return };
        let (mut files, mut packets, mut with_ports) = (0, 0, 0);
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let Ok(mut r) = crate::sys::pcapfile::Reader::open(&e.path()) else { continue };
            files += 1;
            while let Some(p) = r.next_packet() {
                agree(&p);
                packets += 1;
                with_ports += u64::from(decode(&p).ports.is_some());
            }
        }
        eprintln!("{files} files, {packets} packets, {with_ports} of them with ports");
        assert!(packets > 0, "no packet read");
    }
}
