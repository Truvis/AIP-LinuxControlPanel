// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! One question to the kernel's connection tracking: which connection of this machine, or of a
//! container, is this one once its addresses are translated? With `docker run -p 8080:80` a client
//! talks to port 8080 of the machine while the container's socket has port 80, and a container that
//! calls out has another address, and may have another port, outside.
//!
//! The kernel keeps two tuples for each connection it tracks: the one it began with, and the one its
//! answers come back with. Each packet, on whichever side of the translation it is seen, is one of the
//! two or the reverse of one. So both directions of what was seen are asked for, one after the other
//! (IPCTNL_MSG_CT_GET over netlink), and nothing else is read or changed.
//!
//! **Asking must not load anything.** A socket for NETLINK_NETFILTER loads nfnetlink where it isn't
//! there (netlink_create() in net/netlink/af_netlink.c), and a question for conntrack loads
//! nf_conntrack_netlink (nfnetlink_rcv_msg() in net/netfilter/nfnetlink.c); no flag turns that off. So
//! [`Tracks::open`] looks first whether both are there, in files that load nothing themselves, and
//! where one isn't it says so without opening a socket. (Only if root unloads nf_conntrack_netlink while
//! a [`Tracks`] is open would the next question load it again.)
//!
//! What isn't found: a program that passes connections on (docker-proxy, a load balancer) makes two of its
//! own, and each is known by itself, untranslated; translation by eBPF (Cilium) leaves no trace here.
//!
//! Layouts: include/uapi/linux/netfilter/nfnetlink.h and nfnetlink_conntrack.h; read in Linux 4.18
//! (RHEL 8.10), 5.14, 5.15, 6.1, 6.8, 6.12 and 6.18, where they are the same.

use std::io::{BufRead, Error, ErrorKind, Result as Io};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

/// NFNL_SUBSYS_CTNETLINK in the upper octet, IPCTNL_MSG_CT_GET and IPCTNL_MSG_CT_NEW (every answer is
/// one) in the lower.
const CT_GET: u16 = 1 << 8 | 1;
const CT_NEW: u16 = 1 << 8;
/// enum ctattr_type, ctattr_tuple, ctattr_ip and ctattr_l4proto.
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// The answer is there when the question has been sent, so nobody waits; this is for the unforeseen.
const SILENCE: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------- netlink
// The same as in sockdiag.rs, word for word where it can be.

/// Numbers in the byte order of this machine, as netlink has them. None where the bytes end before.
pub(crate) fn n16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..)?.first_chunk().map(|x| u16::from_ne_bytes(*x))
}
pub(crate) fn n32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..)?.first_chunk().map(|x| u32::from_ne_bytes(*x))
}

/// The messages in one datagram (struct nlmsghdr): type, sequence number, body. One that claims to be
/// longer than what is there, or shorter than its own header, ends the reading.
pub(crate) fn messages(mut b: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    std::iter::from_fn(move || {
        let len = n32(b, 0)? as usize;
        let one = b.get(..len)?;
        let r = (n16(one, 4)?, n32(one, 8)?, one.get(16..)?);
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(r)
    })
}

/// The attributes after a message's fixed part (struct nlattr): type and content, with the same care.
pub(crate) fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(n16(b, 0)?);
        let one = b.get(..len)?;
        // the two highest bits of the type are flags
        let r = (n16(one, 2)? & 0x3fff, one.get(4..)?);
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(r)
    })
}

/// One netlink message, ready to send.
pub(crate) fn message(kind: u16, flags: libc::c_int, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&((libc::NLM_F_REQUEST | flags) as u16).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(body);
    m
}

/// A netlink socket in the network namespace of the calling thread, with an address of its own and
/// `patience` for each read.
pub(crate) fn netlink(protocol: libc::c_int, patience: Duration) -> Io<OwnedFd> {
    // SAFETY: plain socket(2); the descriptor is owned at once.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: raw is a new descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_nl is plain data; zeroed (the kernel picks the number) is a valid value.
    let mut me: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    me.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: me is a valid sockaddr_nl of the size given.
    if unsafe { libc::bind(raw, (&me as *const libc::sockaddr_nl).cast(), std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) } != 0 {
        return Err(Error::last_os_error());
    }
    let tv = libc::timeval { tv_sec: patience.as_secs() as libc::time_t, tv_usec: patience.subsec_micros() as libc::suseconds_t };
    // SAFETY: tv is a readable timeval of the size given for the duration of the call.
    if unsafe { libc::setsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as libc::socklen_t) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(fd)
}

pub(crate) fn send(fd: &OwnedFd, m: &[u8]) -> Io<()> {
    // SAFETY: m is readable for its length. Without an address it goes to the kernel.
    let n = unsafe { libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) };
    if n < 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// One datagram: its length. None when another program sent it: only the kernel is believed, and its
/// address is 0.
pub(crate) fn receive(fd: &OwnedFd, buf: &mut [u8]) -> Io<Option<usize>> {
    // SAFETY: sockaddr_nl is plain data; zeroed is a valid value.
    let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: buf is writable for its length; from and len are valid out-parameters.
    let n = unsafe { libc::recvfrom(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_TRUNC, (&mut from as *mut libc::sockaddr_nl).cast(), &mut len) };
    if n < 0 {
        return Err(Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::sockaddr_nl>() || libc::c_int::from(from.nl_family) != libc::AF_NETLINK || from.nl_pid != 0 {
        return Ok(None);
    }
    // MSG_TRUNC gives the length it had, also where the buffer was too short for it
    if n as usize > buf.len() {
        return Err(Error::new(ErrorKind::InvalidData, "a message longer than any the kernel is known to send"));
    }
    Ok(Some(n as usize))
}

/// An error in words, without Rust's "(os error 1)" (crate::util::plain_io does the same).
pub(crate) fn plain(e: &Error) -> String {
    let s = e.to_string();
    s.split(" (os error").next().unwrap_or(&s).to_string()
}

// ---------------------------------------------------------------- is there anybody to ask

/// Why nobody can be asked.
#[derive(Clone, Debug, PartialEq)]
pub enum Missing {
    /// This machine (this network namespace) tracks no connections.
    Tracking,
    /// It does, but the module that answers questions about them isn't loaded.
    Answers,
    /// The question is refused.
    Right,
    Other(String),
}

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missing::Tracking => f.write_str("this machine doesn't track connections (nf_conntrack isn't loaded), so its firewall translates no addresses"),
            Missing::Answers => f.write_str("this machine tracks connections, but the kernel module that can be asked about them (nf_conntrack_netlink) isn't loaded, and won't be for this"),
            Missing::Right => f.write_str("asking which connections have their addresses translated needs root (CAP_NET_ADMIN)"),
            Missing::Other(e) => write!(f, "the kernel's connection tracking can't be asked: {e}"),
        }
    }
}

/// Whether everything a question needs is in the kernel already: `net` is /proc/thread-self/net, the
/// network namespace the socket will be in. Only files are read, none of which loads a module.
fn there(proc: &Path, net: &Path, sys: &Path) -> Result<(), Missing> {
    // made by nf_conntrack for each namespace (nf_conntrack_standalone.c)
    if !proc.join("sys/net/netfilter/nf_conntrack_max").exists() {
        return Err(Missing::Tracking);
    }
    // nfnetlink has a socket of its own in each namespace while it is there, so its protocol (the second
    // column, "Eth") is in the list; nobody else can have one of that protocol before
    let nfnetlink = std::fs::read_to_string(net.join("netlink")).is_ok_and(|t| t.lines().any(|l| l.split_whitespace().nth(1).is_some_and(|p| p.parse() == Ok(libc::NETLINK_NETFILTER))));
    // a module has a directory while it is loaded. One that is built in has none here (it has no
    // parameters): then its functions are among the kernel's own
    if nfnetlink && (sys.join("module/nf_conntrack_netlink").is_dir() || has_symbol(&proc.join("kallsyms"), b" ctnetlink_get_conntrack")) {
        return Ok(());
    }
    Err(Missing::Answers)
}

/// Whether the list of the kernel's functions (some 10 MB, 50 ms) has this one.
fn has_symbol(list: &Path, name: &[u8]) -> bool {
    let Ok(f) = std::fs::File::open(list) else { return false };
    let mut r = std::io::BufReader::with_capacity(64 << 10, f);
    let mut line = Vec::new();
    loop {
        line.clear();
        match r.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return false,
            // the compiler may add an ending of its own (.llvm.123)
            Ok(_) if line.windows(name.len()).any(|w| w == name) => return true,
            Ok(_) => {}
        }
    }
}

// ---------------------------------------------------------------- one connection

/// One tracked connection. Each side has a socket, or is another machine; which one it is can be looked
/// up with [`Track::client`] and [`Track::server`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Track {
    /// 6 TCP, 17 UDP.
    pub l4: u8,
    /// As it began: from the side that called, to what that side believes to talk to.
    pub from: SocketAddr,
    pub to: SocketAddr,
    /// As the answers come back: from the side that really answers, to what that one believes to talk to.
    pub back_from: SocketAddr,
    pub back_to: SocketAddr,
}

impl Track {
    /// An address or a port is another one on the other side.
    pub fn translated(&self) -> bool {
        (self.from, self.to) != (self.back_to, self.back_from)
    }

    /// The socket of the side that called: its own end and the other one, as that program sees them.
    pub fn client(&self) -> (SocketAddr, SocketAddr) {
        (self.from, self.to)
    }

    /// The socket of the side that answers, the same way.
    pub fn server(&self) -> (SocketAddr, SocketAddr) {
        (self.back_from, self.back_to)
    }

    /// The same two ends as they are called on the other side of the translation, in the order given: for
    /// a container's port 80 published as 8080, (machine:8080, client) gives (container:80, client) and
    /// the other way round. None when these aren't the ends of this connection.
    #[cfg(test)]
    pub fn across(&self, a: SocketAddr, b: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
        let ways = [((self.from, self.to), (self.back_to, self.back_from)), ((self.back_to, self.back_from), (self.from, self.to))];
        ways.into_iter().find_map(|(here, there)| match () {
            _ if here == (a, b) => Some(there),
            _ if here == (b, a) => Some((there.1, there.0)),
            _ => None,
        })
    }
}

/// An attribute with others inside, or with a value.
fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn nested(out: &mut Vec<u8>, kind: u16, fill: impl FnOnce(&mut Vec<u8>)) {
    let mut v = Vec::with_capacity(48);
    fill(&mut v);
    attribute(out, kind | libc::NLA_F_NESTED as u16, &v);
}

/// The body of a question: struct nfgenmsg, and the tuple as attribute `kind`. None for two families.
fn question(kind: u16, l4: u8, from: SocketAddr, to: SocketAddr) -> Option<Vec<u8>> {
    let family = if from.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let mut b = vec![family as u8, 0, 0, 0];
    let ends = match (from.ip(), to.ip()) {
        (IpAddr::V4(a), IpAddr::V4(z)) => [(CTA_IP_V4_SRC, a.octets().to_vec()), (CTA_IP_V4_DST, z.octets().to_vec())],
        (IpAddr::V6(a), IpAddr::V6(z)) => [(CTA_IP_V6_SRC, a.octets().to_vec()), (CTA_IP_V6_DST, z.octets().to_vec())],
        _ => return None,
    };
    nested(&mut b, kind, |t| {
        nested(t, CTA_TUPLE_IP, |t| ends.iter().for_each(|(k, v)| attribute(t, *k, v)));
        nested(t, CTA_TUPLE_PROTO, |t| {
            attribute(t, CTA_PROTO_NUM, &[l4]);
            attribute(t, CTA_PROTO_SRC_PORT, &from.port().to_be_bytes());
            attribute(t, CTA_PROTO_DST_PORT, &to.port().to_be_bytes());
        });
    });
    Some(b)
}

fn value(b: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(b).find(|a| a.0 == kind).map(|a| a.1)
}

/// One tuple of an answer: protocol, from, to. Missing pieces make it None.
fn tuple(b: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (ip, proto) = (value(b, CTA_TUPLE_IP)?, value(b, CTA_TUPLE_PROTO)?);
    let address = |v4: u16, v6: u16| match (value(ip, v4), value(ip, v6)) {
        (Some(a), _) => a.first_chunk::<4>().map(|a| IpAddr::V4(Ipv4Addr::from(*a))),
        (_, Some(a)) => a.first_chunk::<16>().map(|a| IpAddr::V6(Ipv6Addr::from(*a))),
        _ => None,
    };
    let port = |kind: u16| value(proto, kind)?.first_chunk().map(|p| u16::from_be_bytes(*p));
    let l4 = *value(proto, CTA_PROTO_NUM)?.first()?;
    let from = SocketAddr::new(address(CTA_IP_V4_SRC, CTA_IP_V6_SRC)?, port(CTA_PROTO_SRC_PORT)?);
    let to = SocketAddr::new(address(CTA_IP_V4_DST, CTA_IP_V6_DST)?, port(CTA_PROTO_DST_PORT)?);
    Some((l4, from, to))
}

/// One connection as the kernel tells it: struct nfgenmsg, then the attributes.
fn parse(body: &[u8]) -> Option<Track> {
    let of = |kind: u16| value(body.get(4..)?, kind).and_then(tuple);
    let ((l4, from, to), (_, back_from, back_to)) = (of(CTA_TUPLE_ORIG)?, of(CTA_TUPLE_REPLY)?);
    Some(Track { l4, from, to, back_from, back_to })
}

// ---------------------------------------------------------------- asking

/// Asks about the connections tracked in the network namespace it was opened in. One that is tracked in
/// a zone of its own (Open vSwitch does that) is not found.
pub struct Tracks {
    fd: OwnedFd,
    seq: u32,
    buf: Vec<u8>,
}

impl Tracks {
    /// Where it isn't there, looking takes up to 50 ms: don't ask again more often than once a minute.
    pub fn open() -> Result<Tracks, Missing> {
        there(Path::new("/proc"), Path::new("/proc/thread-self/net"), Path::new("/sys"))?;
        let fd = netlink(libc::NETLINK_NETFILTER, SILENCE).map_err(|e| Missing::Other(plain(&e)))?;
        // the largest answer is one page and a half (NLMSG_DEFAULT_SIZE is 8 KiB at most, less a header)
        let mut t = Tracks { fd, seq: 0, buf: vec![0; 16 << 10] };
        // whether it may be asked at all shows only in an answer: this connection can't exist
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        match t.ask(CTA_TUPLE_ORIG, 6, nobody, nobody) {
            Ok(_) => Ok(t),
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => Err(Missing::Right),
            Err(e) => Err(Missing::Other(plain(&e))),
        }
    }

    /// The tracked connection of a packet that goes from `a` to `b`, on either side of a translation; None
    /// when there is none. `l4`: 6 TCP, 17 UDP. It is found for some time after it was closed too (TCP 10
    /// to 120 s, UDP 30 to 120 s, by default). One or two questions of a few microseconds each.
    ///
    /// `leaving`: the packet is on its way out (pkttype 4) or on loopback. For a packet that came in and for
    /// a socket's own two ends (its own first) it is false. It matters where a container and a program of the
    /// machine use the same port to the same server: one masqueraded as machine:40000, the other with a
    /// socket at machine:40000 that the kernel moved to another port on its way out. machine:40000 to the
    /// server is both. Only the direction tells which (nf_conntrack_in() looks up a packet that comes in as
    /// it is; one that goes out has been translated after that, and its answer will come in the other way
    /// round). For the same reason a socket with a packet's two ends is not yet its socket: ask this first.
    ///
    /// Connections in a zone of their own aren't seen, and where one there and one outside have the same two
    /// ends it is the one outside: nothing in a packet tells its zone.
    pub fn find(&mut self, l4: u8, a: SocketAddr, b: SocketAddr, leaving: bool) -> Result<Option<Track>, String> {
        // a socket for IPv6 that talks IPv4 has ::ffff:192.0.2.1, the kernel tracks 192.0.2.1
        let bare = |s: SocketAddr| SocketAddr::new(s.ip().to_canonical(), s.port());
        let (a, b) = if leaving { (bare(b), bare(a)) } else { (bare(a), bare(b)) };
        // it has every connection under both its tuples and takes either as either (nf_ct_tuple_equal()
        // doesn't compare the direction); the attribute says which one is meant all the same. The other way
        // round only where that finds nothing
        for (kind, from, to) in [(CTA_TUPLE_ORIG, a, b), (CTA_TUPLE_REPLY, b, a)] {
            match self.ask(kind, l4, from, to) {
                Ok(None) => {}
                Ok(t) => return Ok(t),
                Err(e) => return Err(Missing::Other(plain(&e)).to_string()),
            }
        }
        Ok(None)
    }

    fn ask(&mut self, kind: u16, l4: u8, from: SocketAddr, to: SocketAddr) -> Io<Option<Track>> {
        let Some(body) = question(kind, l4, from, to) else { return Ok(None) };
        self.seq = self.seq.wrapping_add(1);
        send(&self.fd, &message(CT_GET, 0, self.seq, &body))?;
        // an answer that came too late for the question before may still be there
        for _ in 0..16 {
            let n = match receive(&self.fd, &mut self.buf) {
                Ok(Some(n)) => n,
                Ok(None) => continue,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            for (what, _, body) in messages(self.buf.get(..n).unwrap_or_default()).filter(|m| m.1 == self.seq) {
                match what {
                    CT_NEW => return Ok(parse(body)),
                    _ if libc::c_int::from(what) == libc::NLMSG_ERROR => {
                        return match n32(body, 0).map_or(libc::EBADMSG, |c| (c as i32).wrapping_neg()) {
                            libc::ENOENT => Ok(None),
                            code => Err(Error::from_raw_os_error(code)),
                        };
                    }
                    _ => {}
                }
            }
        }
        Err(Error::new(ErrorKind::TimedOut, "no answer"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A question as the kernel gives it back in its answers.
    fn answer(l4: u8, orig: [&str; 2], reply: [&str; 2]) -> Vec<u8> {
        let mut b = question(CTA_TUPLE_ORIG, l4, at(orig[0]), at(orig[1])).unwrap();
        b.extend_from_slice(&question(CTA_TUPLE_REPLY, l4, at(reply[0]), at(reply[1])).unwrap()[4..]);
        b
    }

    /// `docker run -p 8080:80`: a client outside, the machine's port 8080, the container's port 80.
    fn published() -> Track {
        parse(&answer(6, ["203.0.113.9:50000", "192.0.2.1:8080"], ["172.17.0.2:80", "203.0.113.9:50000"])).unwrap()
    }

    #[test]
    fn a_published_port_is_known_from_both_sides() {
        let t = published();
        assert!(t.translated());
        let (client, machine, container) = (at("203.0.113.9:50000"), at("192.0.2.1:8080"), at("172.17.0.2:80"));
        assert_eq!((t.client(), t.server()), ((client, machine), (container, client)));
        assert_eq!(t.across(machine, client), Some((container, client)));
        assert_eq!(t.across(client, machine), Some((client, container)));
        assert_eq!(t.across(container, client), Some((machine, client)));
        assert_eq!(t.across(client, container), Some((client, machine)));
        assert_eq!(t.across(machine, container), None);
        // not translated: the other side has the same two
        let t = parse(&answer(17, ["[2001:db8::1]:5000", "[2001:db8::2]:53"], ["[2001:db8::2]:53", "[2001:db8::1]:5000"])).unwrap();
        assert!(!t.translated() && t.l4 == 17);
        assert_eq!(t.across(t.from, t.to), Some((t.from, t.to)));
    }

    #[test]
    fn an_answer_cut_short_anywhere_is_none_or_whole() {
        let b = answer(6, ["10.0.0.1:1", "10.0.0.2:2"], ["10.0.0.2:2", "10.0.0.1:1"]);
        assert!((0..b.len()).all(|n| parse(&b[..n]).is_none()));
        // every octet changed: anything but a panic
        for i in 0..b.len() {
            let mut b = b.clone();
            for v in [0, 1, 4, 0x7f, 0xff] {
                b[i] = v;
                let _ = parse(&b);
            }
        }
        assert!(question(CTA_TUPLE_ORIG, 6, at("10.0.0.1:1"), at("[::1]:1")).is_none());
    }

    #[test]
    fn it_says_what_is_missing_before_it_opens_anything() {
        let dir = std::env::temp_dir().join(format!("ctrack-{}", std::process::id()));
        let (proc, sys) = (dir.join("proc"), dir.join("sys"));
        let put = |p: &Path, t: &str| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        let look = || there(&proc, &proc.join("net"), &sys);
        let head = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n";
        std::fs::create_dir_all(&sys).unwrap();
        put(&proc.join("net/netlink"), &format!("{head}0000000000000000 12  0          00000000 0        0        0     2        0        9\n"));
        put(&proc.join("kallsyms"), "0000000000000000 T ctnetlink_nothing\n");
        assert_eq!(look(), Err(Missing::Tracking));
        put(&proc.join("sys/net/netfilter/nf_conntrack_max"), "65536\n");
        assert_eq!(look(), Err(Missing::Answers));
        // built in, then as a module
        put(&proc.join("kallsyms"), "0000000000000000 T a\n0000000000000000 t ctnetlink_get_conntrack.llvm.7\n0000000000000000 T b\n");
        assert_eq!(look(), Ok(()));
        std::fs::remove_file(proc.join("kallsyms")).unwrap();
        std::fs::create_dir_all(sys.join("module/nf_conntrack_netlink")).unwrap();
        assert_eq!(look(), Ok(()));
        // nfnetlink itself isn't there: 12 is a PID here
        put(&proc.join("net/netlink"), &format!("{head}0000000000000000 0   12         00000000 0        0        0     2        0        9\n"));
        assert_eq!(look(), Err(Missing::Answers));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A connection written into the table: IPCTNL_MSG_CT_NEW with CTA_TIMEOUT (7), a minute, and CTA_ZONE (18).
    fn put(t: &mut Tracks, zone: u16, l4: u8, orig: [&str; 2], reply: [&str; 2]) -> Track {
        let mut b = answer(l4, orig, reply);
        attribute(&mut b, 7, &60u32.to_be_bytes());
        if zone > 0 {
            attribute(&mut b, 18, &zone.to_be_bytes());
        }
        send(&t.fd, &message(CT_NEW, libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK, 1000, &b)).unwrap();
        let n = receive(&t.fd, &mut t.buf).unwrap().unwrap();
        assert_eq!(n32(&t.buf[..n], 16), Some(0), "the kernel takes the entry");
        Track { l4, from: at(orig[0]), to: at(orig[1]), back_from: at(reply[0]), back_to: at(reply[1]) }
    }

    /// The table of a network namespace of our own, in a thread that ends with it.
    fn alone(what: impl FnOnce(&mut Tracks) + Send + 'static) {
        let private = || {
            // SAFETY: unshare(2) with this flag moves the calling thread alone, and it ends here.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return eprintln!("skipped: a network namespace of our own needs root");
            }
            match Tracks::open() {
                Ok(mut t) => what(&mut t),
                Err(Missing::Other(e)) => panic!("{e}"),
                Err(e) => eprintln!("skipped: {e}"),
            }
        };
        std::thread::spawn(private).join().unwrap();
    }

    /// A container and a program of the machine use port 40000 to the same server: the container's packets
    /// go out as machine:40000, which is also what the program's own socket has.
    #[test]
    fn a_container_is_not_taken_for_a_program_with_the_same_port() {
        alone(|t| {
            let (machine, server) = ("192.0.2.1:40000", "198.51.100.1:443");
            let container = put(t, 0, 6, ["172.17.0.3:40000", server], [server, machine]);
            let program = put(t, 0, 6, [machine, server], [server, "192.0.2.1:44517"]);
            let (machine, moved, server) = (at(machine), at("192.0.2.1:44517"), at(server));
            // on the outer interface, both directions; the program's socket; inside, on the bridge
            for (a, b, leaving, who) in [
                (machine, server, true, container),
                (server, machine, false, container),
                (moved, server, true, program),
                (server, moved, false, program),
                (machine, server, false, program),
                (at("172.17.0.3:40000"), server, false, container),
                (server, at("172.17.0.3:40000"), true, container),
            ] {
                assert_eq!(t.find(6, a, b, leaving), Ok(Some(who)), "{a} to {b}, leaving {leaving}");
            }
        });
    }

    /// The same two ends inside a zone (Open vSwitch) and outside: the one outside, and none when there is none.
    #[test]
    fn a_connection_in_a_zone_of_its_own_is_not_found() {
        alone(|t| {
            let (a, b) = ("10.0.0.1:5000", "10.0.0.9:80");
            put(t, 5, 6, [a, b], ["10.0.0.50:80", a]);
            assert_eq!(t.find(6, at(a), at(b), false), Ok(None));
            let outside = put(t, 0, 6, [a, b], ["10.0.0.60:80", a]);
            assert_eq!(t.find(6, at(a), at(b), false), Ok(Some(outside)));
        });
    }

    /// Four connections written into the table of a network namespace of our own, and found from each side.
    #[test]
    fn the_kernel_finds_a_translated_connection_from_every_side() {
        alone(|t| {
            for (l4, orig, reply) in [
                (6, ["203.0.113.9:50000", "192.0.2.1:8080"], ["172.17.0.2:80", "203.0.113.9:50000"]),
                (17, ["172.17.0.3:5353", "198.51.100.1:53"], ["198.51.100.1:53", "192.0.2.1:61234"]),
                (6, ["[2001:db8::9]:50000", "[2001:db8::1]:8080"], ["[fd00::2]:80", "[2001:db8::9]:50000"]),
                (17, ["[fd00::3]:5353", "[2001:db8::53]:53"], ["[2001:db8::53]:53", "[2001:db8::1]:61234"]),
            ] {
                let want = put(t, 0, l4, orig, reply);
                for (a, b) in [(want.from, want.to), (want.to, want.from), (want.back_from, want.back_to), (want.back_to, want.back_from)] {
                    assert_eq!([t.find(l4, a, b, false), t.find(l4, a, b, true)], [Ok(Some(want)), Ok(Some(want))], "{l4} {a} {b}");
                }
                // the other protocol has its own
                assert_eq!(t.find(23 - l4, want.from, want.to, false), Ok(None));
            }
            // as a socket for IPv6 has it
            assert!(t.find(6, at("[::ffff:192.0.2.1]:8080"), at("[::ffff:203.0.113.9]:50000"), false).unwrap().is_some());
            assert_eq!(t.find(6, at("192.0.2.1:8080"), at("203.0.113.9:50001"), false), Ok(None));
        });
    }
}
