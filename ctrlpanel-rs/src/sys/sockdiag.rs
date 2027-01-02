// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The kernel's own list of TCP and UDP sockets, asked over netlink (sock_diag(7)), and its
//! messages when one is closed. Nothing is changed and no packet is read.
//!
//! | What | How | Needs |
//! |---|---|---|
//! | every socket, with TCP's counters | SOCK_DIAG_BY_FAMILY dump, once per family and protocol | nothing |
//! | another network namespace's | the netlink socket is opened inside it (setns(2)) | CAP_SYS_ADMIN |
//! | a socket was closed, with its last counters | the SKNLGRP_INET_*_DESTROY groups | nothing; every namespace: CAP_NET_BROADCAST |
//!
//! Layouts: include/uapi/linux/inet_diag.h, sock_diag.h, tcp.h and netlink.h of the kernel.

use std::io::{Error, ErrorKind, Result as Io};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

/// IPPROTO_TCP.
pub const TCP: u8 = 6;
/// IPPROTO_UDP.
pub const UDP: u8 = 17;

/// linux/sock_diag.h: the type of a request, and of every socket in an answer or a close message.
const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// SKNLGRP_INET_TCP_DESTROY, _INET_UDP_, _INET6_TCP_ and _INET6_UDP_DESTROY.
const CLOSE_GROUPS: std::ops::RangeInclusive<i32> = 1..=4;
/// linux/inet_diag.h: struct inet_diag_msg, and two of the attributes after it.
const DIAG_MSG: usize = 72;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_PROTOCOL: u16 = 10;
/// The states asked for, a bit each: 1 to 12 without TIME-WAIT (6). 13, a TCP socket that is only
/// bound, is no connection.
const STATES: u32 = 0x1ffe & !(1 << 6);
/// linux/net_namespace.h.
const NETNSA_NSID: u16 = 1;
const NETNSA_PID: u16 = 2;
const NETNSA_FD: u16 = 3;
/// linux/sockios.h: the network namespace a socket is in.
const SIOCGSKNS: u32 = 0x894c;

/// The kernel answers while it is being read, so it never keeps anybody waiting: after this long
/// without a word, or with the whole answer, something is wrong and the dump is given up.
const SILENCE: Duration = Duration::from_secs(3);
const LIMIT: Duration = Duration::from_secs(10);
/// The room asked for close messages nobody has read yet: 6,500 of them (the default holds 166).
const ROOM: libc::c_int = 4 << 20;
/// Close messages read in one go: more than fit in [`ROOM`], so that a full queue is emptied, but not
/// without end, so that the caller gets its turn on a machine that never pauses.
const AT_ONCE: usize = 8192;

/// What TCP counted for one connection (struct tcp_info).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Tcp {
    /// The smoothed round trip time in microseconds; 0 when it was never measured.
    pub rtt_us: u32,
    /// Segments sent again, over the connection's life (tcpi_total_retrans).
    pub resent: u32,
    /// Payload bytes received, and one more once the other end's FIN has come. A connection this end
    /// closed first may never count it: its close is told before the FIN comes.
    pub rx: u64,
    /// Payload bytes sent.
    pub tx: u64,
    /// tcpi_rcv_space: 0 on a connection that never opened (a refused one). One that had opened keeps
    /// it, also when its program reset it and all the other counters are gone.
    pub rcv_space: u32,
    /// Whether this end connected to the other one, or the other way round, where the counters prove it.
    pub out: Option<bool>,
    /// The same as far as one look can tell. With bytes on their way the counters were read a moment apart: it can be wrong
    /// by a byte, once in a very long time. And one that this end opened looks like one that it has just closed: when it is
    /// still open at the next look, which says the same, that is proof.
    pub seems: Option<bool>,
    /// It is open, and its counters don't fit together: some of what it sent was refused in this machine
    /// itself. Who began it can't be told from them, and what listens on its port proves nothing either.
    pub odd: bool,
}

/// One socket as the kernel describes it.
#[derive(Clone, Debug, PartialEq)]
pub struct Sock {
    /// [`TCP`] or [`UDP`].
    pub l4: u8,
    /// The kernel's state number: 1 ESTAB, 2 SYN-SENT, 3 SYN-RECV, 4 FIN-WAIT-1, 5 FIN-WAIT-2,
    /// 6 TIME-WAIT, 7 CLOSE (UDP: not connected), 8 CLOSE-WAIT, 9 LAST-ACK, 10 LISTEN, 11 CLOSING,
    /// 12 a request that waits for its last ACK.
    pub state: u8,
    /// This machine's end. An IPv4 address inside IPv6 (::ffff:a.b.c.d) is given as IPv4.
    pub local: SocketAddr,
    /// The other end; port 0 when there is none.
    pub remote: SocketAddr,
    /// The kernel's number for the socket: the same in a dump and in the message when it closes.
    pub cookie: u64,
    /// The owner. None in a close message: the kernel leaves it empty there (it would read as root).
    /// None too when it says 0 for a socket no process holds: a connection not accepted yet always has 0.
    pub uid: Option<u32>,
    /// The socket's inode, to find it among a process's descriptors. None in a close message, and
    /// for a socket no process holds (inode 0).
    pub inode: Option<u32>,
    /// None for UDP, for a request that isn't a connection yet (SYN-RECV), and for the small time-wait
    /// socket the kernel keeps after a close, which a dump reports as FIN-WAIT-2: such an entry is no
    /// connection of its own (see [`Diag::dump`]). A listener has one with nothing counted.
    pub tcp: Option<Tcp>,
}

/// An error in words, without Rust's "(os error 1)".
fn plain(e: &Error) -> String {
    crate::util::plain_io(&e.to_string())
}

// ---------------------------------------------------------------- reading what the kernel sent

/// Numbers in the byte order of this machine, as netlink has them (ports and addresses are the
/// network's). None where the bytes end before.
fn n16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..)?.first_chunk().map(|x| u16::from_ne_bytes(*x))
}
fn n32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..)?.first_chunk().map(|x| u32::from_ne_bytes(*x))
}
fn n64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..)?.first_chunk().map(|x| u64::from_ne_bytes(*x))
}

/// The messages in one datagram (struct nlmsghdr): type, sequence number, body. One that claims to be
/// longer than what is there, or shorter than its own header, ends the reading.
fn messages(mut b: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    std::iter::from_fn(move || {
        let len = n32(b, 0)? as usize;
        let one = b.get(..len)?;
        let r = (n16(one, 4)?, n32(one, 8)?, one.get(16..)?);
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(r)
    })
}

/// The attributes after a message's fixed part (struct nlattr): type and content, with the same care.
fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(n16(b, 0)?);
        let one = b.get(..len)?;
        // the two highest bits of the type are flags
        let r = (n16(one, 2)? & 0x3fff, one.get(4..)?);
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(r)
    })
}

/// One inet_diag_msg with its attributes, as in a dump (`closed` false) or a close message (true).
/// None for anything too short or of another family.
pub fn parse(l4: u8, msg: &[u8], closed: bool) -> Option<Sock> {
    let head = msg.get(..DIAG_MSG)?;
    let family = libc::c_int::from(head[0]);
    let ip = |at: usize| match family {
        libc::AF_INET => head.get(at..)?.first_chunk::<4>().map(|a| IpAddr::V4(Ipv4Addr::from(*a))),
        libc::AF_INET6 => head.get(at..)?.first_chunk::<16>().map(|a| IpAddr::V6(Ipv6Addr::from(*a)).to_canonical()),
        _ => None,
    };
    let (mut local, mut remote) = (ip(8)?, ip(24)?);
    // an IPv6 socket that talks IPv4 has a plain :: for an end that isn't set (any more)
    let bare = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    if local == bare && remote.is_ipv4() {
        local = Ipv4Addr::UNSPECIFIED.into();
    } else if remote == bare && local.is_ipv4() {
        remote = Ipv4Addr::UNSPECIFIED.into();
    }
    let port = |at: usize| n16(head, at).map(u16::from_be);
    let inode = n32(head, 68).filter(|i| *i > 0 && !closed);
    let tcp = attributes(msg.get(DIAG_MSG..)?).find(|a| l4 == TCP && a.0 == INET_DIAG_INFO).and_then(|a| tcp_info(head[1], n32(head, 60)?, a.1));
    Some(Sock {
        l4,
        state: head[1],
        local: SocketAddr::new(local, port(4)?),
        remote: SocketAddr::new(remote, port(6)?),
        cookie: u64::from(n32(head, 44)?) | u64::from(n32(head, 48)?) << 32,
        uid: n32(head, 64).filter(|u| !closed && (*u > 0 || inode.is_some())),
        inode,
        tcp,
    })
}

/// The part of struct tcp_info that is used. It has grown at its end with the kernels; None when it
/// ends before the counters of bytes (Linux 4.1).
fn tcp_info(state: u8, queued: u32, b: &[u8]) -> Option<Tcp> {
    let rx = n64(b, 128)?;
    let tx = match (n64(b, 200), n64(b, 208)) {
        // tcpi_bytes_sent has what was sent again too
        (Some(sent), Some(again)) => sent.saturating_sub(again),
        // before Linux 4.19: tcpi_bytes_acked, which counts the SYN of the side that connected
        _ => n64(b, 120)?.saturating_sub(1),
    };
    let (out, seems) = connected(state, queued, b).unwrap_or_default();
    let odd = matches!(state, 1 | 8) && b.len() >= 216 && out.or(seems).is_none();
    Some(Tcp { rtt_us: n32(b, 68)?, resent: n32(b, 100)?, rx, tx, rcv_space: n32(b, 96)?, out, seems, odd })
}

/// Which side connected, proven, and as it seems: tcpi_bytes_acked counts the SYN of the side that did
/// (tcp_snd_una_update() in net/ipv4/tcp_input.c), and nothing for the side that answered it, which begins after
/// its own (tcp_create_openreq_child() in tcp_minisocks.c). What listens on a port, and its number, are any
/// program's choice; this isn't.
///
/// It counts a FIN too, once that is acknowledged: one byte more than was sent is the SYN, or the FIN of the side that
/// answered. The state doesn't say which. The kernel reads it first, and the counters when it has the socket for itself
/// (tcp_get_info() in tcp.c; the same in Linux 4.18 of RHEL 8.10, 4.19, 5.4, 5.14, 6.8 and 6.18), and a program that
/// closes it has it until it is done: one in LAST-ACK nearly always comes with the counters of its end, and now and then
/// one in CLOSE-WAIT or ESTAB. The counters say it themselves: tcpi_delivered has one for the SYN or SYN-ACK, those
/// with data, which tcpi_data_segs_out has alone, and one for a FIN that went without data.
///
/// `queued` (idiag_wqueue): what isn't acknowledged yet, for a socket that has something on its way.
fn connected(state: u8, queued: u32, b: &[u8]) -> Option<(Option<bool>, Option<bool>)> {
    let (acked, way, open) = (n64(b, 120)?, n32(b, 24)?, matches!(state, 1 | 8));
    let Some((sent, again)) = n64(b, 200).zip(n64(b, 208)) else {
        // before Linux 4.19: without what was sent, only nothing at all says something
        let none = (open && acked == 0 && way == 0).then_some(false);
        return Some((none, none));
    };
    let (sent, unsent, lost) = (sent.checked_sub(again)?, n32(b, 144)?, n32(b, 100)?);
    // segments without data, which arrived or are on their way
    // (tcpi_sacked: one that overtook another has arrived, and is still on its way for the other two)
    let bare = n32(b, 192)?.wrapping_add(way).wrapping_sub(n32(b, 28)?).wrapping_sub(n32(b, 156)?) as i32;
    // Where some were sent again (tcpi_total_retrans), or arrived twice, their numbers say less. What arrived twice is the
    // other end's word, and counts as arrived: with SACK (TCPI_OPT_SACK in tcpi_options) tcpi_dsack_dups says so, and
    // without it nothing does (tcp_add_reno_sack() in net/ipv4/tcp_input.c).
    let fin = bare == 2 && lost == 0 && b.get(5)? & 2 != 0 && n32(b, 216).is_none_or(|n| n == 0);
    // What this machine itself refuses to send (no route, a rule, a full queue) counts as sent, and once more
    // when it goes: with one byte of it the side that connected looks like the other one. But then more
    // segments went out than arrived.
    let whole = lost > 0 || bare > 0;
    let proven = match acked.checked_sub(sent) {
        // both are what only the side that connected can have
        Some(2) => Some(true),
        // a FIN that has yet to arrive isn't in it
        Some(1) if way > 0 || unsent > 0 => Some(true),
        Some(1) if fin || state == 5 => Some(false),
        Some(0) if open && way == 0 && whole => Some(false),
        // it never opened: only the side that asks has a socket by then
        _ if state == 7 && n32(b, 96) == Some(0) => Some(true),
        _ => None,
    };
    let seems = || {
        // tcpi_notsent_bytes, since Linux 4.6: that wasn't counted as sent either
        let all = if queued > 0 && way > 0 && state != 7 { u64::from(queued.checked_sub(unsent)?) } else { 0 };
        match acked.checked_add(all)?.checked_sub(sent)? {
            2 => Some(true),
            1 if fin => Some(false),
            // (all that was queued a moment ago is acknowledged: that can have been the FIN as well)
            1 if open && (queued == 0 || all > 0) => Some(true),
            0 if open && (way == 0 || all > 0) && whole => Some(false),
            _ => None,
        }
    };
    Some((proven, proven.or_else(seems)))
}

/// What a dump leaves out: the kernel's remains of a closed connection.
fn remains(s: &Sock) -> bool {
    s.l4 == TCP && matches!(s.state, 5 | 6) && s.tcp.is_none()
}

/// One datagram of the answer to request `seq`: `each` gets the type and body of every message and
/// says whether it has all it wants. Some when the answer is over: read to its end, or refused.
fn read_answer(b: &[u8], seq: u32, each: &mut dyn FnMut(u16, &[u8]) -> bool) -> Option<Io<()>> {
    const DONE: u16 = libc::NLMSG_DONE as u16;
    const ERROR: u16 = libc::NLMSG_ERROR as u16;
    for (kind, of, body) in messages(b) {
        // NLM_F_DUMP_INTR (sockets came and went while the kernel walked its table) is normal here:
        // the next look has what this one missed
        let code = || n32(body, 0).map(|c| c as i32);
        match kind {
            _ if of != seq => {}
            // a dump that fails half way says so in its last message
            DONE => return Some(code().filter(|c| *c < 0).map_or(Ok(()), |c| Err(Error::from_raw_os_error(c.wrapping_neg())))),
            ERROR => match code() {
                Some(0) => {}
                Some(c) => return Some(Err(Error::from_raw_os_error(c.wrapping_neg()))),
                None => return Some(Err(ErrorKind::InvalidData.into())),
            },
            _ if each(kind, body) => return Some(Ok(())),
            _ => {}
        }
    }
    None
}

/// One datagram of a dump of `l4`: hands on its sockets, and says when the dump is over.
pub(crate) fn read_dump(b: &[u8], seq: u32, l4: u8, each: &mut dyn FnMut(Sock)) -> Option<Io<()>> {
    read_answer(b, seq, &mut |kind, body| {
        if let Some(s) = (kind == SOCK_DIAG_BY_FAMILY).then(|| parse(l4, body, false)).flatten().filter(|s| !remains(s)) {
            each(s);
        }
        false
    })
}

/// One datagram about closed sockets. Which protocol a socket had stands in an attribute.
pub(crate) fn read_closes(b: &[u8], each: &mut dyn FnMut(Sock)) {
    for (_, _, body) in messages(b).filter(|m| m.0 == SOCK_DIAG_BY_FAMILY) {
        let l4 = attributes(body.get(DIAG_MSG..).unwrap_or_default()).find(|a| a.0 == INET_DIAG_PROTOCOL).and_then(|a| a.1.first().copied());
        if let Some(s) = l4.filter(|p| [TCP, UDP].contains(p)).and_then(|p| parse(p, body, true)) {
            each(s);
        }
    }
}

// ---------------------------------------------------------------- the socket

/// One netlink message, ready to send.
fn message(kind: u16, flags: libc::c_int, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&((libc::NLM_F_REQUEST | flags) as u16).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(body);
    m
}

/// The request for every socket of one family and protocol (struct inet_diag_req_v2), with tcp_info.
fn dump_request(family: u8, l4: u8, seq: u32) -> Vec<u8> {
    let mut b = [0u8; 56];
    b[..3].copy_from_slice(&[family, l4, 1 << (INET_DIAG_INFO - 1)]);
    b[4..8].copy_from_slice(&STATES.to_ne_bytes());
    message(SOCK_DIAG_BY_FAMILY, libc::NLM_F_DUMP, seq, &b)
}

fn option(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> Io<()> {
    // SAFETY: value is a readable int of the size given for the duration of the call.
    let r = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (&value as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    if r == 0 { Ok(()) } else { Err(Error::last_os_error()) }
}

/// A netlink socket in the network namespace of the calling thread, with an address of its own (the
/// kernel sends no group's messages to a socket without) and [`SILENCE`] as its patience.
fn netlink(protocol: libc::c_int) -> Io<OwnedFd> {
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
    patience(&fd, SILENCE)?;
    Ok(fd)
}

/// How long a read waits for the next datagram (SO_RCVTIMEO).
fn patience(fd: &OwnedFd, d: Duration) -> Io<()> {
    let tv = libc::timeval { tv_sec: d.as_secs() as libc::time_t, tv_usec: d.subsec_micros() as libc::suseconds_t };
    // SAFETY: tv is a readable timeval of the size given for the duration of the call.
    let r = unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as libc::socklen_t) };
    if r == 0 { Ok(()) } else { Err(Error::last_os_error()) }
}

/// The same for the list of sockets, here or in the network namespace `ns`. A thread of its own goes
/// in, opens it and ends, so none that lives on can be left in there.
fn lister(ns: Option<OwnedFd>) -> Io<OwnedFd> {
    let go = move || {
        // SAFETY: ns is an open descriptor; setns(2) moves this thread alone, and it ends here.
        if ns.is_some_and(|ns| unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0) {
            return Err(Error::last_os_error());
        }
        give_up_net_admin();
        netlink(libc::NETLINK_SOCK_DIAG)
    };
    std::thread::Builder::new().name("netns".into()).spawn(go)?.join().unwrap_or_else(|_| Err(ErrorKind::Other.into()))
}

/// Take CAP_NET_ADMIN from the calling thread, and so from the sockets it opens. To one that has it
/// the kernel adds each socket's TCP MD5 passwords. They are none of our business, and those of a
/// routing daemon with some 330 neighbours don't fit in an answer: the kernel then ends the list there,
/// without an error, and every connection after it is missing.
fn give_up_net_admin() {
    const NET_ADMIN: u32 = 12;
    // linux/capability.h, version 3: the version and the thread (0: this one); then effective, permitted
    // and inheritable for the first 32 capabilities, and again for the rest
    let mut head = [0x2008_0522u32, 0];
    let mut sets = [[0u32; 3]; 2];
    // SAFETY: head and sets have the size and layout this version asks for and outlive both calls.
    unsafe {
        if libc::syscall(libc::SYS_capget, head.as_mut_ptr(), sets.as_mut_ptr()) == 0 && sets[0][0] & (1 << NET_ADMIN) != 0 {
            sets[0][0] &= !(1 << NET_ADMIN);
            // where even that is forbidden, the list is asked for with it
            libc::syscall(libc::SYS_capset, head.as_mut_ptr(), sets.as_ptr());
        }
    }
}

fn send(fd: &OwnedFd, m: &[u8]) -> Io<()> {
    // SAFETY: m is readable for its length. Without an address it goes to the kernel.
    let n = unsafe { libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) };
    if n < 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// One datagram: its length, and the number of the namespace it came from where the kernel gives one.
/// None when another program sent it: only the kernel is believed, and its address is 0.
fn receive(fd: &OwnedFd, buf: &mut [u8], flags: libc::c_int) -> Io<Option<(usize, Option<i32>)>> {
    // SAFETY: sockaddr_nl and msghdr are plain data; zeroed is a valid value of each.
    let (mut from, mut m): (libc::sockaddr_nl, libc::msghdr) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // u64 for the alignment control messages need
    let mut control = [0u64; 8];
    m.msg_name = (&mut from as *mut libc::sockaddr_nl).cast();
    m.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    m.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: every pointer in m is to memory of the length given beside it that outlives the call.
    let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut m, flags) };
    if n < 0 {
        return Err(Error::last_os_error());
    }
    if m.msg_namelen as usize != std::mem::size_of::<libc::sockaddr_nl>() || libc::c_int::from(from.nl_family) != libc::AF_NETLINK || from.nl_pid != 0 {
        return Ok(None);
    }
    if m.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(Error::new(ErrorKind::InvalidData, "a message longer than any the kernel is known to send"));
    }
    let mut nsid = None;
    // SAFETY: recvmsg filled in m, and control still holds the control messages it points to.
    let mut c = unsafe { libc::CMSG_FIRSTHDR(&m) };
    while !c.is_null() {
        // SAFETY: c is not null, so it is a whole, aligned header inside control.
        let h = unsafe { &*c };
        // SAFETY: CMSG_LEN only calculates.
        let whole = h.cmsg_len as usize >= unsafe { libc::CMSG_LEN(4) } as usize;
        if h.cmsg_level == libc::SOL_NETLINK && h.cmsg_type == libc::NETLINK_LISTEN_ALL_NSID && whole {
            // SAFETY: the header's length covers four bytes of data.
            nsid = Some(unsafe { libc::CMSG_DATA(c).cast::<i32>().read_unaligned() });
        }
        // SAFETY: m and c are as above; null at the end.
        c = unsafe { libc::CMSG_NXTHDR(&m, c) };
    }
    Ok(Some((n as usize, nsid)))
}

/// Read an answer to its end, for `limit` at most: `read` gets each datagram and says when that is.
fn answer(fd: &OwnedFd, limit: Duration, read: &mut dyn FnMut(&[u8]) -> Option<Io<()>>) -> Io<()> {
    // the kernel fills at most 32 KiB at a time
    let mut buf = vec![0u8; 64 << 10];
    let start = Instant::now();
    while start.elapsed() < limit {
        match receive(fd, &mut buf, 0) {
            Ok(Some((n, _))) => {
                if let Some(end) = read(buf.get(..n).unwrap_or_default()) {
                    return end;
                }
            }
            Ok(None) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    Err(Error::new(ErrorKind::TimedOut, "the kernel didn't answer in time"))
}

/// Asks one network namespace for its sockets. It holds the namespace while it exists: drop it soon
/// after the last process in the namespace has gone.
pub struct Diag {
    fd: OwnedFd,
    /// It is in another namespace than this process.
    elsewhere: bool,
    /// The last answer wasn't read to its end. The kernel answers one dump at a time on a socket, so
    /// the next goes through a new one.
    stuck: bool,
    seq: u32,
}

impl Diag {
    /// In this process's own network namespace.
    pub fn own() -> Result<Diag, String> {
        Diag::open(None)
    }

    /// In another one.
    pub fn enter(way: &Way) -> Result<Diag, String> {
        Diag::open(Some(way))
    }

    fn open(into: Option<&Way>) -> Result<Diag, String> {
        let fd = match into {
            None => lister(None),
            Some(way) => std::fs::File::open(way.path()).and_then(|f| lister(Some(f.into()))),
        };
        match fd {
            Ok(fd) => Ok(Diag { fd, elsewhere: into.is_some(), stuck: false, seq: 0 }),
            Err(e) => Err(match (e.raw_os_error(), into) {
                (Some(libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT), _) => "this kernel can't list its sockets: it has no sock_diag, or this program may not use it".into(),
                (Some(libc::EPERM | libc::EACCES), Some(_)) => "looking into another network namespace needs root (CAP_SYS_ADMIN)".into(),
                (_, Some(way)) => format!("the network namespace {} can't be entered: {}", way.path().display(), plain(&e)),
                _ => format!("the kernel can't be asked for its sockets: {}", plain(&e)),
            }),
        }
    }

    /// Every socket of `l4`, IPv4 and IPv6, listeners included; TIME-WAIT and what is left of a closed
    /// connection (state 5 without counters) are not. An error in one family that the kernel doesn't
    /// have (IPv6 off) is no error. After an error, what was handed on is not the whole list; the next
    /// call starts afresh.
    pub fn dump(&mut self, l4: u8, each: &mut dyn FnMut(Sock)) -> Result<(), String> {
        // one request for both is refused; an IPv6 socket that talks IPv4 is in the second alone
        verdict(l4, [libc::AF_INET, libc::AF_INET6].map(|family| self.ask(family as u8, l4, each)))
    }

    fn ask(&mut self, family: u8, l4: u8, each: &mut dyn FnMut(Sock)) -> Io<()> {
        if self.stuck {
            self.fd = self.another()?;
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let r = send(&self.fd, &dump_request(family, l4, seq)).and_then(|()| answer(&self.fd, LIMIT, &mut |b| read_dump(b, seq, l4, each)));
        // a family the kernel doesn't have has answered to the end
        self.stuck = r.as_ref().is_err_and(|e| e.raw_os_error() != Some(libc::ENOENT));
        r
    }

    /// Another socket in the same namespace, also when no process is in it any more.
    fn another(&self) -> Io<OwnedFd> {
        if !self.elsewhere {
            return lister(None);
        }
        // SAFETY: SIOCGSKNS takes no argument and gives a new descriptor.
        let raw = unsafe { libc::ioctl(self.fd.as_raw_fd(), SIOCGSKNS as _) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: raw is a new descriptor nothing else owns.
        lister(Some(unsafe { OwnedFd::from_raw_fd(raw) }))
    }
}

/// What the answers for IPv4 and IPv6 mean together. ENOENT: the kernel doesn't have that family, or
/// for both, not the module that lists them.
fn verdict(l4: u8, families: [Io<()>; 2]) -> Result<(), String> {
    let name = if l4 == UDP { "UDP" } else { "TCP" };
    let mut missing = 0;
    for e in families.into_iter().filter_map(Result::err) {
        match e.raw_os_error() {
            Some(libc::ENOENT) => missing += 1,
            _ => return Err(format!("the kernel's list of {name} sockets couldn't be read: {}", plain(&e))),
        }
    }
    if missing < 2 {
        return Ok(());
    }
    Err(format!("this kernel can't list its {name} sockets: its module {}_diag or inet_diag is missing or wasn't allowed to load", name.to_lowercase()))
}

/// For poll(2), rounded up: a wait of 0.1 ms must not become a busy loop.
fn millis(wait: Duration) -> libc::c_int {
    wait.as_nanos().div_ceil(1_000_000).min(libc::c_int::MAX as u128) as libc::c_int
}

/// Whether the kernel with this version reports closed sockets: Linux 4.2 began to. An older one lets the
/// groups be joined all the same, and says nothing.
fn reports_closes(release: &str) -> bool {
    let mut n = release.trim().split(|c: char| !c.is_ascii_digit()).map(|w| w.parse::<u32>());
    // a text that says no version is no reason to do without
    match (n.next(), n.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (4, 2),
        (Some(Ok(major)), _) => major >= 4,
        _ => true,
    }
}

/// Listens for sockets being closed, TCP and UDP.
pub struct Closes {
    /// Those of other network namespaces are heard as well.
    pub everywhere: bool,
    fd: OwnedFd,
    buf: Vec<u8>,
    /// The number this namespace has for itself, where somebody gave it one. Linux 6.18 and
    /// before send it with this namespace's own messages, unless they have the later fix.
    own: Option<i32>,
}

impl Closes {
    /// Listen; `everywhere`: in every network namespace that has a number here (root). Where that isn't
    /// allowed (it takes CAP_NET_BROADCAST), only this namespace is heard. Messages come only for what a [`Diag`] can list: where
    /// that fails, this opens all the same and stays silent. Open this first, then dump: no close is
    /// missed in between.
    pub fn open(everywhere: bool) -> Result<Closes, String> {
        if !reports_closes(&std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default()) {
            return Err("this kernel doesn't report closed sockets (that began with 4.2)".into());
        }
        let open = || {
            let fd = netlink(libc::NETLINK_SOCK_DIAG)?;
            // more than net.core.rmem_max only with CAP_NET_ADMIN; else as much as that allows
            let _ = option(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, ROOM).or_else(|_| option(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, ROOM));
            let all = everywhere && option(&fd, libc::SOL_NETLINK, libc::NETLINK_LISTEN_ALL_NSID, 1).is_ok();
            CLOSE_GROUPS.into_iter().try_for_each(|g| option(&fd, libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, g))?;
            Ok((fd, all))
        };
        let (fd, everywhere) = open().map_err(|e: Error| format!("the kernel doesn't report closed sockets here: {}", plain(&e)))?;
        let own = std::fs::File::open("/proc/thread-self/ns/net").ok().and_then(|f| nsid(NETNSA_FD, f.as_raw_fd() as u32));
        Ok(Closes { everywhere, fd, buf: vec![0; 16 << 10], own })
    }

    /// Wait at most `wait` for messages and hand on what came: the socket, and the number (nsid) of its
    /// namespace when it isn't this one. True when the kernel dropped some because nobody read them in
    /// time.
    pub fn next(&mut self, wait: Duration, each: &mut dyn FnMut(Sock, Option<i32>)) -> Result<bool, String> {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: p is one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, millis(wait)) } <= 0 {
            return Ok(false);
        }
        let mut lost = false;
        // to the last one: once the kernel dropped one, it drops all until the queue is empty
        for _ in 0..AT_ONCE {
            match receive(&self.fd, &mut self.buf, libc::MSG_DONTWAIT) {
                Ok(Some((n, nsid))) => read_closes(self.buf.get(..n).unwrap_or_default(), &mut |s| each(s, nsid.filter(|n| Some(*n) != self.own))),
                Ok(None) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => lost = true,
                Err(e) => return Err(format!("the kernel's messages about closed sockets: {}", plain(&e))),
            }
        }
        Ok(lost)
    }
}

/// The number this namespace has for another network namespace (RTM_GETNSID): what a close message from
/// there carries. None when it has none, and then none come.
pub fn nsid_of(way: &Way) -> Option<i32> {
    match way {
        Way::Process(pid) => nsid(NETNSA_PID, *pid),
        Way::File(p) => std::fs::File::open(p).ok().and_then(|f| nsid(NETNSA_FD, f.as_raw_fd() as u32)),
    }
}

/// How another network namespace is come into: by a process that is in it, or by the file that keeps it
/// while none is (ip-netns(8)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    Process(u32),
    File(std::path::PathBuf),
}

impl Way {
    pub fn path(&self) -> std::path::PathBuf {
        match self {
            Way::Process(pid) => format!("/proc/{pid}/ns/net").into(),
            Way::File(p) => p.clone(),
        }
    }
}

/// The same for a process (NETNSA_PID) or an open namespace file (NETNSA_FD).
fn nsid(by: u16, value: u32) -> Option<i32> {
    // struct rtgenmsg, padded, and one attribute of 8 bytes
    let mut b = [0u8; 12];
    b[4..6].copy_from_slice(&8u16.to_ne_bytes());
    b[6..8].copy_from_slice(&by.to_ne_bytes());
    b[8..].copy_from_slice(&value.to_ne_bytes());
    let fd = netlink(libc::NETLINK_ROUTE).ok()?;
    send(&fd, &message(libc::RTM_GETNSID, 0, 1, &b)).ok()?;
    let mut found = None;
    let mut read = |b: &[u8]| {
        read_answer(b, 1, &mut |kind, body| {
            found = attributes(body.get(4..).unwrap_or_default()).find(|a| a.0 == NETNSA_NSID).and_then(|a| n32(a.1, 0)).map(|n| n as i32);
            kind == libc::RTM_NEWNSID
        })
    };
    answer(&fd, LIMIT, &mut read).ok()?;
    // -1: it has no number
    found.filter(|n| *n >= 0)
}

/// What kernels really sent (inet_diag_msg and its attributes, on x86-64), recorded on loopback as user
/// 1000: Linux 6.18 for IPv4, and for the orphan and IPv6 Ubuntu 24.04's 6.8. The client sent 100
/// bytes and got 2,000.
#[cfg(test)]
pub(crate) mod recorded {
    use super::{TCP, UDP};

    /// Name, protocol, whether it is a close message, and the bytes in hex; _N is N times zero.
    const ALL: [(&str, u8, bool, &str); 22] = [
        ("open", TCP, false, "02010000b50c1b587f000001 _12 7f000001 _16 0610 _18 e8030000c5e00000050008 _5 0c00150001 _7 06001600520000001c01020001 _4 07aa01e01c0300409c000000800000d007 _22 34 _7 3400000034000000ffff0000386001000c00000007000000ffffff7f0b000000cbff000003 _7 d7ff _6 6a36ac8f0f000000ffffffffffffffff65 _7 d007 _6 0400000003 _7 040000000100000001 _5 48e801 _27 02 _7 64 _29 0100006401 _45"),
        ("accepted", TCP, false, "020100001b58b50c7f000001 _12 7f000001 _16 0710 _18 e8030000c6e00000050008 _5 0c00150001 _7 06001600520000001c01020001 _4 07aa01e01c0300409c000000b200001802 _22 34 _7 3400000034000000ffff0000cbff00000900000005000000ffffff7f0b000000cbff000003 _7 cbff _7 c8bdcd15000000ffffffffffffffffd007 _6 64 _7 0200000004 _7 020000000100000001 _4 40084e05 _27 02 _7 d007 _27 640100000001 _45"),
        ("listening", TCP, false, "020a00001b5800007f000001 _32 0810 _14 08000000e8030000c4e00000050008 _5 0c00150001 _7 06001600520000001c0102000a _27 08 _51 0a _7 03 _15 ffffffffffffffffffffffffffffffff _160"),
        ("request", TCP, false, "020301001b58b5207f000001 _12 7f000001 _16 1110 _6 b403 _18"),
        ("closed", TCP, true, "02070000b50c1b587f000001 _12 7f000001 _16 0610 _26 05000a00060000001c01020007 _4 07aa00802c0300409c000000800000d007 _22 5c02 _6 5c02000008000000ffff0000386001006b140000c2280000ffffff7f0c000000cbff000003 _7 d7ff _6 6a36ac8f0f000000ffffffffffffffff66 _7 d007 _6 0500000004 _7 0400000001000000010000007cfb0b _5 e0ab _22 03 _7 64 _29 0100006401 _45"),
        ("remains", TCP, false, "02050300b50c1b587f000001 _12 7f000001 _16 0610 _6 6ce8 _18"),
        ("accepted, closed", TCP, true, "020700001b58b50c7f000001 _12 7f000001 _16 0710 _10 01 _15 05000a00060000001c01020007 _4 07aa00e01c0300409c000000b200001802 _22 5004 _6 5004 _6 ffff0000cbff00000a00000007000000ffffff7f0c000000cbff000003 _7 cbff _7 c8bdcd15000000ffffffffffffffffd107 _6 65 _7 0400000006 _7 0200000001000000010000006ffa1676 _28 03 _7 d007 _27 640100000001 _45"),
        ("aborted", TCP, true, "02070000b518 _18 7f000001 _16 0910 _14 021401 _9 05000a00060000001c01020007 _6 0140420f _6 8a000058 _23 34 _7 d8f20d0034000000ffff0000d7ff _6 90d00300ffffff7f0a000000cbff000003 _7 d7ff _6 4624c85f0a000000ffffffffffffffff _24 0214010005 _12 8024a501 _64 140100000001 _45"),
        ("refused", TCP, true, "02070000a3f6 _18 7f000001 _16 0b10 _14 03 _11 05000a00060000001c01020007 _6 0140420f _5 0c02000058 _23 c0f60d _5 c0f60d00c0f60d00ffff0000d7ff _6 90d00300ffffff7f0a000000d7ff000003 _15 ffffffffffffffffffffffffffffffff _24 02000000ffffffff _80 d7ff _46"),
        ("never connected", TCP, true, "0207 _42 0c10 _26 05000a00060000001c01020007 _6 0140420f _5 1802 _26 b8f80d _5 b8f80d00b8f80d _13 90d00300ffffff7f0a _7 03 _15 ffffffffffffffffffffffffffffffff _28 ffffffff _128"),
        ("udp", UDP, false, "02010000c98e13887f000001 _12 7f000001 _16 0d10 _18 e8030000d8e00000050008 _5 0c00150001 _7 0600160050000000"),
        ("udp, closed", UDP, true, "02010000c98e13887f000001 _12 7f000001 _16 0d10 _14 ffffffff _8 05000a0011000000"),
        ("orphan", TCP, false, "02040400b2901bbc7f000001 _12 7f000001 _16 26 _7 aa _7 412526 _9 05000800030000000c0015008110 _6 0600160052000000fc00020004 _4 077701b02403 _5 40b800001802 _22 46 _7 5000000024000000ffff0000d7ff00000016000027280000ffffff7f0a000000cbff000003 _7 d7ff0000010000004690fb09 _4 ffffffffffffffff41b801 _13 0700000003000000412526003b02 _6 050000007c965d04 _4 b03001 _5 e02801 _13 06 _7 807002 _5 40b8 _6 01 _11 8038 _4 01 _13"),
        ("open 6", TCP, false, "0a0100009fb01b59 _15 01 _15 01 _4 0b _19 e80300001e290000050008 _5 0c0015008110 _6 0600160012000000fc00020001 _4 077701802c0300409c0000dc7f0000d007 _22 36 _7 3500000035 _5 01003b500100931d000042110000ffffff7f0a000000b8ff000003 _7 c4ff _6 8f4a2705 _4 ffffffffffffffff65 _7 d007 _6 0400000003 _7 9e01000001000000010000001167b604 _4 e803 _22 02 _7 64 _27 80ff0000805001 _13"),
        ("listening 6", TCP, false, "0a0a00001b5a _38 14 _15 08000000e803000024290000050008 _5 05000b _5 0c0015008110 _6 0600160012000000fc0002000a _27 08 _51 0a _7 03 _15 ffffffffffffffffffffffffffffffff _128"),
        ("closed 6", TCP, true, "0a0700009fb01b59 _15 01 _15 01 _4 0b _27 05000a0006000000fc00020007 _4 077700203c0300409c0000dc7f0000d007 _22 6702 _6 660200000c _5 01003b500100e22d0000902d0000ffffff7f0a000000b8ff000003 _7 c4ff _6 825f5203 _4 ffffffffffffffff66 _7 d007 _6 0500000004 _7 9e0100000100000001000000a7300c _5 10a4 _22 03 _7 64 _27 80ff0000805001 _13"),
        ("remains 6", TCP, false, "0a0503009fb01b59 _15 01 _15 01 _4 0b _7 64e8 _18"),
        ("refused 6", TCP, true, "0a070000a650 _33 01 _4 10 _15 03 _11 05000a0006000000fc00020007 _6 0140420f _5 b804000058 _23 1c64ffff _4 1c64ffff1c64ffff00000100c4ff _6 90d00300ffffff7f0a000000c4ff000003 _15 ffffffffffffffffffffffffffffffff _24 02000000ffffffff _80 c4ff _14"),
        ("mapped", TCP, false, "0a01000091241b5a _10 ffff7f000001 _10 ffff7f000001 _4 12 _19 e803000025290000050008 _5 0c0015008110 _6 0600160012000000fc00020001 _4 07770128110300409c0000e57f0000d007 _22 33 _7 3300000033000000ffff00003b500100d0010000e6000000ffffff7f0a000000cbff000003 _7 d7ff _6 b55e1254 _4 ffffffffffffffff65 _7 d007 _6 0400000003 _7 2a010000010000000100000047788c06 _4 e803 _22 02 _7 64 _27 80ff0000805001 _13"),
        ("mapped, closed", TCP, true, "0a07000091241b5a _10 ffff7f000001 _10 ffff7f000001 _4 12 _27 05000a0006000000fc00020007 _4 077700b0240300409c0000e57f0000d007 _22 6002 _6 600200000a000000ffff00003b500100c91500009f280000ffffff7f0a000000cbff000003 _7 d7ff _6 167bff06 _4 ffffffffffffffff66 _7 d007 _6 0500000004 _7 2a01000001000000010000008e130c _5 f8a7 _22 03 _7 64 _27 80ff0000805001 _13"),
        ("mapped, aborted", TCP, true, "0a07000089f0 _28 ffff7f000001 _4 15 _15 820001 _9 05000a0006000000fc00020007 _6 0140420f _5 4080000058 _23 35 _7 9270ffff35000000ffff0000d7ff _6 90d00300ffffff7f0a000000cbff000003 _7 d7ff _6 d823fd53 _4 ffffffffffffffff _24 820001000701 _10 95da7007 _64 80000100000001 _13"),
        ("udp 6, closed", UDP, true, "0a010000ddd31389 _15 01 _15 01 _4 19 _15 ffffffff _8 05000a0011000000"),
    ];

    pub fn all() -> Vec<(&'static str, u8, bool, Vec<u8>)> {
        let hex = |w: &str| (0..w.len()).step_by(2).map(|i| u8::from_str_radix(&w[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let bytes = |s: &str| s.split(' ').flat_map(|w| w.strip_prefix('_').map_or_else(|| hex(w), |n| vec![0; n.parse().unwrap()])).collect();
        ALL.iter().map(|(name, l4, closed, s)| (*name, *l4, *closed, bytes(s))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn message_of(name: &str) -> Vec<u8> {
        recorded::all().into_iter().find(|m| m.0 == name).unwrap().3
    }

    #[test]
    fn recorded_messages() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let tcp = |rtt_us, resent, rx, tx, rcv_space| Some(Tcp { rtt_us, resent, rx, tx, rcv_space, out: None, seems: None, odd: false });
        // state, ends, cookie, owner, inode, counters
        type Want<'a> = (&'a str, u8, &'a str, &'a str, u64, Option<u32>, Option<u32>, Option<Tcp>);
        let want: [Want; 22] = [
            ("open", 1, "127.0.0.1:46348", "127.0.0.1:7000", 4102, Some(1000), Some(57541), tcp(12, 0, 2000, 100, 65495)),
            ("accepted", 1, "127.0.0.1:7000", "127.0.0.1:46348", 4103, Some(1000), Some(57542), tcp(9, 0, 100, 2000, 65483)),
            ("listening", 10, "127.0.0.1:7000", "0.0.0.0:0", 4104, Some(1000), Some(57540), tcp(0, 0, 0, 0, 0)),
            // asked for, not accepted yet: the kernel says owner 0, and nobody owns it
            ("request", 3, "127.0.0.1:7000", "127.0.0.1:46368", 4113, None, None, None),
            ("closed", 7, "127.0.0.1:46348", "127.0.0.1:7000", 4102, None, None, tcp(5227, 0, 2000, 100, 65495)),
            ("remains", 5, "127.0.0.1:46348", "127.0.0.1:7000", 4102, None, None, None),
            // 100 bytes and the other end's FIN
            ("accepted, closed", 7, "127.0.0.1:7000", "127.0.0.1:46348", 4103, None, None, tcp(10, 0, 101, 2000, 65483)),
            // SO_LINGER 0 after 1,000 bytes sent, then a refused one: only rcv_space tells them apart
            ("aborted", 7, "0.0.0.0:46360", "127.0.0.1:0", 4105, None, None, tcp(0, 0, 0, 0, 65495)),
            ("refused", 7, "0.0.0.0:41974", "127.0.0.1:0", 4107, None, None, tcp(0, 0, 0, 0, 0)),
            ("never connected", 7, "0.0.0.0:0", "0.0.0.0:0", 4108, None, None, tcp(0, 0, 0, 0, 0)),
            ("udp", 1, "127.0.0.1:51598", "127.0.0.1:5000", 4109, Some(1000), Some(57560), None),
            ("udp, closed", 1, "127.0.0.1:51598", "127.0.0.1:5000", 4109, None, None, None),
            // closed by user 1000 with bytes still to send: Linux 6.8 says owner 0. 47,168 were sent twice
            ("orphan", 4, "127.0.0.1:45712", "127.0.0.1:7100", 38, None, None, tcp(5632, 1, 0, 112704, 65495)),
            ("open 6", 1, "[::1]:40880", "[::1]:7001", 11, Some(1000), Some(10526), tcp(7571, 0, 2000, 100, 65476)),
            ("listening 6", 10, "[::]:7002", "[::]:0", 20, Some(1000), Some(10532), tcp(0, 0, 0, 0, 0)),
            ("closed 6", 7, "[::1]:40880", "[::1]:7001", 11, None, None, tcp(11746, 0, 2000, 100, 65476)),
            ("remains 6", 5, "[::1]:40880", "[::1]:7001", 11, None, None, None),
            ("refused 6", 7, "[::]:42576", "[::1]:0", 16, None, None, tcp(0, 0, 0, 0, 0)),
            ("mapped", 1, "127.0.0.1:37156", "127.0.0.1:7002", 18, Some(1000), Some(10533), tcp(464, 0, 2000, 100, 65495)),
            ("mapped, closed", 7, "127.0.0.1:37156", "127.0.0.1:7002", 18, None, None, tcp(5577, 0, 2000, 100, 65495)),
            // its own end was cleared to a plain ::
            ("mapped, aborted", 7, "0.0.0.0:35312", "127.0.0.1:0", 21, None, None, tcp(0, 0, 0, 0, 65495)),
            ("udp 6, closed", 1, "[::1]:56787", "[::1]:5001", 25, None, None, None),
        ];
        for ((name, l4, closed, m), w) in recorded::all().into_iter().zip(want) {
            assert_eq!(name, w.0);
            let s = Sock { l4, state: w.1, local: a(w.2), remote: a(w.3), cookie: w.4, uid: w.5, inode: w.6, tcp: w.7 };
            // who connected: of one that is closed the counters tell it, as long as its own end was acknowledged; of one
            // that is open they do for the side that was connected to
            let out = match name {
                "closed" | "orphan" | "closed 6" | "mapped, closed" => Some(true),
                // these never opened
                "refused" | "refused 6" | "never connected" => Some(true),
                "accepted" | "accepted, closed" => Some(false),
                _ => None,
            };
            let got = parse(l4, &m, closed).unwrap();
            assert_eq!(got.tcp.and_then(|t| t.out), out, "{name}");
            assert_eq!(got.tcp.and_then(|t| t.seems), out.or(["open", "open 6", "mapped"].contains(&name).then_some(true)), "{name}");
            assert_eq!(Sock { tcp: got.tcp.map(|t| Tcp { out: None, seems: None, odd: false, ..t }), ..got }, s, "{name}");
        }
    }

    #[test]
    fn older_and_shorter_messages() {
        let m = message_of("open");
        let at = m.len() - 280;
        let with = |n: usize| {
            let mut m = m[..at + n].to_vec();
            m[at - 4..at - 2].copy_from_slice(&(n as u16 + 4).to_ne_bytes());
            parse(TCP, &m, false).unwrap().tcp
        };
        // Linux 4.18 ends before bytes_sent: 101 bytes acked, one of them the SYN
        assert_eq!(with(192).unwrap(), Tcp { out: None, seems: None, odd: false, ..with(280).unwrap() }, "100 bytes sent and a SYN, or 101 bytes");
        assert_eq!(with(192).unwrap().tx, 100);
        // before 4.1 no bytes are counted: unknown, not 0
        assert_eq!(with(104), None);
        // another family, and a message without its end
        let mut other = m.clone();
        other[0] = libc::AF_UNIX as u8;
        assert_eq!(parse(TCP, &other, false), None);
        assert_eq!(parse(TCP, &m[..DIAG_MSG - 1], false), None);
        assert_eq!(parse(TCP, &m[..DIAG_MSG], false).unwrap().tcp, None);
        // the owner is told from "nobody" by the inode alone: root's own socket stays root's
        let mut root = m.clone();
        root[64..68].fill(0);
        assert_eq!(parse(TCP, &root, false).unwrap().uid, Some(0));
        // whatever a close message has there
        let s = parse(TCP, &m, true).unwrap();
        assert_eq!((s.uid, s.inode), (None, None));
        // a cookie has 64 bits
        let mut late = m.clone();
        late[48..52].copy_from_slice(&3u32.to_ne_bytes());
        assert_eq!(parse(TCP, &late, false).unwrap().cookie, (3 << 32) + 4102);
    }

    /// struct tcp_info with these fields: acked, sent, sent again; then those of 32 bits, by their place.
    fn info(bytes: [u64; 3], more: &[(usize, u32)]) -> Vec<u8> {
        let mut b = vec![0; 280];
        b[5] = 2; // with SACK, as nearly every connection has it
        for (at, n) in [120, 200, 208].into_iter().zip(bytes) {
            b[at..at + 8].copy_from_slice(&n.to_ne_bytes());
        }
        more.iter().for_each(|(at, n)| b[*at..*at + 4].copy_from_slice(&n.to_ne_bytes()));
        b
    }
    const WAY: usize = 24;
    const SACKED: usize = 28;
    const SPACE: usize = 96;
    const AGAIN: usize = 100;
    const UNSENT: usize = 144;
    const SEGMENTS: usize = 156;
    const DELIVERED: usize = 192;
    const TWICE: usize = 216;

    /// The SYN in tcpi_bytes_acked: state, acked, sent, sent again, segments on their way.
    #[test]
    fn the_side_that_connected() {
        let of = |state: u8, acked: u64, sent: u64, again: u64, way: u32| {
            let b = info([acked, sent, again], &[(WAY, way), (SPACE, 1), (DELIVERED, 1)]);
            let ((proven, seems), old) = (connected(state, 0, &b).unwrap_or_default(), connected(state, 0, &b[..192]).unwrap_or_default());
            assert_eq!(old.0, old.1);
            (proven, seems, old.0)
        };
        let (yes, no) = (Some(true), Some(false));
        // open, or the other end is done
        for state in [1, 8] {
            // (or it has just been closed by the side that answered: see below)
            assert_eq!(of(state, 1, 0, 0, 0), (None, yes, None));
            assert_eq!(of(state, 0, 0, 0, 0), (no, no, no));
            assert_eq!(of(state, 113_153, 160_768, 47_616, 3), (yes, yes, None));
            assert_eq!(of(state, 5000, 5000, 0, 0), (no, no, None));
            // one byte is on its way: it could be either
            assert_eq!(of(state, 5000, 5000, 0, 1), (None, None, None));
            assert_eq!(of(state, 4000, 5000, 0, 1).0, None);
            // no kernel counts so
            assert_eq!(of(state, 3, 0, 0, 0).0, None);
            assert_eq!(of(state, 2, 0, 1, 0).0, None);
            assert_eq!(of(state, u64::MAX, 0, 0, 0).0, None);
        }
        // this end is done and the other one knows
        assert_eq!((of(5, 102, 100, 0, 0).0, of(5, 101, 100, 0, 0).0), (yes, no));
        // closed: one more can be the SYN, or the FIN
        assert_eq!((of(7, 102, 100, 0, 0).0, of(7, 101, 100, 0, 0).0, of(7, 100, 100, 0, 0).0), (yes, None, None));
        // its FIN is on its way
        assert_eq!((of(4, 101, 100, 0, 1).0, of(9, 101, 100, 0, 1).0, of(4, 100, 100, 0, 1).0), (yes, yes, None));
        // cleared by SO_LINGER 0; refused
        assert_eq!((of(7, 0, 0, 0, 0), connected(7, 0, &[0; 280])), ((None, None, None), Some((yes, yes))));
        assert!((0..=280).all(|n| connected(1, 7, &vec![0xff; n]).is_none_or(|(a, b)| a.is_none() && b.is_none())));
        // with bytes on their way: state, acked, sent, sent again, queued, not sent yet
        let of = |state: u8, acked: u64, sent: u64, again: u64, queued: u32, unsent: u32| connected(state, queued, &info([acked, sent, again], &[(WAY, 1), (SEGMENTS, 1), (DELIVERED, 1), (UNSENT, unsent)])).unwrap_or_default().1;
        // an upload, the same from the side that was connected to, and one that nobody acknowledges any more
        assert_eq!((of(1, 101, 5100, 0, 9000, 4000), of(1, 100, 5100, 0, 9000, 4000)), (yes, no));
        assert_eq!(of(8, 101, 20_372, 4_344, 15_928, 0), yes);
        assert_eq!((of(4, 1, 100, 0, 101, 0), of(4, 0, 100, 0, 101, 0)), (yes, None));
        assert_eq!(of(1, 5, 100, 0, 3, 9), None);
    }

    /// The kernel reads the state first and the counters once whoever closes the socket is done with it: the side that
    /// answered can look open, with a FIN in its counters that looks like a SYN.
    #[test]
    fn counters_younger_than_the_state() {
        // 50 bytes sent in one segment: how many bytes and segments arrived, and what else there is
        let of = |state: u8, queued: u32, acked: u64, arrived: u32, more: &[(usize, u32)]| connected(state, queued, &info([acked, 50, 0], &[&[(SPACE, 1), (SEGMENTS, 1), (DELIVERED, arrived)], more].concat())).unwrap();
        let (yes, no) = (Some(true), Some(false));
        for state in [1, 4, 8, 9, 11, 7] {
            let open = matches!(state, 1 | 8);
            // as Linux 6.18 gives it for a server in LAST-ACK: the SYN-ACK, the 50 bytes and the FIN arrived
            assert_eq!(of(state, 0, 51, 3, &[]), (no, no), "{state}");
            // the same of the side that connected
            assert_eq!(of(state, 0, 52, 3, &[]), (yes, yes), "{state}");
            // no FIN, or one that went with the 50 bytes: only that it is still open at the next look says more
            assert_eq!(of(state, 0, 51, 2, &[]), (None, open.then_some(true)), "{state}");
            assert_eq!(of(state, 50, 51, 2, &[]), (None, None), "{state}");
            // a segment that was sent again, or arrived twice, can be the third
            for more in [(AGAIN, 1), (TWICE, 1)] {
                assert_eq!(of(state, 0, 51, 3, &[more]), (None, open.then_some(true)), "{state}");
            }
        }
        // the FIN is on its way, or can't be sent yet, as the other end takes nothing
        for state in [1, 4, 8, 9] {
            assert_eq!((of(state, 1, 51, 2, &[(WAY, 1)]), of(state, 1, 50, 2, &[(WAY, 1)])), ((yes, yes), (None, no)), "{state}");
            assert_eq!(of(state, 9, 51, 2, &[(UNSENT, 9)]).0, yes, "{state}");
        }
    }

    /// The side that was connected to, and closed between the reading of its state and that of its counters (each of them seen,
    /// on Linux 6.18): its FIN isn't the other side's SYN.
    #[test]
    fn closed_while_it_was_read() {
        // state, acked, sent, on their way, segments with data, delivered with the SYN's, not sent yet
        let of = |state: u8, acked: u64, sent: u64, way: u32, segs: u32, done: u32, unsent: u32| connected(state, 0, &info([acked, sent, 0], &[(WAY, way), (SPACE, 1), (UNSENT, unsent), (SEGMENTS, segs), (DELIVERED, done)])).unwrap_or_default();
        for (state, n) in [(1, 5000), (1, 1), (1, 100), (8, 312), (4, 5000), (9, 312), (9, 100)] {
            assert_eq!(of(state, n + 1, n, 0, 1, 3, 0), (Some(false), Some(false)), "{state}, {n} bytes");
        }
        // the one that connected: open, also with nothing sent (with bytes on their way nothing is known); its FIN on its way, or behind bytes that the other end has no room for
        assert_eq!((of(1, 5001, 5000, 0, 1, 2, 0).1, of(8, 1, 0, 0, 0, 1, 0).1, of(1, 101, 5100, 1, 2, 2, 0).1), (Some(true), Some(true), None));
        assert_eq!((of(4, 5001, 5000, 1, 1, 2, 0).1, of(4, 5001, 5000, 0, 1, 2, 700).1), (Some(true), Some(true)));
    }

    /// The other end says that it got some of it twice, as often as it likes, and that counts as arrived: on every kernel
    /// where the connection has no SACK, and with it before Linux 5.9. An outgoing connection stays one (6 segments
    /// were seen on Linux 6.18 without SACK, 17 on RHEL 8's 4.18 with it).
    #[test]
    fn the_other_end_cannot_make_it_incoming() {
        let of = |sack: bool, acked: u64, sent: u64, way: u32, segs: u32, done: u32, twice: u32| {
            let mut b = info([acked, sent, 0], &[(WAY, way), (SPACE, 1), (SEGMENTS, segs), (DELIVERED, done), (TWICE, twice)]);
            b[5] = if sack { 2 } else { 0 };
            [1, 8].map(|state| connected(state, 0, &b).unwrap())
        };
        let (out, perhaps) = ([(Some(true), Some(true)); 2], [(None, Some(true)); 2]);
        for arrived in 5..9 {
            assert_eq!(of(false, 801, 800, 0, 4, arrived, 0), perhaps, "{arrived}");
        }
        assert_eq!([of(true, 1601, 1600, 0, 8, 10, 1), of(true, 1601, 1600, 0, 8, 17, 8)], [perhaps; 2]);
        // this end closes in between: its FIN is on its way for as long as the line is
        for n in [1, 100, 900] {
            assert_eq!([of(true, n + 1, n, 1, 1, 2, 0), of(false, n + 1, n, 1, 1, 2, 0)], [out; 2], "{n}");
        }
        // what came in is still told from it where nothing can have arrived twice
        assert_eq!(of(true, 801, 800, 0, 4, 6, 0), [(Some(false), Some(false)); 2]);
        // one packet of an upload overtakes another: 100 bytes are acknowledged, and of three more segments one has arrived
        let of = |acked: u64| connected(1, 5000, &info([acked, 5100, 0], &[(WAY, 3), (SACKED, 1), (SPACE, 1), (SEGMENTS, 4), (DELIVERED, 3)])).unwrap().1;
        assert_eq!((of(101), of(100)), (Some(true), Some(false)));
    }

    /// What this machine itself refused to send (no route, a rule, a full queue) counts as sent, and again when
    /// it goes: the side that connected can look like the other one then.
    #[test]
    fn refused_here_proves_nothing() {
        // acked, sent, segments with data, again, delivered with the SYN's
        let of = |acked: u64, sent: u64, segs: u32, again: u32, done: u32| {
            let t = tcp_info(1, 0, &info([acked, sent, 0], &[(SEGMENTS, segs), (AGAIN, again), (DELIVERED, done)])).unwrap();
            (t.seems, t.odd)
        };
        assert_eq!((of(6, 5, 1, 0, 2), of(5, 5, 1, 0, 2)), ((Some(true), false), (Some(false), false)));
        // one byte of it, as measured; five; a connection that was restored (TCP_REPAIR) has nothing delivered
        assert_eq!((of(47, 47, 4, 0, 4), of(51, 55, 4, 0, 4), of(0, 0, 0, 0, 0)), ((None, true), (None, true), (None, true)));
        // where segments were lost their numbers say less
        assert_eq!(of(5000, 5000, 9, 2, 7), (Some(false), false));
    }

    #[test]
    fn a_dump_datagram() {
        let sock = |name: &str, seq: u32| {
            let mut m = message(SOCK_DIAG_BY_FAMILY, libc::NLM_F_DUMP_INTR | libc::NLM_F_MULTI, seq, &message_of(name));
            m.resize(m.len().next_multiple_of(4), 0);
            m
        };
        let end = |kind: i32, code: i32| message(kind as u16, 0, 7, &code.to_ne_bytes());
        let read = |b: &[u8]| {
            let mut got = Vec::new();
            let r = read_dump(b, 7, TCP, &mut |s| got.push((s.state, s.cookie)));
            (got, r.map(|r| r.map_err(|e| e.raw_os_error())))
        };
        let some = [sock("open", 7), sock("remains", 7), sock("accepted", 6), sock("listening", 7), sock("request", 7)].concat();
        // what is left of a closed connection is no connection, and another request's answer isn't ours
        let ours = vec![(1, 4102), (10, 4104), (3, 4113)];
        assert_eq!(read(&some), (ours.clone(), None));
        assert_eq!(read(&[some.clone(), end(libc::NLMSG_DONE, 0), sock("open", 7)].concat()), (ours.clone(), Some(Ok(()))));
        // a missing module is told in the last message, other refusals in an error; 0 is no error
        assert_eq!(read(&end(libc::NLMSG_DONE, -libc::ENOENT)), (vec![], Some(Err(Some(libc::ENOENT)))));
        assert_eq!(read(&end(libc::NLMSG_ERROR, -libc::EBUSY)), (vec![], Some(Err(Some(libc::EBUSY)))));
        assert_eq!(read(&[end(libc::NLMSG_ERROR, 0), some.clone()].concat()), (ours, None));
        assert_eq!(read(&message(libc::NLMSG_ERROR as u16, 0, 7, &[])), (vec![], Some(Err(None))));
    }

    #[test]
    fn close_messages() {
        let mut b = Vec::new();
        for (_, _, _, m) in recorded::all().into_iter().filter(|m| m.2) {
            b.extend(message(SOCK_DIAG_BY_FAMILY, 0, 0, &m));
            b.resize(b.len().next_multiple_of(4), 0);
        }
        // one that doesn't say its protocol (a dump's) is left out, also with another attribute that
        // looks like one
        let mut other = message_of("open")[..DIAG_MSG].to_vec();
        other.extend([5u16.to_ne_bytes(), 8u16.to_ne_bytes()].concat());
        other.extend([TCP, 0, 0, 0]);
        b.extend(message(SOCK_DIAG_BY_FAMILY, 0, 0, &other));
        let mut got = Vec::new();
        read_closes(&b, &mut |s| got.push((s.l4, s.cookie)));
        assert_eq!(got, [(TCP, 4102), (TCP, 4103), (TCP, 4105), (TCP, 4107), (TCP, 4108), (UDP, 4109), (TCP, 11), (TCP, 16), (TCP, 18), (TCP, 21), (UDP, 25)]);
    }

    #[test]
    fn a_missing_family_is_no_error() {
        let no = || Err(Error::from_raw_os_error(libc::ENOENT));
        assert_eq!(verdict(TCP, [Ok(()), Ok(())]), Ok(()));
        assert_eq!(verdict(TCP, [Ok(()), no()]), Ok(()));
        assert_eq!(verdict(UDP, [no(), Ok(())]), Ok(()));
        assert!(verdict(UDP, [no(), no()]).unwrap_err().contains("can't list its UDP sockets: its module udp_diag or inet_diag is missing"));
        assert!(verdict(TCP, [no(), Err(ErrorKind::TimedOut.into())]).unwrap_err().contains("couldn't be read"));
        // the real kernel says the same of a protocol it has no list for
        if let Ok(mut d) = Diag::own() {
            assert!(d.dump(254, &mut |_| {}).unwrap_err().contains("can't list"));
        }
    }

    #[test]
    fn kernels_that_report_closes() {
        for (release, want) in [("3.10.0-1160.el7.x86_64", false), ("4.1.52", false), ("4.0", false), ("2.6.32-754", false), ("4.2.0-16-generic\n", true), ("4.2-rc1", true), ("4.18.0-553.el8_10", true), ("6.18.44-fc-v5705", true), ("10.1", true), ("4", true), ("3", false), ("", true), ("linux", true), ("99999999999999999999.1", true)] {
            assert_eq!(reports_closes(release), want, "{release}");
        }
    }

    #[test]
    fn waits_are_rounded_up() {
        assert_eq!([Duration::ZERO, Duration::from_nanos(1), Duration::from_millis(250), Duration::MAX].map(millis), [0, 1, 250, i32::MAX]);
    }

    /// An answer that doesn't come, or doesn't end, is given up.
    #[test]
    fn a_dump_can_not_hang() {
        let Ok(fd) = netlink(libc::NETLINK_ROUTE) else { return };
        patience(&fd, Duration::from_millis(50)).unwrap();
        assert_eq!(answer(&fd, LIMIT, &mut |_| None).unwrap_err().kind(), ErrorKind::TimedOut);
        // every word is followed by another (the kernel refuses an empty request each time)
        let again = || send(&fd, &message(libc::RTM_GETNSID, 0, 1, &[0; 4]));
        again().unwrap();
        // a busy machine may need longer for two of them
        let mut words = 0;
        for limit in [100, 1000, 9000].map(Duration::from_millis) {
            let r = answer(&fd, limit, &mut |_| {
                words += 1;
                again().unwrap();
                None
            });
            assert_eq!(r.unwrap_err().kind(), ErrorKind::TimedOut);
            if words > 1 {
                return;
            }
        }
        panic!("the kernel said {words} words in 10 seconds");
    }

    /// SO_COOKIE, the kernel's own word for a socket's cookie.
    fn cookie_of(s: &impl AsRawFd) -> u64 {
        const SO_COOKIE: libc::c_int = 57;
        let (mut c, mut len) = (0u64, 8 as libc::socklen_t);
        // SAFETY: c and len are valid out-parameters of the sizes given.
        assert_eq!(unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, SO_COOKIE, (&mut c as *mut u64).cast(), &mut len) }, 0);
        c
    }

    fn dump(d: &mut Diag, l4: u8) -> std::collections::HashMap<u64, Sock> {
        let mut m = std::collections::HashMap::new();
        d.dump(l4, &mut |s| {
            m.insert(s.cookie, s);
        })
        .unwrap();
        m
    }

    /// What comes about these cookies within some seconds. None when the kernel dropped messages, as
    /// the other tests close sockets too.
    fn closed(c: &mut Closes, cookies: &[u64]) -> Option<Vec<(Sock, Option<i32>)>> {
        let mut got: Vec<(Sock, Option<i32>)> = Vec::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if c.next(Duration::from_millis(100), &mut |s, n| got.extend(cookies.contains(&s.cookie).then_some((s, n)))).unwrap() {
                return None;
            }
            if got.len() >= cookies.len() {
                break;
            }
        }
        got.sort_by_key(|(s, _)| cookies.iter().position(|c| *c == s.cookie));
        Some(got)
    }

    /// One connection on loopback from its start to its end: `listen` and `to` say over which family.
    fn one_connection(listen: &str, to: &str) -> Option<()> {
        let (mut d, mut c) = (Diag::own().unwrap(), Closes::open(false).unwrap());
        let l = TcpListener::bind(listen).ok()?;
        let to = SocketAddr::new(to.parse().unwrap(), l.local_addr().unwrap().port());
        let mut near = TcpStream::connect(to).unwrap();
        let (mut far, _) = l.accept().unwrap();
        near.write_all(&[1; 1234]).unwrap();
        far.read_exact(&mut [0; 1234]).unwrap();
        far.write_all(&[2; 43210]).unwrap();
        near.read_exact(&mut [0; 43210]).unwrap();
        let (kn, kf, kl) = (cookie_of(&near), cookie_of(&far), cookie_of(&l));
        let me = SocketAddr::new(to.ip(), near.local_addr().unwrap().port());

        let all = dump(&mut d, TCP);
        let (n, f) = (&all[&kn], &all[&kf]);
        assert_eq!((n.state, n.local, n.remote), (1, me, to));
        assert_eq!((f.state, f.local, f.remote), (1, to, me));
        let count = |s: &Sock| s.tcp.map(|t| (t.rx, t.tx)).unwrap();
        assert_eq!((count(n), count(f)), ((43210, 1234), (1234, 43210)));
        assert!(n.tcp.unwrap().rcv_space > 0 && n.tcp.unwrap().rtt_us > 0);
        // which side connected, since Linux 4.19; the answer to the last bytes can still be on its way
        let side = |s: &Sock, out| [None, Some(out)].contains(&s.tcp.unwrap().seems);
        assert!(side(n, true) && side(f, false), "{n:?} {f:?}");
        // SAFETY: getuid has no preconditions.
        assert_eq!(n.uid, Some(unsafe { libc::getuid() }));
        let link = std::fs::read_link(format!("/proc/self/fd/{}", near.as_raw_fd())).unwrap();
        assert_eq!(link.to_str(), Some(format!("socket:[{}]", n.inode.unwrap()).as_str()));
        assert_eq!((all[&kl].state, all[&kl].local, all[&kl].remote.port()), (10, l.local_addr().unwrap(), 0));
        // the same ones a look later
        let later = dump(&mut d, TCP);
        assert_eq!([kn, kf].map(|k| (later[&k].local, later[&k].inode)), [(me, n.inode), (to, f.inode)]);

        // the side that closes first leaves remains behind until the other end goes: not a connection
        drop(near);
        let first = closed(&mut c, &[kn])?;
        assert!(!dump(&mut d, TCP).values().any(|s| s.local == me), "a closed connection is back in the list");
        drop(far);
        let got = [first, closed(&mut c, &[kf])?].concat();
        assert!(!dump(&mut d, TCP).values().any(|s| s.local == me), "TIME-WAIT is in the list");
        // the end that closed last got the other's FIN, which counts as a byte
        let what: Vec<_> = got.iter().map(|(s, n)| (s.cookie, s.local, s.remote, count(s), s.uid, s.inode, *n)).collect();
        assert_eq!(what, [(kn, me, to, (43210, 1234), None, None, None), (kf, to, me, (1235, 43210), None, None, None)]);
        // and the end that was connected to can prove it now, unless something had to be sent twice
        assert!(side(&got[0].0, true) && side(&got[1].0, false), "{got:?}");
        Some(())
    }

    #[test]
    fn a_connection_on_loopback() {
        if let Err(e) = Diag::own().and_then(|mut d| d.dump(TCP, &mut |_| {})).and_then(|()| Closes::open(false).map(|_| ())) {
            return eprintln!("skipped: {e}");
        }
        let ok = |listen, to| (0..5).any(|_| one_connection(listen, to).is_some());
        assert!(ok("127.0.0.1:0", "127.0.0.1"), "messages were lost five times");
        // without IPv6 only the recorded messages stand for it
        if TcpListener::bind("[::1]:0").is_ok() {
            assert!(ok("[::1]:0", "::1"), "messages were lost five times");
            assert!(ok("[::]:0", "127.0.0.1"), "messages were lost five times");
        } else {
            eprintln!("no IPv6 here");
        }
    }

    #[test]
    fn a_udp_socket() {
        let (Ok(mut d), Ok(mut c)) = (Diag::own(), Closes::open(false)) else { return };
        if d.dump(UDP, &mut |_| {}).is_err() {
            return;
        }
        let there = UdpSocket::bind("127.0.0.1:0").unwrap();
        let got = (0..5).find_map(|_| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.connect(there.local_addr().unwrap()).unwrap();
            let (k, me) = (cookie_of(&s), s.local_addr().unwrap());
            let all = dump(&mut d, UDP);
            assert_eq!((all[&k].l4, all[&k].state, all[&k].local, all[&k].remote, all[&k].tcp), (UDP, 1, me, there.local_addr().unwrap(), None));
            let t = &all[&cookie_of(&there)];
            assert_eq!((t.state, t.local, t.remote.port()), (7, there.local_addr().unwrap(), 0));
            drop(s);
            closed(&mut c, &[k]).map(|g| (g, me))
        });
        let (got, me) = got.expect("messages were lost five times");
        assert_eq!(got.iter().map(|(s, n)| (s.l4, s.local, s.remote, *n)).collect::<Vec<_>>(), [(UDP, me, there.local_addr().unwrap(), None)]);
    }

    /// A TCP socket with a port and nothing else is no connection; Linux 6.8 and later would list it.
    #[test]
    fn a_bound_socket_is_not_listed() {
        // SAFETY: plain socket(2); the descriptor is owned at once.
        let s = unsafe { OwnedFd::from_raw_fd(libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)) };
        // SAFETY: sockaddr_in is plain data; zeroed (any address, a port of the kernel's choice) is a valid value.
        let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        a.sin_family = libc::AF_INET as libc::sa_family_t;
        // SAFETY: a is a valid sockaddr_in of the size given.
        assert_eq!(unsafe { libc::bind(s.as_raw_fd(), (&a as *const libc::sockaddr_in).cast(), std::mem::size_of_val(&a) as libc::socklen_t) }, 0);
        let Ok(mut d) = Diag::own() else { return };
        if d.dump(TCP, &mut |_| {}).is_ok() {
            assert!(!dump(&mut d, TCP).contains_key(&cookie_of(&s)));
        }
    }

    /// A datagram that doesn't fit is no list, and close messages get more room than usual.
    #[test]
    fn buffers() {
        let Ok(fd) = netlink(libc::NETLINK_ROUTE) else { return };
        send(&fd, &message(libc::RTM_GETNSID, 0, 1, &[0; 4])).unwrap();
        assert_eq!(receive(&fd, &mut [0; 20], 0).unwrap_err().kind(), ErrorKind::InvalidData);
        let Ok(c) = Closes::open(false) else { return };
        let Some(most) = std::fs::read_to_string("/proc/sys/net/core/rmem_max").ok().and_then(|s| s.trim().parse::<libc::c_int>().ok()) else { return };
        let (mut has, mut len) = (0 as libc::c_int, 4 as libc::socklen_t);
        // SAFETY: has and len are valid out-parameters of the sizes given.
        assert_eq!(unsafe { libc::getsockopt(c.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&mut has as *mut libc::c_int).cast(), &mut len) }, 0);
        // the kernel doubles what it is asked for
        assert!(has >= 2 * most.min(4 << 20), "{has}");
    }

    /// An answer nobody read keeps the kernel busy with the rest of it: the next request fails, the one
    /// after goes through a new socket.
    #[test]
    fn an_unread_dump_blocks_no_other() {
        if Diag::own().and_then(|mut d| d.dump(TCP, &mut |_| {})).is_err() {
            return;
        }
        // more than fit in the datagrams the failing request makes room for by reading
        let l: Vec<TcpListener> = (0..200).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
        let mut d = Diag::own().unwrap();
        send(&d.fd, &dump_request(libc::AF_INET as u8, TCP, 1_000_000)).unwrap();
        assert_eq!(d.ask(libc::AF_INET as u8, TCP, &mut |_| {}).unwrap_err().raw_os_error(), Some(libc::EBUSY));
        let mut all = std::collections::HashSet::new();
        d.ask(libc::AF_INET as u8, TCP, &mut |s| {
            all.insert(s.cookie);
        })
        .unwrap();
        assert!(l.iter().all(|l| all.contains(&cookie_of(l))));
    }

    /// Root would be sent the TCP MD5 passwords of each socket. A listener with hundreds of them, one for
    /// each neighbour of a route server, doesn't fit in an answer and would end the list, itself included.
    #[test]
    fn many_passwords_do_not_end_the_list() {
        const TCP_MD5SIG: libc::c_int = 14;
        const INET_DIAG_MD5SIG: u16 = 18;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        // the kernel's limit (net.core.optmem_max) lets fewer in before Linux 6.8
        for i in 0..400u16 {
            // struct tcp_md5sig: an address in 128 bytes, flags, prefix, length, interface and 80 bytes of key
            let mut key = [0u8; 216];
            key[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
            key[4..6].copy_from_slice(&[10, 9]);
            key[6..8].copy_from_slice(&i.to_be_bytes());
            key[130..132].copy_from_slice(&6u16.to_ne_bytes());
            key[136..142].copy_from_slice(b"secret");
            // SAFETY: key is readable for its length.
            if unsafe { libc::setsockopt(l.as_raw_fd(), libc::IPPROTO_TCP, TCP_MD5SIG, key.as_ptr().cast(), key.len() as libc::socklen_t) } != 0 {
                break;
            }
        }
        let Ok(mut d) = Diag::own() else { return };
        if d.dump(TCP, &mut |_| {}).is_err() {
            return;
        }
        assert!(dump(&mut d, TCP).contains_key(&cookie_of(&l)));
        let mut passwords = false;
        send(&d.fd, &dump_request(libc::AF_INET as u8, TCP, 1_000_000)).unwrap();
        let mut read = |b: &[u8]| {
            read_answer(b, 1_000_000, &mut |_, body| {
                passwords |= attributes(body.get(DIAG_MSG..).unwrap_or_default()).any(|a| a.0 == INET_DIAG_MD5SIG);
                false
            })
        };
        answer(&d.fd, LIMIT, &mut read).unwrap();
        assert!(!passwords, "the kernel sent passwords");
    }

    /// Dropped messages are reported, and the ones after them come again.
    #[test]
    fn a_full_queue_is_reported() {
        let Ok(mut c) = Closes::open(false) else { return };
        option(&c.fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 1).unwrap();
        if Diag::own().and_then(|mut d| d.dump(UDP, &mut |_| {})).is_err() {
            return;
        }
        for _ in 0..200 {
            drop(UdpSocket::bind("127.0.0.1:0").unwrap());
        }
        std::thread::sleep(Duration::from_millis(100));
        assert!(c.next(Duration::from_secs(5), &mut |_, _| {}).unwrap());
        option(&c.fd, libc::SOL_SOCKET, libc::SO_RCVBUF, ROOM).unwrap();
        let heard = (0..5).any(|_| {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            let k = cookie_of(&s);
            drop(s);
            closed(&mut c, &[k]).is_some_and(|g| g.len() == 1)
        });
        assert!(heard);
    }

    /// Root can write to any netlink socket; what doesn't come from the kernel isn't read.
    #[test]
    fn only_the_kernel_is_believed() {
        let (Ok(a), Ok(b)) = (netlink(libc::NETLINK_SOCK_DIAG), netlink(libc::NETLINK_SOCK_DIAG)) else { return };
        // SAFETY: sockaddr_nl is plain data; zeroed is a valid value.
        let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let m = message(SOCK_DIAG_BY_FAMILY, 0, 1, &message_of("open"));
        // SAFETY: to and len are valid out-parameters of the sizes given; m is readable for its length.
        let sent = unsafe {
            assert_eq!(libc::getsockname(a.as_raw_fd(), (&mut to as *mut libc::sockaddr_nl).cast(), &mut len), 0);
            libc::sendto(b.as_raw_fd(), m.as_ptr().cast(), m.len(), 0, (&to as *const libc::sockaddr_nl).cast(), len)
        };
        if sent < 0 {
            return eprintln!("skipped: {}", Error::last_os_error());
        }
        assert_eq!(receive(&a, &mut [0; 1024], libc::MSG_DONTWAIT).unwrap(), None);
    }

    /// Another network namespace, made here (root only): its sockets are listed, its number is found
    /// and comes with its close messages, and no thread of ours stays in it.
    #[test]
    fn another_namespace() {
        use std::sync::mpsc::channel;
        let new_ns = || {
            // SAFETY: unshare(2) moves the calling thread alone, which ends with the test.
            unsafe { libc::unshare(libc::CLONE_NEWNET) == 0 }
        };
        // SAFETY: gettid has no preconditions.
        let tid = || unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        let here = || std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        // "ours" is a new namespace too, so that nothing of this machine's is touched
        let test = move || {
            if !new_ns() {
                return eprintln!("skipped: {}", Error::last_os_error());
            }
            let ours = here();
            let (say, hear) = channel();
            let (go, wait) = channel::<()>();
            let there = std::thread::spawn(move || {
                assert!(new_ns());
                let l = TcpListener::bind("0.0.0.0:0").unwrap();
                say.send((tid(), cookie_of(&l), here())).unwrap();
                let _ = wait.recv();
                drop(l);
                let l = TcpListener::bind("0.0.0.0:0").unwrap();
                say.send((0, cookie_of(&l), here())).unwrap();
                let _ = wait.recv();
            });
            let (pid, k, theirs) = hear.recv().unwrap();
            assert_ne!(ours, theirs);
            let mut d = Diag::enter(&Way::Process(pid)).unwrap();
            assert_eq!(here(), ours);
            assert_eq!(dump(&mut d, TCP).keys().collect::<Vec<_>>(), [&k]);
            assert!(dump(&mut Diag::own().unwrap(), TCP).is_empty());
            // the way back in after an answer that was given up needs no process in there
            send(&d.fd, &dump_request(libc::AF_INET as u8, TCP, 1_000_000)).unwrap();
            assert!(d.dump(TCP, &mut |_| {}).is_err());
            assert_eq!(dump(&mut d, TCP).keys().collect::<Vec<_>>(), [&k]);
            assert_eq!(here(), ours);

            // it gets a number when somebody asks for one
            assert_eq!(nsid_of(&Way::Process(pid)), None);
            let name = |pid: u32| {
                let mut b = vec![0u8; 4];
                for (kind, v) in [(NETNSA_NSID, u32::MAX), (NETNSA_PID, pid)] {
                    b.extend([8u16.to_ne_bytes(), kind.to_ne_bytes()].concat());
                    b.extend(v.to_ne_bytes());
                }
                let fd = netlink(libc::NETLINK_ROUTE).unwrap();
                send(&fd, &message(libc::RTM_NEWNSID, 0, 1, &b)).unwrap();
            };
            name(pid);
            let id = nsid_of(&Way::Process(pid)).unwrap();
            // our own has one too, but "elsewhere" is what the caller wants to know
            name(tid());
            assert!(nsid_of(&Way::Process(tid())).is_some_and(|n| n != id));
            let mut c = Closes::open(true).unwrap();
            let l = TcpListener::bind("0.0.0.0:0").unwrap();
            let mine = cookie_of(&l);
            drop(l);
            go.send(()).unwrap();
            let got = closed(&mut c, &[mine, k]).unwrap();
            assert_eq!(got.iter().map(|(s, n)| (s.cookie, *n)).collect::<Vec<_>>(), [(mine, None), (k, Some(id))]);
            // a number that is this namespace's own, as older kernels send it, is none
            let (_, k, _) = hear.recv().unwrap();
            c.own = Some(id);
            drop(go);
            assert_eq!(closed(&mut c, &[k]).unwrap().iter().map(|(s, n)| (s.cookie, *n)).collect::<Vec<_>>(), [(k, None)]);
            there.join().unwrap();
        };
        std::thread::spawn(test).join().unwrap();
        // a process that isn't there
        assert!(Diag::enter(&Way::Process(u32::MAX)).is_err_and(|e| e.contains("can't be entered")));
    }
}
