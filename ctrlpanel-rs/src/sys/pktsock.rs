// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The packet socket: every packet as it passes an interface of this machine, for Network › Capture
//! and for the list of connections while it looks closer. It only listens.
//!
//! It is an AF_PACKET socket in cooked mode (packet(7): SOCK_DGRAM, "the link-level header removed",
//! the protocol, interface, link type, direction and source address in sockaddr_ll), so every kind of
//! link (Ethernet, loopback, tun, WireGuard) arrives the same way, starting at the network layer.
//!
//! | Step | Needs | System calls |
//! |---|---|---|
//! | [`open`]: socket, filter, buffer, promiscuous mode, then bind | CAP_NET_RAW, CAP_NET_ADMIN for the larger buffer | socket, setsockopt, bind; netlink for the interface |
//! | [`Live`]: reading, counting | nothing: the descriptor is enough | recvmsg, getsockopt, poll (and clock_gettime where the kernel has it no other way) |
//!
//! So root opens it, and a process without any rights reads it (af_packet.c asks for a capability in
//! packet_create() alone). Such a process could still send with it: only a seccomp filter prevents that.
//!
//! **A filter in the kernel** goes with every socket ([`filter`]). It is attached while the socket is
//! still bound to no protocol, so no packet comes in before. On loopback it leaves out the copy going
//! out, since the same packet is seen coming in (libpcap leaves it out too, but after reading it). For
//! the list of connections it also leaves out large TCP packets: the kernel counts TCP itself, and while
//! a few hundred of them fill the buffer everything else is lost.
//!
//! Layouts and numbers: include/uapi/linux/if_packet.h, filter.h, bpf_common.h, if_link.h, rtnetlink.h;
//! behaviour: net/packet/af_packet.c and net/core/dev.c, in Linux 4.18 (RHEL 8.10), 5.15, 6.1, 6.8, 6.12
//! and 6.18.

use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::sys::ctrack::{attributes, message, messages, n16, n32, netlink, plain, receive, send};
use crate::sys::decode::Packet;

/// The most of a packet kept (libpcap's own largest snapshot length).
pub const SNAP_MAX: usize = 262_144;
/// The longest TCP packet the list of connections gets, from the network layer on. Longer ones are many
/// put together by the network card or the kernel: a bulk transfer.
pub const LIGHT_MAX: u32 = 4096;
/// The room asked for packets nobody has read yet. The kernel doubles it, and counts at least 830 octets
/// for each: 20,000 small ones fit, 540 of 60,000 octets (6.18).
const ROOM: libc::c_int = 8 << 20;
/// How long a read waits for the next packet.
const PATIENCE: Duration = Duration::from_millis(200);

/// linux/if_packet.h (libc carries them too, in a module that moved between versions).
const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
const PACKET_STATISTICS: libc::c_int = 6;
const PACKET_AUXDATA: libc::c_int = 8;
const PACKET_MR_PROMISC: libc::c_ushort = 1;
const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
/// sll_pkttype of a packet on its way out.
const OUTGOING: u8 = 4;
/// linux/if_arp.h.
const ARPHRD_LOOPBACK: u16 = 772;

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

/// struct tpacket_auxdata.
#[repr(C)]
#[derive(Clone, Copy)]
struct Aux {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
}

// ---------------------------------------------------------------- the filter

/// One instruction of a classic BPF program (struct sock_filter): code, jump if true, if false, value.
/// `rootscan::PacketFilter` has them the same way.
pub type Insn = (u16, u8, u8, u32);

/// linux/bpf_common.h and filter.h, as the instructions below use them.
mod op {
    /// Load from the packet, two octets at k; four, two or one at X + k; its length; a value; M[0].
    pub const LDH: u16 = 0x28;
    pub const LD_X: u16 = 0x40;
    pub const LDH_X: u16 = 0x48;
    pub const LDB_X: u16 = 0x50;
    pub const LD_LEN: u16 = 0x80;
    pub const LD_IMM: u16 = 0x00;
    pub const LD_MEM: u16 = 0x60;
    pub const LDX_IMM: u16 = 0x01;
    pub const ST: u16 = 0x02;
    pub const ADD: u16 = 0x04;
    pub const ADD_X: u16 = 0x0c;
    pub const AND: u16 = 0x54;
    pub const LSH: u16 = 0x64;
    pub const RSH: u16 = 0x74;
    pub const TAX: u16 = 0x07;
    /// Jump: always, by k; equal; greater; any of these bits.
    pub const JA: u16 = 0x05;
    pub const JEQ: u16 = 0x15;
    pub const JGT: u16 = 0x25;
    pub const JSET: u16 = 0x45;
    pub const RET: u16 = 0x06;
    /// What the kernel knows besides the octets (SKF_AD_OFF and SKF_AD_PROTOCOL, _PKTTYPE, _HATYPE).
    pub const AT_PROTO: u32 = -0x1000i32 as u32;
    pub const AT_PKTTYPE: u32 = AT_PROTO + 4;
    pub const AT_HATYPE: u32 = AT_PROTO + 28;
}

/// For Capture: all but the outgoing copy on loopback. The jumps name the line they go to, as in the
/// output of `tcpdump -d`; [`filter`] makes them relative.
const EVERYTHING: [Insn; 6] = [
    (op::LDH, 0, 0, op::AT_HATYPE),               //  0
    (op::JEQ, 2, 4, ARPHRD_LOOPBACK as u32),      //  1
    (op::LDH, 0, 0, op::AT_PKTTYPE),              //  2
    (op::JEQ, 5, 4, OUTGOING as u32),             //  3
    (op::RET, 0, 0, u32::MAX),                    //  4 all of it
    (op::RET, 0, 0, 0),                           //  5 nothing
];

const PASS: u8 = 67;
const DROP: u8 = 68;
/// For the list of connections: also without the large packets it has no use for.
///
/// The octets begin at the network layer. With a VLAN tag that the network card or the kernel took off,
/// that is the IP header. One still there (the inner of two) comes first, though a packet on its way out
/// with a tag among its octets begins at the IP header all the same: line 12 looks which it is.
///
/// Whatever isn't certain passes. A load beyond the end of a packet would end the program with "nothing",
/// but the first test leaves only packets of more than 4,096 octets, and no offset here gets that far:
/// at most 4 + 40 + 2,048 + 60 + 4.
const LIGHT: [Insn; 69] = [
    (op::LDH, 0, 0, op::AT_HATYPE),               //  0 the outgoing copy on loopback
    (op::JEQ, 2, 4, ARPHRD_LOOPBACK as u32),      //  1
    (op::LDH, 0, 0, op::AT_PKTTYPE),              //  2
    (op::JEQ, DROP, 4, OUTGOING as u32),          //  3
    (op::LD_LEN, 0, 0, 0),                        //  4
    (op::JGT, 6, PASS, LIGHT_MAX),                //  5
    (op::LDX_IMM, 0, 0, 0),                       //  6 X: where the IP header begins
    (op::LDH, 0, 0, op::AT_PROTO),                //  7
    (op::JEQ, 16, 9, 0x0800),                     //  8
    (op::JEQ, 16, 10, 0x86dd),                    //  9
    (op::JEQ, 12, 11, 0x8100),                    // 10
    (op::JEQ, 12, PASS, 0x88a8),                  // 11
    (op::LDH, 0, 0, 2),                           // 12 a tag's second half: the protocol after it
    (op::JEQ, 15, 14, 0x0800),                    // 13
    (op::JEQ, 15, 16, 0x86dd),                    // 14
    (op::LDX_IMM, 0, 0, 4),                       // 15
    (op::LDB_X, 0, 0, 0),                         // 16
    (op::AND, 0, 0, 0xf0),                        // 17
    (op::JEQ, 19, 28, 0x40),                      // 18
    (op::LDH_X, 0, 0, 6),                         // 19 IPv4: a later piece of a packet has no TCP header
    (op::JSET, PASS, 21, 0x1fff),                 // 20
    (op::LDB_X, 0, 0, 9),                         // 21
    (op::ST, 0, 0, 0),                            // 22 M[0]: the protocol inside
    (op::LDB_X, 0, 0, 0),                         // 23
    (op::AND, 0, 0, 0x0f),                        // 24
    (op::LSH, 0, 0, 2),                           // 25
    (op::ADD_X, 0, 0, 0),                         // 26
    (op::JA, 0, 0, 41),                           // 27
    (op::JEQ, 29, PASS, 0x60),                    // 28 IPv6
    (op::LDB_X, 0, 0, 6),                         // 29
    (op::ST, 0, 0, 0),                            // 30
    (op::JEQ, 32, 38, 0),                         // 31 hop-by-hop options: in packets of over 64 KiB (ip6_xmit())
    (op::LDB_X, 0, 0, 40),                        // 32
    (op::ST, 0, 0, 0),                            // 33
    (op::LDB_X, 0, 0, 41),                        // 34
    (op::ADD, 0, 0, 1),                           // 35
    (op::LSH, 0, 0, 3),                           // 36
    (op::JA, 0, 0, 39),                           // 37
    (op::LD_IMM, 0, 0, 0),                        // 38
    (op::ADD, 0, 0, 40),                          // 39
    (op::ADD_X, 0, 0, 0),                         // 40
    (op::TAX, 0, 0, 0),                           // 41 X: where TCP begins
    (op::LD_MEM, 0, 0, 0),                        // 42
    (op::JEQ, 48, 44, 6),                         // 43
    (op::JEQ, DROP, 45, 4),                       // 44 tunnels (IPv4, IPv6, GRE and ESP inside IP): no
    (op::JEQ, DROP, 46, 41),                      // 45 connection the list has, and full of TCP packets
    (op::JEQ, DROP, 47, 47),                      // 46
    (op::JEQ, DROP, PASS, 50),                    // 47
    (op::LDB_X, 0, 0, 13),                        // 48 TCP
    (op::JSET, PASS, 50, 0x07),                   // 49 FIN, SYN, RST
    (op::LDB_X, 0, 0, 12),                        // 50
    (op::AND, 0, 0, 0xf0),                        // 51
    (op::RSH, 0, 0, 2),                           // 52
    (op::ADD_X, 0, 0, 0),                         // 53
    (op::TAX, 0, 0, 0),                           // 54 X: where its payload begins
    (op::LD_X, 0, 0, 0),                          // 55 what names a site can be large: a request with its
    (op::JEQ, PASS, 57, 0x4745_5420),             // 56 cookies or its body in one packet ("GET ",
    (op::JEQ, PASS, 58, 0x504f_5354),             // 57 "POST",
    (op::JEQ, PASS, 59, 0x5055_5420),             // 58 "PUT ",
    (op::JEQ, PASS, 60, 0x5041_5443),             // 59 "PATC", "DELE", "HEAD", "OPTI", "PROP" of WebDAV, and
    (op::JEQ, PASS, 61, 0x4445_4c45),             // 60 "CONN", where a proxy's client can have a ticket of
    (op::JEQ, PASS, 62, 0x4845_4144),             // 61 many KB)
    (op::JEQ, PASS, 63, 0x4f50_5449),             // 62
    (op::JEQ, PASS, 64, 0x5052_4f50),             // 63
    (op::JEQ, PASS, 65, 0x434f_4e4e),             // 64
    (op::AND, 0, 0, 0xffff_fc00),                 // 65 and a record that begins a TLS connection
    (op::JEQ, PASS, DROP, 0x1603_0000),           // 66 (16, 03, 00 to 03)
    (op::RET, 0, 0, u32::MAX),                    // 67 PASS
    (op::RET, 0, 0, 0),                           // 68 DROP
];

/// The program that goes with the socket: with `light`, the one for the list of connections.
pub fn filter(light: bool) -> Vec<Insn> {
    let lines: &[Insn] = if light { &LIGHT } else { &EVERYTHING };
    let relative = |(at, (code, jt, jf, k)): (usize, &Insn)| match *code {
        op::JA => (*code, 0, 0, k - at as u32 - 1),
        op::JEQ | op::JGT | op::JSET => (*code, jt - at as u8 - 1, jf - at as u8 - 1, *k),
        _ => (*code, *jt, *jf, *k),
    };
    lines.iter().enumerate().map(relative).collect()
}

/// Whether a filter found on a packet socket of the process `holder` is one of ours: instruction by
/// instruction, and in a process that runs this program's own file (device and inode). The instructions
/// alone prove nothing: [`EVERYTHING`] leaves out next to nothing, so a sniffer can take it to look like us.
pub fn is_ours(insns: &[Insn], holder: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let file = |pid: &str| std::fs::metadata(format!("/proc/{pid}/exe")).ok().map(|m| (m.dev(), m.ino()));
    [false, true].iter().any(|l| insns == filter(*l)) && file("self").is_some_and(|f| file(&holder.to_string()) == Some(f))
}

// ---------------------------------------------------------------- opening it, as root

/// What to listen to.
#[derive(Clone, Copy, Debug, Default)]
pub struct Listen<'a> {
    /// One interface, or all of them (None).
    pub iface: Option<&'a str>,
    /// Also what passes the interface and isn't meant for this machine (needs `iface`).
    pub promisc: bool,
    /// For the list of connections: without what it has no use for (see [`filter`]).
    pub light: bool,
}

fn os_err(what: &str) -> String {
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EPERM) {
        format!("{what}: capturing packets needs root (CAP_NET_RAW)")
    } else {
        format!("{what}: {}", plain(&e))
    }
}

/// Set an option of a socket to any plain value.
fn set<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: &T) -> bool {
    // SAFETY: value points at as many readable bytes as T has for the duration of the call.
    unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (value as *const T).cast(), std::mem::size_of::<T>() as libc::socklen_t) == 0 }
}

/// The socket, listening from now on. Whoever holds the descriptor can read it ([`Live::new`]), in this
/// process or another one, with or without rights. Promiscuous mode ends when the last copy is closed.
pub fn open(l: &Listen) -> Result<OwnedFd, String> {
    let ifindex = match l.iface {
        Some(n) => links()?.iter().find(|i| i.name == n).map(|i| i.index).ok_or_else(|| format!("no interface {n}"))?,
        None => 0,
    };
    if l.promisc && ifindex == 0 {
        return Err("promiscuous mode needs one interface".into());
    }
    // protocol 0: it receives nothing before it is bound to one (packet_create())
    // SAFETY: plain socket(2); the descriptor is owned at once.
    let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(os_err("packet socket"));
    }
    // SAFETY: raw is a new descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut code: Vec<libc::sock_filter> = filter(l.light).into_iter().map(|(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
    // the kernel copies the program during the call
    let program = libc::sock_fprog { len: code.len() as libc::c_ushort, filter: code.as_mut_ptr() };
    if !set(&fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &program) {
        return Err(os_err("the filter of the packet socket"));
    }
    // root may exceed net.core.rmem_max
    if !set(&fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &ROOM) {
        set(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &ROOM);
    }
    let on: libc::c_int = 1;
    // without it the VLAN isn't known, nothing worse
    set(&fd, libc::SOL_PACKET, PACKET_AUXDATA, &on);
    // the time a packet came, not the time it was read (that is what the very first ones have, before the
    // kernel has begun). The list needs it too: on a busy machine it is read seconds later, and a socket
    // that closed before a packet's time is taken for another one's
    set(&fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &on);
    set(&fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &libc::timeval { tv_sec: 0, tv_usec: PATIENCE.as_micros() as libc::suseconds_t });
    if l.promisc {
        let m = PacketMreq { mr_ifindex: ifindex, mr_type: PACKET_MR_PROMISC, mr_alen: 0, mr_address: [0; 8] };
        if !set(&fd, libc::SOL_PACKET, PACKET_ADD_MEMBERSHIP, &m) {
            return Err(os_err("promiscuous mode"));
        }
    }
    // SAFETY: sockaddr_ll is plain data; zeroed is a valid value.
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    sll.sll_ifindex = ifindex;
    // SAFETY: sll is a valid sockaddr_ll of the size given.
    if unsafe { libc::bind(raw, (&sll as *const libc::sockaddr_ll).cast(), std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t) } != 0 {
        return Err(os_err("bind"));
    }
    Ok(fd)
}

// ---------------------------------------------------------------- reading it, without rights

/// Reads the packets of a socket that [`open`] made. It needs no rights, no file and no other
/// descriptor. For poll(2) it lends its own ([`AsFd`]).
pub struct Live {
    fd: OwnedFd,
    buf: Vec<u8>,
    /// Packets lost because nobody read in time, as of the last [`Live::update_stats`].
    pub drops: u64,
    /// Packets the filter let through, the lost ones among them.
    pub kernel_packets: u64,
}

impl AsFd for Live {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Live {
    /// Keep `snap` octets of each packet.
    pub fn new(fd: OwnedFd, snap: usize) -> Live {
        Live { fd, buf: vec![0; snap.clamp(64, SNAP_MAX)], drops: 0, kernel_packets: 0 }
    }

    /// The next packet; None when none came for 200 ms.
    #[cfg(test)]
    pub fn next_packet(&mut self) -> Result<Option<Packet>, String> {
        let mut p = Packet::default();
        Ok(self.read(&mut p, true)?.then_some(p))
    }

    /// The same into a packet that is there already, whose memory is used again: false when there was
    /// none, after 200 ms with `wait`, else at once. Where one interface is listened to and it goes down,
    /// that is an error, once; when it is up again its packets come as before.
    pub fn read(&mut self, p: &mut Packet, wait: bool) -> Result<bool, String> {
        // SAFETY: sockaddr_ll and msghdr are plain data; zeroed is a valid value of each.
        let (mut sll, mut m): (libc::sockaddr_ll, libc::msghdr) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        let mut iov = libc::iovec { iov_base: self.buf.as_mut_ptr().cast(), iov_len: self.buf.len() };
        // u64 for the alignment control messages need: room for the time and Aux
        let mut control = [0u64; 16];
        m.msg_name = (&mut sll as *mut libc::sockaddr_ll).cast();
        m.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = std::mem::size_of_val(&control) as _;
        // MSG_TRUNC: the length the packet had, also where the buffer is shorter
        let flags = libc::MSG_TRUNC | if wait { 0 } else { libc::MSG_DONTWAIT };
        // SAFETY: every pointer in m is to memory of the length given beside it that outlives the call.
        let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut m, flags) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted => Ok(false),
                _ if e.raw_os_error() == Some(libc::ENETDOWN) => Err("capture: the interface went down".into()),
                _ => Err(format!("capture: {}", plain(&e))),
            };
        }
        let (mut time, mut tci) = (None, None);
        // SAFETY: recvmsg filled in m, and control still holds the control messages it points to.
        let mut c = unsafe { libc::CMSG_FIRSTHDR(&m) };
        while !c.is_null() {
            // SAFETY: c is not null, so it is a whole, aligned header inside control.
            let h = unsafe { &*c };
            if h.cmsg_level == libc::SOL_PACKET && h.cmsg_type == PACKET_AUXDATA {
                // SAFETY: control_data checks that the message has as many bytes as Aux, which is plain data.
                let aux = unsafe { control_data::<Aux>(c) };
                tci = aux.filter(|a| a.tp_status & TP_STATUS_VLAN_VALID != 0).map(|a| a.tp_vlan_tci);
            } else if h.cmsg_level == libc::SOL_SOCKET && h.cmsg_type == libc::SO_TIMESTAMPNS {
                // SAFETY: the same for timespec.
                time = unsafe { control_data::<libc::timespec>(c) };
            }
            // SAFETY: m and c are as above; null at the end.
            c = unsafe { libc::CMSG_NXTHDR(&m, c) };
        }
        let time = time.unwrap_or_else(|| {
            let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: ts is a valid out-parameter.
            unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
            ts
        });
        p.sec = time.tv_sec;
        p.nsec = time.tv_nsec as u32;
        p.ifindex = sll.sll_ifindex;
        p.hatype = sll.sll_hatype;
        p.pkttype = sll.sll_pkttype;
        p.len = n as u32;
        p.data.clear();
        p.data.extend_from_slice(self.buf.get(..n as usize).unwrap_or(&self.buf));
        p.addr.clear();
        p.addr.extend_from_slice(sll.sll_addr.get(..usize::from(sll.sll_halen)).unwrap_or(&sll.sll_addr));
        p.proto = first_protocol(u16::from_be(sll.sll_protocol), &p.data, p.len);
        p.vlan = tci.or_else(|| if is_tag(p.proto) { be16(&p.data, 0) } else { None }).map(|t| t & 0x0fff);
        Ok(true)
    }

    /// Add the kernel's counts since the last call (reading them resets them).
    pub fn update_stats(&mut self) {
        let mut st = TpacketStats::default();
        let mut len = std::mem::size_of::<TpacketStats>() as libc::socklen_t;
        // SAFETY: st and len are valid out-parameters of the sizes given.
        if unsafe { libc::getsockopt(self.fd.as_raw_fd(), libc::SOL_PACKET, PACKET_STATISTICS, (&mut st as *mut TpacketStats).cast(), &mut len) } == 0 {
            self.drops += u64::from(st.tp_drops);
            self.kernel_packets += u64::from(st.tp_packets);
        }
    }
}

/// What a control message holds, where it is long enough.
///
/// # Safety
/// `c` points to a whole control message, and any bytes are a valid T.
unsafe fn control_data<T: Copy>(c: *const libc::cmsghdr) -> Option<T> {
    // SAFETY: CMSG_LEN only calculates; the header is readable, and so is its data for the length it gives.
    unsafe { ((*c).cmsg_len >= libc::CMSG_LEN(std::mem::size_of::<T>() as u32) as usize).then(|| libc::CMSG_DATA(c).cast::<T>().read_unaligned()) }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..)?.first_chunk().map(|x| u16::from_be_bytes(*x))
}

/// 802.1Q, 802.1ad and its forerunner.
fn is_tag(proto: u16) -> bool {
    matches!(proto, 0x8100 | 0x88a8 | 0x9100)
}

/// The protocol the octets really begin with. The kernel's word for it is wrong in two cases, both with a
/// tag that it didn't take off:
/// - on the way out, before "af_packet: Handle outgoing VLAN packets without hardware offloading" (Linux
///   6.11, July 2024), it says 802.1Q while the octets begin after the tag, at the IP header;
/// - on the way in, since then, it says IP while the octets begin with the inner of two tags
///   (vlan_get_protocol_dgram() looks past it; tried on 6.18).
fn first_protocol(said: u16, data: &[u8], len: u32) -> u16 {
    // IPv4, IPv6 or ARP from `at` on, and whether its own length is that of the packet
    let known = |at: usize| {
        let (b, room) = (data.get(at..)?, (len as usize).saturating_sub(at));
        let (proto, own) = match b.first()? {
            0x45..=0x4f => (0x0800, usize::from(be16(b, 2)?)),
            0x60..=0x6f => (0x86dd, usize::from(be16(b, 4)?) + 40),
            _ if b.starts_with(&[0, 1, 8, 0, 6, 4]) => (0x0806, 28),
            _ => return None,
        };
        (own <= room).then_some((proto, own == room))
    };
    // after one tag, or after two
    let tagged = [4, 8].into_iter().any(|at| known(at).is_some_and(|k| be16(data, at - 2) == Some(k.0) && (is_tag(said) || k.0 == said)) && (at == 4 || be16(data, 2).is_some_and(is_tag)));
    match known(0) {
        // once in a long time the octets can be read both ways: then the length decides
        Some((p, exact)) if exact || !tagged => if is_tag(said) { p } else { said },
        _ if tagged && !is_tag(said) => 0x8100,
        _ => said,
    }
}

// ---------------------------------------------------------------- the interfaces

/// An interface of this machine.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Link {
    pub index: i32,
    /// As the administrator, or root in a container, wrote it: clean it before it is shown.
    pub name: String,
    /// The link type (ARPHRD_*).
    pub hatype: u16,
    pub up: bool,
    /// The kernel's word for what it is: "veth", "vlan", "bond", "team", "bridge", "macvlan", "wireguard"...
    /// Empty for a network card and for loopback.
    pub kind: String,
    /// What it is a part of, in the same words: "bond" or "team" for one of its ports, "bridge" for one of
    /// a bridge's; and the index of that one.
    pub port_of: String,
    pub master: Option<i32>,
    /// The interface it stands on: the network card under a VLAN. None also where that is in another
    /// network namespace, as the other end of a container's veth.
    pub lower: Option<i32>,
    /// Then the number that namespace has here, and the number the interface has there.
    pub elsewhere: Option<(i32, i32)>,
    /// A VLAN's own number.
    pub vlan: Option<u16>,
    /// Its link address, where that is one of Ethernet's.
    pub address: Option<[u8; 6]>,
}

impl Link {
    pub fn loopback(&self) -> bool {
        self.hatype == ARPHRD_LOOPBACK
    }

    /// One whose other end is another interface (drivers/net/veth.c, drivers/net/netkit.c).
    pub fn cable(&self) -> bool {
        matches!(self.kind.as_str(), "veth" | "netkit")
    }

    /// A port of a bond or a team. Every packet on it is seen once more on the bond, which has them all
    /// whichever port they came by: whoever adds up leaves the ports out. (On a bridge it isn't so: what
    /// the bridge passes from port to port is seen on its ports alone.)
    pub fn repeated(&self) -> bool {
        matches!(self.port_of.as_str(), "bond" | "team")
    }
}

/// The interfaces of this network namespace, asked for over rtnetlink(7): needs no rights, and loads no
/// module.
pub fn links() -> Result<Vec<Link>, String> {
    let fd = netlink(libc::NETLINK_ROUTE, Duration::from_secs(3)).map_err(bad_links)?;
    links_of(&fd)
}

fn bad_links(e: std::io::Error) -> String {
    format!("the kernel's list of interfaces couldn't be read: {}", plain(&e))
}

fn links_of(fd: &OwnedFd) -> Result<Vec<Link>, String> {
    let bad = bad_links;
    // struct ifinfomsg, empty
    send(fd, &message(libc::RTM_GETLINK, libc::NLM_F_DUMP, 1, &[0; 16])).map_err(bad)?;
    let (mut out, mut buf, start) = (Vec::new(), vec![0u8; 256 << 10], Instant::now());
    while start.elapsed() < Duration::from_secs(10) {
        let n = match receive(fd, &mut buf) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(bad(e)),
        };
        for (kind, _, body) in messages(buf.get(..n).unwrap_or_default()) {
            match libc::c_int::from(kind) {
                libc::NLMSG_DONE => return Ok(out),
                libc::NLMSG_ERROR => return Err(bad(std::io::Error::from_raw_os_error(n32(body, 0).map_or(libc::EBADMSG, |c| (c as i32).wrapping_neg())))),
                _ if kind == libc::RTM_NEWLINK => out.extend(link(body)),
                _ => {}
            }
        }
    }
    Err(bad(std::io::ErrorKind::TimedOut.into()))
}

/// A VLAN's number among its own attributes (linux/if_link.h).
const IFLA_VLAN_ID: u16 = 1;

/// One interface: struct ifinfomsg, then the attributes (linux/if_link.h).
fn link(body: &[u8]) -> Option<Link> {
    let text = |v: &[u8]| String::from_utf8_lossy(v.split(|c| *c == 0).next().unwrap_or_default()).into_owned();
    let number = |v: &[u8]| n32(v, 0).map(|i| i as i32).filter(|i| *i > 0);
    let mut l = Link { hatype: n16(body, 2)?, index: n32(body, 4)? as i32, up: n32(body, 8)? & libc::IFF_UP as u32 != 0, ..Default::default() };
    let (mut elsewhere, mut lower, mut id) = (None, None, None);
    for (kind, v) in attributes(body.get(16..)?) {
        match kind {
            libc::IFLA_IFNAME => l.name = text(v),
            libc::IFLA_ADDRESS => l.address = v.try_into().ok(),
            libc::IFLA_LINK => lower = number(v),
            libc::IFLA_MASTER => l.master = number(v),
            // the number in IFLA_LINK is one of another namespace
            libc::IFLA_LINK_NETNSID => elsewhere = Some(n32(v, 0).map_or(-1, |i| i as i32)),
            libc::IFLA_LINKINFO => {
                for (kind, v) in attributes(v) {
                    match kind {
                        libc::IFLA_INFO_KIND => l.kind = text(v),
                        // what the numbers in there mean depends on the kind
                        libc::IFLA_INFO_DATA => id = attributes(v).find(|a| a.0 == IFLA_VLAN_ID).and_then(|a| n16(a.1, 0)),
                        libc::IFLA_INFO_SLAVE_KIND => l.port_of = text(v),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    // (where both have the same number, Linux 4.18 leaves it out: nla_put_iflink() in net/core/rtnetlink.c)
    l.elsewhere = elsewhere.map(|ns| (ns, lower.unwrap_or(l.index)));
    l.lower = lower.filter(|i| elsewhere.is_none() && *i != l.index);
    l.vlan = id.filter(|_| l.kind == "vlan");
    Some(l)
}

// ---------------------------------------------------------------- where a container is tied to

/// What the interfaces of another network namespace are tied to, as the kernel has it there: nobody in it can change that,
/// whatever they call them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ties {
    /// Interfaces of this one that it has a part of, or the other end of.
    pub here: Vec<Tie>,
    /// Which of the others that were asked about it is joined to.
    pub others: Vec<usize>,
}

/// One of them: whether what the container has is the other end of it (veth), or a part of it (macvlan, ipvlan), and the link address that
/// has in there.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tie {
    pub ifindex: i32,
    pub cable: bool,
    pub address: Option<[u8; 6]>,
}

/// linux/net_namespace.h.
const NETNSA_NSID: u16 = 1;
const NETNSA_PID: u16 = 2;
const NETNSA_FD: u16 = 3;

/// The ties of the network namespace `ns` (its inode) that `pid` is in; `others`: processes in others that it may be joined to. It is
/// entered for that, which takes root, and which audit rules record: once is enough as long as its addresses are the same.
pub fn ties(pid: u32, ns: u64, others: &[u32]) -> Result<Ties, String> {
    let others = others.to_vec();
    let go = move || -> Result<Ties, String> {
        let open = |p: &str| std::fs::File::open(p).map_err(|e| plain(&e));
        let (here, there) = (open("/proc/thread-self/ns/net")?, open(&format!("/proc/{pid}/ns/net"))?);
        // (the process can have ended, and its number be another's)
        if std::os::unix::fs::MetadataExt::ino(&there.metadata().map_err(|e| plain(&e))?) != ns {
            return Err("its process has gone".into());
        }
        // SAFETY: there is an open descriptor; setns(2) moves this thread alone, and it ends here.
        if unsafe { libc::setns(there.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(plain(&std::io::Error::last_os_error()));
        }
        let fd = netlink(libc::NETLINK_ROUTE, Duration::from_secs(1)).map_err(|e| plain(&e))?;
        let links = links_of(&fd)?;
        let here = number_of(&fd, NETNSA_FD, here.as_raw_fd() as u32);
        let to = |n: Option<i32>| links.iter().filter_map(move |l| Some((l.elsewhere.filter(|e| Some(e.0) == n && e.0 >= 0)?.1, l)));
        let joined = |p: &u32| to(number_of(&fd, NETNSA_PID, *p)).next().is_some();
        Ok(Ties { here: to(here).map(|(ifindex, l)| Tie { ifindex, cable: l.cable(), address: l.address }).collect(), others: (0..others.len()).filter(|i| others.get(*i).is_some_and(joined)).collect() })
    };
    std::thread::Builder::new().name("ties".into()).spawn(go).map_err(|e| plain(&e))?.join().unwrap_or_else(|_| Err("a fault in looking".into()))
}

/// The number that the namespace of this socket has for another one (RTM_GETNSID), which a process or a descriptor stands for.
fn number_of(fd: &OwnedFd, by: u16, value: u32) -> Option<i32> {
    // struct rtgenmsg, padded, and one attribute
    let body = [&[0; 4][..], &8u16.to_ne_bytes(), &by.to_ne_bytes(), &value.to_ne_bytes()].concat();
    let found = ask(fd, libc::RTM_GETNSID, libc::RTM_NEWNSID, &body, |b| attributes(b.get(4..)?).find(|a| a.0 == NETNSA_NSID).and_then(|a| n32(a.1, 0)));
    found.map(|n| n as i32).filter(|n| *n >= 0)
}

/// One question over rtnetlink with one answer.
fn ask<T>(fd: &OwnedFd, question: u16, answer: u16, body: &[u8], read: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    const SEQ: u32 = 7;
    send(fd, &message(question, 0, SEQ, body)).ok()?;
    let mut buf = [0u8; 4096];
    for _ in 0..16 {
        let n = match receive(fd, &mut buf) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        // (an answer to the question before can still be there)
        if let Some((kind, _, body)) = messages(buf.get(..n)?).find(|m| m.1 == SEQ) {
            return if kind == answer { read(body) } else { None };
        }
    }
    None
}

/// Where this machine sends what is meant for an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Road {
    pub ifindex: i32,
    /// Who passes it on; None when that address itself is reached there.
    pub via: Option<IpAddr>,
}

/// Asks for it (RTM_GETROUTE), a few microseconds each. Needs no rights.
pub struct Roads(OwnedFd);

impl Roads {
    pub fn open() -> Option<Roads> {
        netlink(libc::NETLINK_ROUTE, Duration::from_secs(1)).ok().map(Roads)
    }

    /// None: nowhere, or it is an address of this machine, or one that many have.
    pub fn to(&self, ip: IpAddr) -> Option<Road> {
        let (family, bytes) = match ip {
            IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
            IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
        };
        // struct rtmsg: family and the length of the destination, then nothing that matters; and RTA_DST
        let mut body = vec![0u8; 12];
        (body[0], body[1]) = (family as u8, 8 * bytes.len() as u8);
        body.extend_from_slice(&(4 + bytes.len() as u16).to_ne_bytes());
        body.extend_from_slice(&libc::RTA_DST.to_ne_bytes());
        body.extend_from_slice(&bytes);
        ask(&self.0, libc::RTM_GETROUTE, libc::RTM_NEWROUTE, &body, road)
    }
}

/// struct rtmsg, then the attributes (linux/rtnetlink.h).
fn road(body: &[u8]) -> Option<Road> {
    if *body.get(7)? != libc::RTN_UNICAST {
        return None;
    }
    let address = |v: &[u8]| match v.len() {
        4 => v.first_chunk::<4>().map(|a| IpAddr::from(*a)),
        16 => v.first_chunk::<16>().map(|a| IpAddr::from(*a)),
        _ => None,
    };
    let (mut ifindex, mut via) = (None, None);
    for (kind, v) in attributes(body.get(12..)?) {
        match kind {
            libc::RTA_OIF => ifindex = n32(v, 0).map(|i| i as i32),
            libc::RTA_GATEWAY => via = address(v),
            // struct rtvia: an IPv4 address behind an IPv6 one; the family, then the address
            RTA_VIA => via = v.get(2..).and_then(address),
            _ => {}
        }
    }
    Some(Road { ifindex: ifindex.filter(|i| *i > 0)?, via })
}

/// linux/rtnetlink.h; libc doesn't have it for every system.
const RTA_VIA: u16 = 18;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    /// A made-up packet as the filter sees it: the octets from the network layer on.
    struct Made {
        hatype: u16,
        pkttype: u8,
        proto: u16,
        data: Vec<u8>,
    }

    impl Made {
        fn new(proto: u16, data: Vec<u8>) -> Made {
            Made { hatype: 1, pkttype: 0, proto, data }
        }

        /// The filter's verdict: a small interpreter, as net/core/filter.c describes the instructions.
        /// None for a load beyond the end, where the kernel would drop the packet.
        fn passes(&self, light: bool) -> Option<bool> {
            let program = filter(light);
            let (mut a, mut x, mut m, mut pc) = (0u32, 0u32, 0u32, 0usize);
            let load = |at: u32, n: usize| self.data.get(at as usize..at as usize + n).map(|b| b.iter().fold(0, |v, o| v << 8 | u32::from(*o)));
            // every jump goes forward, so no program has more steps than lines
            for _ in 0..program.len() {
                let (code, jt, jf, k) = program[pc];
                pc += 1;
                let jump = |yes: bool| usize::from(if yes { jt } else { jf });
                match code {
                    op::LDH if k == op::AT_PROTO => a = self.proto.into(),
                    op::LDH if k == op::AT_PKTTYPE => a = self.pkttype.into(),
                    op::LDH if k == op::AT_HATYPE => a = self.hatype.into(),
                    op::LDH => a = load(k, 2)?,
                    op::LD_X => a = load(x + k, 4)?,
                    op::LDH_X => a = load(x + k, 2)?,
                    op::LDB_X => a = load(x + k, 1)?,
                    op::LD_LEN => a = self.data.len() as u32,
                    op::LD_IMM => a = k,
                    op::LD_MEM => a = m,
                    op::LDX_IMM => x = k,
                    op::ST => m = a,
                    op::ADD => a = a.wrapping_add(k),
                    op::ADD_X => a = a.wrapping_add(x),
                    op::AND => a &= k,
                    op::LSH => a <<= k,
                    op::RSH => a >>= k,
                    op::TAX => x = a,
                    op::JA => pc += k as usize,
                    op::JEQ => pc += jump(a == k),
                    op::JGT => pc += jump(a > k),
                    op::JSET => pc += jump(a & k != 0),
                    op::RET => return Some(k != 0),
                    _ => panic!("instruction {code:#x}"),
                }
            }
            panic!("the program doesn't end");
        }
    }

    const SYN: u8 = 2;
    const ACK: u8 = 0x10;

    /// A TCP segment with `words` of options and a payload that begins with `text`, `size` octets in all.
    fn tcp(flags: u8, words: u8, text: &[u8], size: usize) -> Vec<u8> {
        let mut b = vec![0u8; 20 + usize::from(words) * 4];
        b[..4].copy_from_slice(&[0xc3, 0x50, 0x01, 0xbb]);
        b[12] = (5 + words) << 4;
        b[13] = flags;
        b.extend_from_slice(text);
        b.resize(size.max(b.len()), b'x');
        b
    }

    fn v4(proto: u8, words: u8, piece: u16, inner: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 20 + usize::from(words) * 4];
        b[0] = 0x45 + words;
        // 0 in packets of over 64 KiB
        let len = u16::try_from(b.len() + inner.len()).unwrap_or(0);
        b[2..4].copy_from_slice(&len.to_be_bytes());
        b[6..8].copy_from_slice(&piece.to_be_bytes());
        b[9] = proto;
        b.extend_from_slice(inner);
        b
    }

    /// IPv6; with `hop`, hop-by-hop options of that many octets first.
    fn v6(proto: u8, hop: usize, inner: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 40 + hop];
        b[0] = 0x60;
        b[6] = proto;
        if hop > 0 {
            (b[6], b[40], b[41]) = (0, proto, (hop / 8 - 1) as u8);
        }
        b.extend_from_slice(inner);
        let len = u16::try_from(b.len() - 40).unwrap_or(0);
        b[4..6].copy_from_slice(&len.to_be_bytes());
        b
    }

    fn tag(tci: u16, proto: u16, inner: &[u8]) -> Vec<u8> {
        [&tci.to_be_bytes()[..], &proto.to_be_bytes(), inner].concat()
    }

    /// Packets of every kind that comes, and whether the list of connections gets them.
    fn kinds() -> Vec<(String, Made, bool)> {
        let mut out = Vec::new();
        for size in [0usize, 4096, 4097, 9000, 60_000] {
            let mut ip: Vec<(String, u16, Vec<u8>, bool)> = Vec::new();
            let bulk = [(ACK, ""), (ACK | 8, ""), (ACK, "\x17\x03\x03\x40\x00"), (ACK, "\x16\x02"), (ACK, "GETS")];
            let wanted = [(ACK | SYN, ""), (ACK | 1, ""), (4, ""), (ACK, "GET /"), (ACK, "POST /"), (ACK, "PUT /"), (ACK, "PATCH /"), (ACK, "DELETE /"), (ACK, "HEAD /"), (ACK, "OPTIONS /"), (ACK, "PROPFIND /"), (ACK, "CONNECT a:443"), (ACK, "\x16\x03\x01\x02\x00\x01")];
            for (flags, text, passes) in bulk.map(|b| (b.0, b.1, false)).into_iter().chain(wanted.map(|w| (w.0, w.1, true))) {
                for words in [0u8, 3, 10] {
                    // the IP header comes off, so that the whole has the size
                    let of = |head: usize| tcp(flags, words, text.as_bytes(), size.saturating_sub(head));
                    let what = |v: &str| format!("{v}, TCP, flags {flags:#x}, {words} words of options, {text:?}");
                    ip.push((what("IPv4"), 0x0800, v4(6, 0, 0x4000, &of(20)), passes));
                    ip.push((what("IPv4 with options"), 0x0800, v4(6, 10, 0, &of(60)), passes));
                    ip.push((what("IPv6"), 0x86dd, v6(6, 0, &of(40)), passes));
                    ip.push((what("IPv6 with hop-by-hop options"), 0x86dd, v6(6, 8, &of(48)), passes));
                    ip.push((what("IPv6 with the longest options"), 0x86dd, v6(6, 2048, &of(2088)), passes));
                }
            }
            let rest = |head: usize| vec![b'x'; size.saturating_sub(head).max(8)];
            for (proto, passes) in [(17, true), (1, true), (4, false), (41, false), (47, false), (50, false)] {
                ip.push((format!("IPv4, protocol {proto}"), 0x0800, v4(proto, 0, 0, &rest(20)), passes));
                ip.push((format!("IPv6, protocol {proto}"), 0x86dd, v6(proto, 0, &rest(40)), passes));
            }
            ip.push(("IPv4, a later piece of a TCP packet".into(), 0x0800, v4(6, 0, 0x2001, &rest(20)), true));
            ip.push(("IPv6, a piece of a TCP packet".into(), 0x86dd, v6(44, 0, &rest(40)), true));
            for (what, proto, b, large_passes) in ip {
                let passes = |b: &[u8]| b.len() <= 4096 || large_passes;
                // no tag, or one the kernel took off: nothing of it is left
                out.push((what.clone(), Made::new(proto, b.clone()), passes(&b)));
                for kind in [0x8100, 0x88a8] {
                    // priority 2 and 3: the tag's first digit is the 4 of IPv4, the 6 of IPv6
                    for tci in [7, 0x4005, 0x6005] {
                        let t = tag(tci, proto, &b);
                        out.push((format!("{what}, after a tag {kind:x} {tci:x}"), Made::new(kind, t.clone()), passes(&t)));
                    }
                    let mut leaving = Made::new(kind, b.clone());
                    leaving.pkttype = OUTGOING;
                    out.push((format!("{what}, on its way out with a tag {kind:x} before the IP header"), leaving, passes(&b)));
                }
            }
            out.push(("ARP and others".into(), Made::new(0x0806, rest(0)), true));
        }
        out
    }

    /// Octets without order, the same ones each time (xorshift).
    fn noise(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn scrambled(seed: &mut u64) -> Made {
        let kinds = [0x0800, 0x86dd, 0x8100, 0x88a8];
        let mut b: Vec<u8> = (0..600).flat_map(|_| noise(seed).to_le_bytes()).collect();
        let r = noise(seed);
        // likely enough to get past the first tests
        b[0] = [0x45, 0x4f, 0x60, 0x20][r as usize % 4];
        b[usize::from(r & 16 > 0) * 3 + 6] = [6, 0, 17, 47][(r >> 8) as usize % 4];
        b[2..4].copy_from_slice(&[[8, 0], [0x86, 0xdd], [18, 192], [0, 0]][(r >> 16) as usize % 4]);
        Made::new(kinds[(r >> 24) as usize % 4], b)
    }

    #[test]
    fn the_filter_leaves_out_large_tcp_and_nothing_else() {
        let all = kinds();
        assert!(all.len() > 3000 && all.iter().any(|k| !k.2));
        for (what, p, passes) in &all {
            assert_eq!(p.passes(true), Some(*passes), "{what}, {} octets", p.data.len());
            assert_eq!(p.passes(false), Some(true));
        }
        // on loopback the copy going out is left out by both, on other links it isn't
        let (mut lo, mut eth) = (Made::new(0x0800, v4(17, 0, 0, &[0; 20])), Made::new(0x0800, v4(17, 0, 0, &[0; 20])));
        (lo.hatype, lo.pkttype, eth.pkttype) = (ARPHRD_LOOPBACK, OUTGOING, OUTGOING);
        assert_eq!([lo.passes(true), lo.passes(false), eth.passes(true), eth.passes(false)], [Some(false), Some(false), Some(true), Some(true)]);
        // whatever the octets are, it never reads beyond them
        let mut seed = 1;
        assert!((0..20_000).all(|_| scrambled(&mut seed).passes(true).is_some()));
        // and nothing at all is no packet to fall over
        assert_eq!(Made::new(0x0800, vec![]).passes(true), Some(true));
    }

    #[test]
    fn a_filter_of_ours_is_known_by_its_instructions_and_its_holder() {
        let me = std::process::id();
        assert!(is_ours(&filter(true), me) && is_ours(&filter(false), me));
        let mut other = filter(true);
        other[5].3 += 1;
        assert!(!is_ours(&other, me) && !is_ours(&[], me));
        // another program with the same instructions, and no process at all
        let mut sniffer = std::process::Command::new("sleep").arg("10").spawn().unwrap();
        let theirs = is_ours(&filter(false), sniffer.id());
        sniffer.kill().unwrap();
        sniffer.wait().unwrap();
        assert!(!theirs && !is_ours(&filter(false), 0));
        // the constants BPFDoor's filters are known by (rootscan::BPFDOOR_K) are not among ours
        assert!(!filter(true).iter().any(|i| [0x7255, 0x5293, 0x3939_3939].contains(&i.3)));
    }

    /// The two ways in which the kernel's word is wrong, and the others, where it is right.
    #[test]
    fn a_tag_left_in_the_data_and_one_before_it_are_told_apart() {
        let (ip4, ip6) = (v4(17, 0, 0, &[0; 40]), v6(17, 0, &[0; 40]));
        let arp = [&[0, 1, 8, 0, 6, 4, 0, 1][..], &[7; 20]].concat();
        let said = |said: u16, b: &[u8]| first_protocol(said, b, b.len() as u32);
        for (proto, b) in [(0x0800, &ip4), (0x86dd, &ip6), (0x0806, &arp)] {
            // no tag in the octets
            assert_eq!(said(proto, b), proto);
            // on its way out, before Linux 6.11
            assert_eq!([said(0x8100, b), said(0x88a8, b)], [proto, proto]);
            for tci in [7, 0x4005, 0x45aa, 0x6005] {
                let one = tag(tci, proto, b);
                // the inner of two tags: as older kernels say it, and as newer ones do
                assert_eq!([said(0x8100, &one), said(proto, &one)], [0x8100, 0x8100], "{proto:x} {tci:x}");
                assert_eq!(said(proto, &tag(3, 0x8100, &one)), 0x8100);
            }
        }
        // a packet of 2,048 octets has 0800 where a tag has its protocol, a tag 45aa the first digits of IPv4
        let mut long = v4(17, 0, 0, &[0; 2028]);
        long[4] = 0x45;
        assert_eq!([said(0x0800, &long), said(0x8100, &long)], [0x0800, 0x0800]);
        let tagged = tag(0x45aa, 0x0800, &v4(17, 0, 0, &[0; 3000]));
        assert_eq!([said(0x0800, &tagged), said(0x8100, &tagged)], [0x8100, 0x8100]);
        // cut short, padded, and nothing at all
        assert_eq!(first_protocol(0x8100, &long[..64], 2048), 0x0800);
        assert_eq!(said(0x8100, &[&ip4[..], &[0; 6]].concat()), 0x0800);
        assert!((0..ip4.len()).all(|n| said(0x0800, &ip4[..n]) == 0x0800));
        assert_eq!([said(0x8100, &[]), said(0x88cc, &[0; 60]), said(0x8100, &[0; 60])], [0x8100, 0x88cc, 0x8100]);
    }

    #[test]
    fn an_interface_is_what_the_kernel_says_it_is() {
        // struct ifinfomsg: Ethernet, index 3, up
        let mut head = vec![0u8; 16];
        head[2..4].copy_from_slice(&1u16.to_ne_bytes());
        head[4..8].copy_from_slice(&3u32.to_ne_bytes());
        head[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let info = [attr(libc::IFLA_INFO_KIND, b"veth\0"), attr(libc::IFLA_INFO_SLAVE_KIND, b"bond\0")].concat();
        let (name, lower, master) = (attr(libc::IFLA_IFNAME, b"eth0\0"), attr(libc::IFLA_LINK, &9u32.to_ne_bytes()), attr(libc::IFLA_MASTER, &5u32.to_ne_bytes()));
        let b = [head.clone(), name, attr(libc::IFLA_ADDRESS, &[2, 0, 0, 0, 0, 9]), lower, master, attr(libc::IFLA_LINKINFO | 0x8000, &info)].concat();
        let l = link(&b).unwrap();
        assert_eq!(l, Link { index: 3, name: "eth0".into(), hatype: 1, up: true, kind: "veth".into(), port_of: "bond".into(), master: Some(5), lower: Some(9), elsewhere: None, vlan: None, address: Some([2, 0, 0, 0, 0, 9]) });
        assert!(l.repeated() && !l.loopback());
        // its other end is in a container: number 9 is another interface here
        let l = link(&[b.clone(), attr(libc::IFLA_LINK_NETNSID, &[0; 4])].concat()).unwrap();
        assert_eq!((l.lower, l.elsewhere), (None, Some((0, 9))));
        // the same number in both, as Linux 4.18 tells it; and a namespace without a number
        let l = link(&[head.clone(), attr(libc::IFLA_LINK_NETNSID, &4u32.to_ne_bytes())].concat()).unwrap();
        assert_eq!((l.lower, l.elsewhere), (None, Some((4, 3))));
        assert_eq!(link(&[head.clone(), attr(libc::IFLA_LINK_NETNSID, &u32::MAX.to_ne_bytes())].concat()).unwrap().elsewhere, Some((-1, 3)));
        // a VLAN has its number, and what stands in the same place for another kind isn't one
        for (kind, want) in [("vlan\0", Some(340)), ("macvlan\0", None)] {
            let info = [attr(libc::IFLA_INFO_KIND, kind.as_bytes()), attr(libc::IFLA_INFO_DATA, &[attr(5, &[0x88, 0xa8]), attr(IFLA_VLAN_ID, &340u16.to_ne_bytes())].concat())].concat();
            assert_eq!(link(&[head.clone(), attr(libc::IFLA_LINKINFO, &info)].concat()).unwrap().vlan, want, "{kind}");
        }
        // cut short anywhere it is less, not a panic
        assert!((0..b.len()).all(|n| link(&b[..n]).is_none_or(|l| l.index == 3)));
        assert!((0..16).all(|n| link(&head[..n]).is_none()));
    }

    #[test]
    fn this_machine_has_a_loopback_interface() {
        let all = links().unwrap();
        let lo = all.iter().find(|l| l.name == "lo").unwrap();
        assert!(lo.loopback() && !lo.repeated() && lo.kind.is_empty() && lo.lower.is_none());
        assert_eq!(open(&Listen { iface: Some("no such one"), ..Default::default() }).unwrap_err(), "no interface no such one");
        assert!(open(&Listen { promisc: true, ..Default::default() }).unwrap_err().contains("one interface"));
    }

    // ---- with a kernel: in a network namespace of our own, so nobody else's packets are seen

    fn alone(what: impl FnOnce() + Send + 'static) {
        let run = move || {
            // SAFETY: unshare(2) with this flag moves the calling thread alone, and it ends here.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return eprintln!("skipped: a network namespace of our own needs root");
            }
            up("lo", libc::IFF_UP);
            what();
        };
        std::thread::spawn(run).join().unwrap();
    }

    fn up(name: &str, flags: libc::c_int) {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        // SAFETY: ifreq is plain data; zeroed is a valid value.
        let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
        r.ifr_name.iter_mut().zip(name.bytes()).for_each(|(to, c)| *to = c as libc::c_char);
        r.ifr_ifru.ifru_flags = flags as libc::c_short;
        // SAFETY: r is a valid ifreq with a name that ends in a zero.
        assert_eq!(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS as _, &r) }, 0);
    }

    fn attr(kind: u16, v: &[u8]) -> Vec<u8> {
        let mut b = [&(4 + v.len() as u16).to_ne_bytes()[..], &kind.to_ne_bytes(), v].concat();
        b.resize(b.len().next_multiple_of(4), 0);
        b
    }

    /// A new interface of a kind; `more`: further attributes, `data`: those of its kind. An error in words, where the kernel has none.
    fn add_link(name: &str, kind: &str, more: &[u8], data: &[u8]) -> Result<(), String> {
        let info = [attr(libc::IFLA_INFO_KIND, kind.as_bytes()), attr(libc::IFLA_INFO_DATA, data)].concat();
        let body = [&[0; 16][..], &attr(libc::IFLA_IFNAME, format!("{name}\0").as_bytes()), more, &attr(libc::IFLA_LINKINFO, &info)].concat();
        let fd = netlink(libc::NETLINK_ROUTE, Duration::from_secs(1)).unwrap();
        send(&fd, &message(libc::RTM_NEWLINK, libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK, 1, &body)).unwrap();
        let mut b = [0; 4096];
        let n = receive(&fd, &mut b).unwrap().unwrap();
        match n32(&b[..n], 16).unwrap() as i32 {
            0 => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(-e).to_string()),
        }
    }

    /// A network namespace of its own, for as long as the sender lives: the thread that is in it.
    fn another() -> (u32, std::sync::mpsc::Sender<()>) {
        let (ready, is) = std::sync::mpsc::channel();
        let (stays, gone) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            // SAFETY: unshare(2) with this flag moves the calling thread alone; gettid(2) has no arguments.
            let tid = unsafe { if libc::unshare(libc::CLONE_NEWNET) == 0 { libc::gettid() } else { 0 } };
            ready.send(tid as u32).unwrap();
            let _ = gone.recv();
        });
        (is.recv().unwrap(), stays)
    }

    /// What ties a container to this machine and to others: the other end of a cable, a part of an interface, both or neither.
    #[test]
    fn what_a_namespace_is_tied_to() {
        alone(|| {
            let ((one, _a), (two, _b), (three, _c)) = (another(), another(), another());
            let inside = |pid: u32| attr(libc::IFLA_NET_NS_PID, &pid.to_ne_bytes());
            // struct ifinfomsg and attributes of the other end (VETH_INFO_PEER, linux/veth.h)
            let peer = |pid: u32| attr(1, &[&[0; 16][..], &attr(libc::IFLA_IFNAME, b"eth0\0"), &inside(pid)].concat());
            if let Err(e) = add_link("v1", "veth", &[], &peer(one)) {
                return eprintln!("skipped: no veth: {e}");
            }
            let ties = |pid: u32, others: &[u32]| super::ties(pid, std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(format!("/proc/{pid}/ns/net")).unwrap()), others);
            let index = |name: &str| links().unwrap().iter().find(|l| l.name == name).unwrap().index;
            let here = |pid: u32, others: &[u32]| ties(pid, others).map(|t| (t.here.iter().map(|i| (i.ifindex, i.cable, i.address.is_some())).collect::<Vec<_>>(), t.others)).unwrap();
            assert_eq!(here(one, &[two, three]), (vec![(index("v1"), true, true)], vec![]));
            // this end is moved over to the second one
            add_link("v2", "veth", &inside(two), &peer(three)).unwrap();
            assert_eq!(ties(three, &[one, two]), Ok(Ties { here: vec![], others: vec![1] }));
            assert_eq!(ties(two, &[one]), Ok(Ties::default()));
            match add_link("part", "macvlan", &[attr(libc::IFLA_LINK, &(index("v1") as u32).to_ne_bytes()), inside(two)].concat(), &[]) {
                Ok(()) => assert_eq!(here(two, &[one, three]), (vec![(index("v1"), false, true)], vec![1])),
                Err(e) => eprintln!("skipped: no macvlan: {e}"),
            }
            let n = links().unwrap().iter().find(|l| l.name == "v1").unwrap().elsewhere;
            assert!(n.is_some_and(|(ns, index)| ns >= 0 && index > 1), "{n:?}");
            // another one has its number now, or none
            assert!(super::ties(one, 1, &[]).is_err() && super::ties(u32::MAX, 1, &[]).is_err());
        });
    }

    /// Where the kernel would send: over the interface whose network it is, to whoever passes it on; and nowhere.
    #[test]
    fn the_way_to_an_address() {
        alone(|| {
            let roads = Roads::open().unwrap();
            assert_eq!(["127.0.0.1", "192.0.2.1", "::1", "2001:db8::1"].map(|a| roads.to(a.parse().unwrap())), [None; 4]);
            if let Err(e) = add_link("v1", "veth", &[], &[]) {
                return eprintln!("skipped: no veth: {e}");
            }
            let s = UdpSocket::bind("0.0.0.0:0").unwrap();
            // SAFETY: ifreq is plain data; zeroed is a valid value.
            let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
            r.ifr_name.iter_mut().zip(b"v1").for_each(|(to, c)| *to = *c as libc::c_char);
            // struct sockaddr_in: 192.0.2.1, whose network is the old class C
            r.ifr_ifru.ifru_addr = libc::sockaddr { sa_family: libc::AF_INET as u16, sa_data: [0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0].map(|b: u8| b as libc::c_char) };
            // SAFETY: r is a valid ifreq with a name that ends in a zero.
            assert_eq!(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCSIFADDR as _, &r) }, 0);
            up("v1", libc::IFF_UP);
            let v1 = links().unwrap().iter().find(|l| l.name == "v1").unwrap().index;
            assert_eq!(["192.0.2.9", "192.0.2.1", "198.51.100.1"].map(|a| roads.to(a.parse().unwrap())), [Some(Road { ifindex: v1, via: None }), None, None]);
        });
        // struct rtmsg of a unicast route, and its attributes
        let head = [&[0; 7][..], &[libc::RTN_UNICAST], &[0; 4]].concat();
        let oif = attr(libc::RTA_OIF, &7u32.to_ne_bytes());
        assert_eq!(road(&[head.clone(), oif.clone(), attr(libc::RTA_GATEWAY, &[10, 0, 0, 1])].concat()), Some(Road { ifindex: 7, via: Some("10.0.0.1".parse().unwrap()) }));
        assert_eq!(road(&[head.clone(), oif.clone(), attr(RTA_VIA, &[&10u16.to_ne_bytes()[..], &[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]].concat())].concat()), Some(Road { ifindex: 7, via: Some("fe80::1".parse().unwrap()) }));
        let whole = [head, oif].concat();
        assert!((0..whole.len()).all(|n| road(&whole[..n]).is_none()));
    }

    fn listen(light: bool, iface: Option<&str>) -> Live {
        Live::new(open(&Listen { iface, light, ..Default::default() }).unwrap(), SNAP_MAX)
    }

    /// The program in the kernel says the same as the interpreter, about every kind of packet and about
    /// octets without order. A tap device puts them on the wire, with a tag in front to be taken off too.
    #[test]
    fn the_kernel_runs_the_filter_as_the_interpreter_does() {
        alone(|| {
            let Ok(mut tap) = std::fs::File::options().read(true).write(true).open("/dev/net/tun") else { return eprintln!("skipped: no /dev/net/tun") };
            // SAFETY: ifreq is plain data; zeroed is a valid value.
            let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
            r.ifr_name.iter_mut().zip(b"tap0").for_each(|(to, c)| *to = *c as libc::c_char);
            r.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
            // SAFETY: r is a valid ifreq.
            if unsafe { libc::ioctl(tap.as_raw_fd(), libc::TUNSETIFF as _, &r) } != 0 {
                return eprintln!("skipped: no tap device: {}", std::io::Error::last_os_error());
            }
            up("tap0", libc::IFF_UP);
            let (mut live, mut p) = (listen(true, Some("tap0")), Packet::default());
            let mut seed = 7;
            let made = kinds().into_iter().filter(|k| k.1.pkttype == 0).map(|k| (k.0, k.1)).chain((0..2000).map(|i| (format!("noise {i}"), scrambled(&mut seed))));
            let mut seen = [0, 0];
            for (what, m) in made {
                // to us as far as the driver knows, once as it is and once with one more tag around it
                for outer in [None, Some(0x0123)] {
                    let mut f = [&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1][..], &if outer.is_some() { 0x88a8u16 } else { m.proto }.to_be_bytes()].concat();
                    if let Some(tci) = outer {
                        f.extend_from_slice(&tag(tci, m.proto, &[]));
                    }
                    // a tag that is the first is taken off by the kernel, so it is no longer in the octets
                    if f.len() + m.data.len() > 65_535 || (outer.is_none() && is_tag(m.proto)) {
                        continue;
                    }
                    f.extend_from_slice(&m.data);
                    tap.write_all(&f).unwrap();
                    // the packets the kernel itself sends on a new interface are another matter
                    let got = loop {
                        match live.read(&mut p, false).unwrap() {
                            true if p.pkttype == OUTGOING => {}
                            r => break r,
                        }
                    };
                    assert_eq!(Some(got), m.passes(true), "{what}, {} octets, {outer:?}", m.data.len());
                    seen[usize::from(got)] += 1;
                    if got {
                        assert!(p.data == m.data && p.len as usize == m.data.len(), "{what}");
                        assert_eq!((p.hatype, &p.addr[..]), (1, &[2, 0, 0, 0, 0, 1][..]));
                        // (in octets without order a tag may be seen that nobody put there)
                        assert!(p.vlan == outer || what.starts_with("noise"), "{what}: {:?}", p.vlan);
                    }
                }
            }
            assert!(seen[0] > 1000 && seen[1] > 1000, "{seen:?}");
            // the interface goes down: said once. It comes back, and the socket still listens
            up("tap0", 0);
            assert_eq!(live.read(&mut p, false), Err("capture: the interface went down".into()));
            assert_eq!(live.read(&mut p, false), Ok(false));
            up("tap0", libc::IFF_UP);
            tap.write_all(&[&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 6][..], &[9; 28]].concat()).unwrap();
            assert_eq!((live.read(&mut p, true), p.proto, &p.data[..]), (Ok(true), 0x0806, &[9; 28][..]));
        });
    }

    #[test]
    fn small_packets_all_come_beside_a_bulk_transfer() {
        alone(|| {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let bulk = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let mut end = server.accept().unwrap().0;
            // the transfer ends with the last look, also when that one panics
            let stop = std::sync::atomic::AtomicBool::new(false);
            struct End<'a>(&'a std::sync::atomic::AtomicBool);
            impl Drop for End<'_> {
                fn drop(&mut self) {
                    self.0.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            std::thread::scope(|s| {
                let _end = End(&stop);
                s.spawn(|| {
                    let (mut to, block) = (&bulk, vec![7u8; 1 << 20]);
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        to.write_all(&block).unwrap();
                    }
                    bulk.shutdown(std::net::Shutdown::Write).unwrap();
                });
                s.spawn(move || {
                    let mut buf = vec![0; 1 << 20];
                    let mut n = 0u64;
                    while let Ok(1..) = end.read(&mut buf).inspect(|k| n += *k as u64) {}
                    assert!(n > 10 << 20, "that was no bulk transfer: {n}");
                });
                // it is under way: none of its large packets comes in before the filter is there
                for _ in 0..50 {
                    let mut live = listen(true, None);
                    let first = live.next_packet().unwrap().unwrap();
                    assert!(first.len <= LIGHT_MAX, "{}", first.len);
                }
                // nobody reads while it goes on and 2,000 small ones pass
                let mut live = listen(true, Some("lo"));
                let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
                for i in 0..2000u32 {
                    a.send_to(&i.to_be_bytes(), b.local_addr().unwrap()).unwrap();
                    if i % 100 == 0 {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                let (mut next, start) = (0u32, Instant::now());
                while next < 2000 && start.elapsed() < Duration::from_secs(10) {
                    let p = live.next_packet().unwrap().unwrap();
                    if p.data[9] == 17 {
                        assert_eq!((p.len, &p.data[28..], p.hatype), (32, &next.to_be_bytes()[..], ARPHRD_LOOPBACK));
                        next += 1;
                    }
                }
                live.update_stats();
                assert_eq!((next, live.drops), (2000, 0));
            });
        });
    }

    #[test]
    fn a_capture_has_everything_once_and_the_time_it_came() {
        alone(|| {
            let mut live = listen(false, None);
            // the kernel begins to take the time a moment later (net_enable_timestamp() leaves it to a worker)
            std::thread::sleep(Duration::from_millis(100));
            let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
            let since = std::time::SystemTime::now();
            a.send_to(&[5; 9000], b.local_addr().unwrap()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let p = live.next_packet().unwrap().unwrap();
            let came = std::time::UNIX_EPOCH + Duration::new(p.sec as u64, p.nsec);
            assert!(came >= since && came.duration_since(since).unwrap() < Duration::from_millis(200), "the time it was read, not the time it came");
            assert_eq!((p.len, p.data.len(), p.proto, p.vlan, p.pkttype), (9028, 9028, 0x0800, None, 0));
            assert_eq!(live.next_packet().unwrap(), None);
            live.update_stats();
            assert_eq!((live.kernel_packets, live.drops), (1, 0));
            // cut short, with its length
            let mut live = Live::new(open(&Listen::default()).unwrap(), 100);
            a.send_to(&[5; 9000], b.local_addr().unwrap()).unwrap();
            assert_eq!(live.next_packet().unwrap().map(|p| (p.len, p.data.len())), Some((9028, 100)));
        });
    }

    /// The list compares a packet's time with that of a close message, however late the packet is read.
    #[test]
    fn a_packet_read_late_has_the_time_it_came() {
        alone(|| {
            let mut live = listen(true, None);
            std::thread::sleep(Duration::from_millis(100));
            let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
            a.send_to(b"late", b.local_addr().unwrap()).unwrap();
            let sent = std::time::SystemTime::now();
            std::thread::sleep(Duration::from_millis(400));
            let p = live.next_packet().unwrap().unwrap();
            assert!(std::time::UNIX_EPOCH + Duration::new(p.sec as u64, p.nsec) <= sent, "the time it was read, not the time it came");
        });
    }

    /// Reading, counting and waiting, by a thread that is nobody, has no capability and may make no other
    /// system call than the ones named here.
    #[test]
    fn it_is_read_without_any_rights() {
        alone(|| {
            let fd = open(&Listen { light: true, ..Default::default() }).unwrap();
            let (a, b) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
            a.send_to(b"to be read", b.local_addr().unwrap()).unwrap();
            let read = move || {
                // for the thread itself: its memory, and its end
                let mut may = vec![libc::SYS_recvmsg, libc::SYS_getsockopt, libc::SYS_ppoll, libc::SYS_clock_gettime];
                may.extend([libc::SYS_munmap, libc::SYS_mmap, libc::SYS_mprotect, libc::SYS_madvise, libc::SYS_brk, libc::SYS_futex, libc::SYS_sigaltstack, libc::SYS_rt_sigprocmask, libc::SYS_exit]);
                #[cfg(target_arch = "x86_64")]
                may.push(libc::SYS_poll);
                let insn = |(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k };
                // the call's number, compared with each; SECCOMP_RET_ERRNO with EPERM; SECCOMP_RET_ALLOW
                let mut code = vec![insn((0x20, 0, 0, 0))];
                code.extend(may.iter().enumerate().map(|(i, n)| insn((op::JEQ, (may.len() - i) as u8, 0, *n as u32))));
                code.extend([insn((op::RET, 0, 0, 0x0005_0001)), insn((op::RET, 0, 0, 0x7fff_0000))]);
                let program = libc::sock_fprog { len: code.len() as u16, filter: code.as_mut_ptr() };
                // SAFETY: raw calls, so that they change this thread alone; program outlives the last one.
                unsafe {
                    assert_eq!(libc::syscall(libc::SYS_setresuid, 65534, 65534, 65534), 0);
                    assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
                    assert_eq!(libc::syscall(libc::SYS_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, &program), 0, "{}", std::io::Error::last_os_error());
                }
                let refused = open(&Listen::default());
                let mut live = Live::new(fd, 4096);
                let p = live.next_packet();
                let mut one = libc::pollfd { fd: live.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 };
                // SAFETY: one is a valid pollfd.
                let waited = unsafe { libc::poll(&mut one, 1, 10) };
                live.update_stats();
                (refused, p, waited, live.kernel_packets)
            };
            let (refused, p, waited, count) = std::thread::spawn(read).join().unwrap();
            assert!(refused.unwrap_err().contains("needs root"));
            assert_eq!(p.unwrap().map(|p| p.data[28..].to_vec()), Some(b"to be read".to_vec()));
            assert_eq!((waited, count), (0, 1));
        });
    }
}
