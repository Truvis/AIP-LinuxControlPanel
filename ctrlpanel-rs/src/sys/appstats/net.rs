// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The small network clients the app readers talk through, so no child process ever holds a
//! password and no tool (curl, socat, redis-cli) needs to be installed: an HTTP/1.0 GET to a
//! local status page, one command over a unix or TCP socket (HAProxy's stats socket,
//! memcached's `stats`), and the Redis protocol (RESP) with AUTH.
//!
//! No reply holds the panel for long, whatever is at the other end: connecting, a write and each
//! read wait 3 seconds at most, and a whole reply gets 10 seconds and 8 MiB ([`Peer`]). A status
//! page that hangs, trickles or floods must not hang or exhaust the panel.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// How long a connect, a read or a write may take.
pub const TIMEOUT: Duration = Duration::from_secs(3);
/// How long a whole reply may take: a peer that sends a byte now and then never lets a read time
/// out. (The tests send 8 MiB and more at a debug build's speed, maybe on a busy machine.)
const TOTAL: Duration = Duration::from_secs(if cfg!(test) { 120 } else { 10 });
/// The most a reply may hold (8 MiB): Prometheus pages of large apps run to megabytes.
const CAP: u64 = 8 << 20;

/// A local HTTP reply.
#[derive(Clone, Debug, Default)]
pub struct Http {
    pub status: u16,
    pub body: String,
}

/// TCP to a local address ("127.0.0.1:80", "[::1]:80") with the timeouts set.
fn tcp(addr: &str) -> Result<TcpStream, String> {
    let a: SocketAddr = addr.parse().map_err(|_| format!("{addr} isn't an address"))?;
    let s = TcpStream::connect_timeout(&a, TIMEOUT).map_err(|e| format!("{addr}: {e}"))?;
    s.set_write_timeout(Some(TIMEOUT)).ok();
    Ok(s)
}

/// A unix socket with the timeouts set. std has no connect with a timeout for these, and connect(2)
/// waits for good on a server that doesn't accept (every PHP-FPM worker busy and the queue behind
/// them full); it waits SO_SNDTIMEO instead where that is set first (socket(7)).
fn unix_stream(path: &str, wait: Duration) -> std::io::Result<UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: an all-zero sockaddr_un is a valid value.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // the last byte stays NUL
    if path.len() >= sa.sun_path.len() || path.contains('\0') {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a socket path"));
    }
    for (d, b) in sa.sun_path.iter_mut().zip(path.bytes()) {
        *d = b as libc::c_char;
    }
    // SAFETY: plain socket creation; the result is checked.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a new descriptor nothing else owns.
    let s = unsafe { UnixStream::from_raw_fd(fd) };
    s.set_write_timeout(Some(wait))?;
    // SAFETY: sa is a valid sockaddr_un of the size given.
    if unsafe { libc::connect(s.as_raw_fd(), (&sa as *const libc::sockaddr_un).cast(), std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t) } != 0 {
        return Err(waited(std::io::Error::last_os_error(), wait));
    }
    Ok(s)
}

/// A timeout as the socket calls report it ("Resource temporarily unavailable") in plain words.
fn waited(e: std::io::Error, t: Duration) -> std::io::Error {
    if e.kind() == std::io::ErrorKind::WouldBlock { std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer in {} s", t.as_secs().max(1))) } else { e }
}

/// A connection to an app: TCP or a unix socket.
enum Conn {
    Tcp(TcpStream),
    Unix(UnixStream),
}

/// A connection whose replies are bounded: what is read after each `send` ends at [`CAP`] bytes,
/// and fails [`TOTAL`] after the send.
struct Peer {
    c: Conn,
    left: u64,
    until: Instant,
}

impl Peer {
    /// Connect to `target`: a unix socket path (starting with /) or "host:port".
    fn connect(target: &str) -> Result<Peer, String> {
        let c = if target.starts_with('/') { Conn::Unix(unix_stream(target, TIMEOUT).map_err(|e| format!("{target}: {e}"))?) } else { Conn::Tcp(tcp(target)?) };
        Ok(Peer { c, left: CAP, until: Instant::now() + TOTAL })
    }

    /// Send a request; its reply gets the whole allowance.
    fn send(&mut self, b: &[u8]) -> Result<(), String> {
        (self.left, self.until) = (CAP, Instant::now() + TOTAL);
        match &mut self.c {
            Conn::Tcp(s) => s.write_all(b),
            Conn::Unix(s) => s.write_all(b),
        }
        .map_err(|e| e.to_string())
    }
}

impl Read for Peer {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let wait = self.until.saturating_duration_since(Instant::now()).min(TIMEOUT);
        if wait.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no whole reply in {} s", TOTAL.as_secs())));
        }
        let max = self.left.min(b.len() as u64) as usize;
        let n = match &mut self.c {
            Conn::Tcp(s) => {
                s.set_read_timeout(Some(wait))?;
                s.read(&mut b[..max])
            }
            Conn::Unix(s) => {
                s.set_read_timeout(Some(wait))?;
                s.read(&mut b[..max])
            }
        }
        .map_err(|e| waited(e, wait))?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// A chunked body (RFC 9112 7.1) put back together; a server may chunk even an HTTP/1.0 reply.
/// On the bytes, before they are decoded: a chunk can end inside a character.
pub fn dechunk(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = b;
    while let Some(i) = rest.windows(2).position(|w| w == b"\r\n") {
        let (size, after) = (String::from_utf8_lossy(&rest[..i]), &rest[i + 2..]);
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16) else { break };
        out.extend_from_slice(&after[..n.min(after.len())]);
        if n == 0 || after.len() < n {
            break;
        }
        rest = after[n..].strip_prefix(b"\r\n").unwrap_or(&after[n..]);
    }
    out
}

/// GET `path` from a local server: HTTP/1.0, so the server closes when done.
pub fn get(addr: &str, path: &str) -> Result<Http, String> {
    let mut s = Peer::connect(addr)?;
    s.send(format!("GET {path} HTTP/1.0\r\nHost: {addr}\r\nUser-Agent: ctrlpanel\r\nAccept: */*\r\nConnection: close\r\n\r\n").as_bytes())?;
    // read to the end; a reset after the reply came (a server closing with our request partly
    // unread) keeps what arrived
    let mut raw = Vec::new();
    match s.read_to_end(&mut raw) {
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(e) => return Err(format!("{addr}{path}: {e}")),
        Ok(_) => {}
    }
    let (head, body) = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or((&raw[..], &[][..]), |i| (&raw[..i], &raw[i + 4..]));
    let head = String::from_utf8_lossy(head);
    let status = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).ok_or_else(|| format!("{addr}{path}: not an HTTP reply"))?;
    let chunked = head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let body = if chunked { dechunk(body) } else { body.to_vec() };
    Ok(Http { status, body: String::from_utf8_lossy(&body).into_owned() })
}

/// Send one line to a unix socket and read the reply until the other end closes (HAProxy's
/// stats socket answers one command and closes).
pub fn unix(path: &str, line: &str) -> Result<String, String> {
    let mut s = Peer::connect(path)?;
    s.send(format!("{line}\n").as_bytes())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).map_err(|e| format!("{path}: {e}"))?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Send a command over TCP and read until the reply ends with `end` (memcached's "END\r\n").
pub fn tcp_until(addr: &str, cmd: &str, end: &str) -> Result<String, String> {
    let mut s = Peer::connect(addr)?;
    s.send(cmd.as_bytes())?;
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    while !out.ends_with(end.as_bytes()) {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => return Err(format!("{addr}: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// A Redis reply (RESP2).
#[derive(Clone, Debug, PartialEq)]
pub enum Resp {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<String>),
    Array(Vec<Resp>),
}

impl Resp {
    /// The reply as text: a bulk or simple string.
    pub fn text(&self) -> Option<&str> {
        match self {
            Resp::Simple(s) | Resp::Bulk(Some(s)) => Some(s),
            _ => None,
        }
    }
}

/// A Redis connection.
pub struct Redis {
    r: BufReader<Peer>,
}

/// One RESP value from the stream; arrays nest (CLIENT LIST is a bulk string, SLOWLOG GET an
/// array of arrays).
pub fn read_resp(r: &mut impl BufRead, depth: u32) -> Result<Resp, String> {
    if depth > 8 {
        return Err("reply nested too deep".into());
    }
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    let line = line.trim_end_matches(['\r', '\n']);
    let mut chars = line.chars();
    let (t, rest) = (chars.next(), chars.as_str());
    let n = || rest.parse::<i64>().map_err(|_| format!("bad reply: {}", crate::util::ellipsize(line, 40)));
    match t {
        Some('+') => Ok(Resp::Simple(rest.into())),
        Some('-') => Ok(Resp::Error(rest.into())),
        Some(':') => Ok(Resp::Int(n()?)),
        Some('$') => {
            let len = n()?;
            if len < 0 {
                return Ok(Resp::Bulk(None));
            }
            if len as u64 > CAP {
                return Err("reply too large".into());
            }
            let mut b = vec![0u8; len as usize + 2];
            r.read_exact(&mut b).map_err(|e| e.to_string())?;
            b.truncate(len as usize);
            Ok(Resp::Bulk(Some(String::from_utf8_lossy(&b).into_owned())))
        }
        Some('*') => {
            let len = n()?;
            (0..len.max(0)).map(|_| read_resp(r, depth + 1)).collect::<Result<Vec<_>, _>>().map(Resp::Array)
        }
        _ => Err("not a Redis reply".into()),
    }
}

impl Redis {
    /// Connect to `target`: a unix socket path (starting with /) or "host:port".
    pub fn connect(target: &str) -> Result<Redis, String> {
        Ok(Redis { r: BufReader::new(Peer::connect(target)?) })
    }

    /// Log in, with a user name for an ACL user. The password goes over the socket only: the
    /// caller makes sure first that it is Redis at the other end.
    pub fn auth(&mut self, user: Option<&str>, pass: &str) -> Result<(), String> {
        let reply = match user {
            Some(u) => self.cmd(&["AUTH", u, pass])?,
            None => self.cmd(&["AUTH", pass])?,
        };
        match reply {
            Resp::Error(e) => Err(format!("AUTH refused: {e}")),
            _ => Ok(()),
        }
    }

    /// The process that listens at the other end of a unix socket (SO_PEERCRED, unix(7)); None
    /// over TCP.
    pub fn peer_pid(&self) -> Option<i32> {
        use std::os::fd::AsRawFd;
        let Conn::Unix(s) = &self.r.get_ref().c else { return None };
        let mut c = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: c and len are valid out-parameters of the sizes given.
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut c as *mut libc::ucred).cast(), &mut len) };
        (r == 0 && c.pid > 0).then_some(c.pid)
    }

    /// Send one command and read its reply.
    pub fn cmd(&mut self, args: &[&str]) -> Result<Resp, String> {
        let mut out = format!("*{}\r\n", args.len());
        for a in args {
            out.push_str(&format!("${}\r\n{a}\r\n", a.len()));
        }
        self.r.get_mut().send(out.as_bytes())?;
        read_resp(&mut self.r, 0)
    }
}

/// A FastCGI request's name-value pairs, each length in one byte under 128, else four with the
/// high bit set (the FastCGI 1.0 specification, 3.4).
fn fcgi_pairs(params: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    let len = |b: &mut Vec<u8>, n: usize| {
        if n < 128 {
            b.push(n as u8);
        } else {
            b.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes());
        }
    };
    for (k, v) in params {
        len(&mut b, k.len());
        len(&mut b, v.len());
        b.extend_from_slice(k.as_bytes());
        b.extend_from_slice(v.as_bytes());
    }
    b
}

/// One FastCGI record: version 1, type, request id 1, the content, no padding.
fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
    let mut r = vec![1, kind, 0, 1, (content.len() >> 8) as u8, content.len() as u8, 0, 0];
    r.extend_from_slice(content);
    r
}

/// A FastCGI request to a responder (PHP-FPM's pool socket: a unix path or "host:port"): the
/// response's body, after the CGI headers. What `cgi-fcgi -bind -connect` does, without it.
pub fn fastcgi(target: &str, params: &[(&str, &str)]) -> Result<String, String> {
    let mut req = fcgi_record(1, &[0, 1, 0, 0, 0, 0, 0, 0]); // BEGIN_REQUEST, role RESPONDER, keep-conn off
    let pairs = fcgi_pairs(params);
    if pairs.len() > 65535 {
        return Err("parameters too long".into());
    }
    req.extend(fcgi_record(4, &pairs));
    req.extend(fcgi_record(4, &[])); // the end of PARAMS
    req.extend(fcgi_record(5, &[])); // an empty STDIN
    let mut c = Peer::connect(target)?;
    c.send(&req)?;
    // a record's header is eight bytes: read one by one, a reply in small records took seconds
    let mut c = BufReader::with_capacity(65536, c);
    let mut out = Vec::new();
    let mut err = Vec::new();
    loop {
        let mut h = [0u8; 8];
        if let Err(e) = c.read_exact(&mut h) {
            if c.get_ref().left == 0 {
                return Err(format!("{target}: reply too large"));
            }
            if e.kind() == std::io::ErrorKind::TimedOut && out.is_empty() {
                return Err(format!("{target}: {e}"));
            }
            break;
        }
        let len = u16::from_be_bytes([h[4], h[5]]) as usize + h[6] as usize;
        let mut body = vec![0u8; len];
        c.read_exact(&mut body).map_err(|e| format!("{target}: {e}"))?;
        body.truncate(u16::from_be_bytes([h[4], h[5]]) as usize);
        match h[1] {
            6 => out.extend_from_slice(&body), // STDOUT
            7 => err.extend_from_slice(&body), // STDERR
            3 => break,                        // END_REQUEST
            _ => {}
        }
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    if text.is_empty() && !err.is_empty() {
        return Err(String::from_utf8_lossy(&err).trim().to_string());
    }
    // CGI headers, a blank line, the body
    let (head, body) = text.split_once("\r\n\r\n").or_else(|| text.split_once("\n\n")).unwrap_or(("", text.as_str()));
    if let Some(st) = head.lines().find_map(|l| l.strip_prefix("Status: "))
        && !st.starts_with('2')
    {
        return Err(format!("{target}: {st}"));
    }
    Ok(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FastCGI: a long value's length takes four bytes; a real exchange with a responder thread
    /// that answers with headers and a body.
    #[test]
    fn fastcgi_exchange() {
        let long = "x".repeat(200);
        let p = fcgi_pairs(&[("A", "b"), ("Q", &long)]);
        assert_eq!(&p[..4], &[1, 1, b'A', b'b']);
        assert_eq!(&p[4..9], &[1, 0x80, 0, 0, 200]);
        let d = std::env::temp_dir().join(format!("cp-fcgi-{}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        let l = std::os::unix::net::UnixListener::bind(&d).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // read until the empty STDIN record
            let mut got = Vec::new();
            let mut b = [0u8; 4096];
            while !got.windows(8).any(|w| w == [1, 5, 0, 1, 0, 0, 0, 0]) {
                let n = s.read(&mut b).unwrap();
                got.extend_from_slice(&b[..n]);
            }
            let body = b"Content-type: application/json\r\n\r\n{\"pool\":\"www\"}";
            s.write_all(&fcgi_record(6, body)).unwrap();
            s.write_all(&fcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        });
        let r = fastcgi(&d.to_string_lossy(), &[("SCRIPT_NAME", "/status"), ("QUERY_STRING", "json")]).unwrap();
        assert_eq!(r, "{\"pool\":\"www\"}");
        let _ = std::fs::remove_file(&d);
    }

    #[test]
    fn resp_and_chunks() {
        let mut r = std::io::Cursor::new(b"*3\r\n$3\r\nfoo\r\n:42\r\n*2\r\n+OK\r\n$-1\r\n-ERR x\r\n".to_vec());
        assert_eq!(read_resp(&mut r, 0).unwrap(), Resp::Array(vec![Resp::Bulk(Some("foo".into())), Resp::Int(42), Resp::Array(vec![Resp::Simple("OK".into()), Resp::Bulk(None)])]));
        assert_eq!(read_resp(&mut r, 0).unwrap(), Resp::Error("ERR x".into()));
        assert_eq!(dechunk(b"5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n"), b"hello world");
        // a chunk that ends inside a character, one longer than what came, and a size that isn't
        assert_eq!(dechunk("1\r\n\u{e9}\r\n".as_bytes()), [0xc3]);
        assert_eq!(dechunk(b"1\r\n\xc3\r\n1\r\n\xa9\r\n0\r\n\r\n"), "\u{e9}".as_bytes());
        assert_eq!(dechunk(b"ffffffffffffffff\r\nab"), b"ab");
        assert!(dechunk("\u{e9}\r\nab".as_bytes()).is_empty());
        // a reply that starts with a character of several bytes, or ends before its line does
        for bad in ["\u{e9}\r\n", "", "\r\n", "$5\r\nab", "*2\r\n:1\r\n"] {
            assert!(read_resp(&mut std::io::Cursor::new(bad.as_bytes()), 0).is_err(), "{bad:?}");
        }
    }

    /// A one-shot local server: `f` gets the connection once a request came.
    fn serve(f: impl FnOnce(TcpStream) + Send + 'static) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.read(&mut [0u8; 4096]);
            f(s);
        });
        addr
    }

    /// A peer that never stops sending gets 8 MiB of memory at most, whoever reads it.
    #[test]
    fn floods_are_cut_off() {
        let flood = |start: &'static [u8], unit: &'static [u8]| {
            serve(move |mut s| {
                let _ = s.write_all(start);
                let b = unit.repeat(65536 / unit.len());
                while s.write_all(&b).is_ok() {}
            })
        };
        // one line without an end, an array without an end
        for (start, unit) in [(&b"+"[..], &b"A"[..]), (b"*9223372036854775807\r\n", b":1\r\n")] {
            let mut c = Redis::connect(&flood(start, unit)).unwrap();
            let got = c.cmd(&["INFO"]);
            assert!(match &got { Ok(Resp::Simple(t)) => t.len() as u64 <= CAP, r => r.is_err() }, "{:?}", got.map(|_| "an answer"));
            assert_eq!(c.r.get_ref().left, 0);
        }
        assert!(get(&flood(b"HTTP/1.0 200 OK\r\n\r\n", b"A"), "/").unwrap().body.len() as u64 <= CAP);
        assert!(tcp_until(&flood(b"", b"STAT a 1\r\n"), "stats\r\n", "END\r\n").unwrap().len() as u64 <= CAP);
        assert!(fastcgi(&flood(b"", &[1, 6, 0, 1, 0, 1, 0, 0, b'A']), &[("A", "b")]).unwrap_err().contains("too large"));
    }

    /// A peer that sends a byte now and then, so that no single read times out, is given up on
    /// when the reply's time is over.
    #[test]
    fn trickles_end() {
        let addr = serve(|mut s| while s.write_all(b"x").is_ok() { std::thread::sleep(Duration::from_millis(20)) });
        let mut p = Peer::connect(&addr).unwrap();
        p.send(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert!(p.until > Instant::now() + TIMEOUT, "a whole reply has more time than one read");
        p.until = Instant::now() + Duration::from_millis(300);
        let t = Instant::now();
        assert_eq!(p.read_to_end(&mut Vec::new()).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(t.elapsed() < TIMEOUT);
    }

    /// connect(2) to a unix socket nobody accepts on, its queue full, gives up too.
    #[test]
    fn a_full_unix_socket_times_out() {
        use std::os::fd::AsRawFd;
        let d = std::env::temp_dir().join(format!("cp-full-{}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        let l = std::os::unix::net::UnixListener::bind(&d).unwrap();
        // SAFETY: l is a listening socket; listen(2) again only sets the length of its queue.
        assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
        let path = d.to_string_lossy();
        let mut held = Vec::new();
        let e = loop {
            match unix_stream(&path, Duration::from_millis(100)) {
                Ok(s) => held.push(s),
                Err(e) => break e,
            }
            assert!(held.len() < 10);
        };
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{e}");
        let _ = std::fs::remove_file(&d);
        assert!(unix_stream(&format!("/tmp/{}", "x".repeat(200)), TIMEOUT).is_err());
    }

    /// A real local HTTP exchange: a one-shot server thread.
    #[test]
    fn http_get_local() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&b[..n]),
                }
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nActive connections: 1 \n").unwrap();
        });
        let h = get(&addr, "/nginx_status").unwrap();
        assert_eq!((h.status, h.body.as_str()), (200, "Active connections: 1 \n"));
    }
}
