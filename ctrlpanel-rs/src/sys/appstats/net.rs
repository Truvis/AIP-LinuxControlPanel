// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The small network clients the app readers talk through, so no child process ever holds a
//! password and no tool (curl, socat, redis-cli) needs to be installed: an HTTP/1.0 GET to a
//! local status page, one command over a unix or TCP socket (HAProxy's stats socket,
//! memcached's `stats`), and the Redis protocol (RESP) with AUTH.
//!
//! Everything has a 3-second timeout and a size cap: a status page that hangs or floods must
//! not hang or exhaust the panel.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// How long a connect, a read or a write may take.
pub const TIMEOUT: Duration = Duration::from_secs(3);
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
    s.set_read_timeout(Some(TIMEOUT)).ok();
    s.set_write_timeout(Some(TIMEOUT)).ok();
    Ok(s)
}

/// A chunked body (RFC 9112 7.1) put back together; a server may chunk even an HTTP/1.0 reply.
fn dechunk(b: &str) -> String {
    let mut out = String::new();
    let mut rest = b;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(n) = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16) else { break };
        if n == 0 || after.len() < n {
            out.push_str(&after[..n.min(after.len())]);
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].strip_prefix("\r\n").unwrap_or(&after[n..]);
    }
    out
}

/// GET `path` from a local server: HTTP/1.0, so the server closes when done.
pub fn get(addr: &str, path: &str) -> Result<Http, String> {
    let mut s = tcp(addr)?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: {addr}\r\nUser-Agent: ctrlpanel\r\nAccept: */*\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    // read to the end; a reset after the reply came (a server closing with our request partly
    // unread) keeps what arrived
    let mut raw = Vec::new();
    let mut buf = [0u8; 65536];
    while (raw.len() as u64) < CAP {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => break,
            Err(e) => return Err(format!("{addr}{path}: {e}")),
        }
    }
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).ok_or_else(|| format!("{addr}{path}: not an HTTP reply"))?;
    let chunked = head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    Ok(Http { status, body: if chunked { dechunk(body) } else { body.to_string() } })
}

/// Send one line to a unix socket and read the reply until the other end closes (HAProxy's
/// stats socket answers one command and closes).
pub fn unix(path: &str, line: &str) -> Result<String, String> {
    let mut s = UnixStream::connect(path).map_err(|e| format!("{path}: {e}"))?;
    s.set_read_timeout(Some(TIMEOUT)).ok();
    s.set_write_timeout(Some(TIMEOUT)).ok();
    s.write_all(format!("{line}\n").as_bytes()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.take(CAP).read_to_end(&mut out).map_err(|e| format!("{path}: {e}"))?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Send a command over TCP and read until the reply ends with `end` (memcached's "END\r\n").
pub fn tcp_until(addr: &str, cmd: &str, end: &str) -> Result<String, String> {
    let mut s = tcp(addr)?;
    s.write_all(cmd.as_bytes()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    while !out.ends_with(end.as_bytes()) && (out.len() as u64) < CAP {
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

/// A stream to Redis: TCP or a unix socket.
enum Conn {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Read for Conn {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.read(b),
            Conn::Unix(s) => s.read(b),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Tcp(s) => s.write(b),
            Conn::Unix(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Tcp(s) => s.flush(),
            Conn::Unix(s) => s.flush(),
        }
    }
}

/// A Redis connection.
pub struct Redis {
    r: BufReader<Conn>,
}

/// One RESP value from the stream; arrays nest (CLIENT LIST is a bulk string, SLOWLOG GET an
/// array of arrays).
fn read_resp(r: &mut impl BufRead, depth: u32) -> Result<Resp, String> {
    if depth > 8 {
        return Err("reply nested too deep".into());
    }
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    let line = line.trim_end_matches(['\r', '\n']);
    let (t, rest) = line.split_at(line.len().min(1));
    let n = || rest.parse::<i64>().map_err(|_| format!("bad reply: {}", crate::util::ellipsize(line, 40)));
    match t {
        "+" => Ok(Resp::Simple(rest.into())),
        "-" => Ok(Resp::Error(rest.into())),
        ":" => Ok(Resp::Int(n()?)),
        "$" => {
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
        "*" => {
            let len = n()?;
            (0..len.max(0)).map(|_| read_resp(r, depth + 1)).collect::<Result<Vec<_>, _>>().map(Resp::Array)
        }
        _ => Err("not a Redis reply".into()),
    }
}

impl Redis {
    /// Connect to `target`: a unix socket path (starting with /) or "host:port"; then AUTH when
    /// a password is given (with a user name for an ACL user). The password goes over the
    /// socket only.
    pub fn connect(target: &str, user: Option<&str>, pass: Option<&str>) -> Result<Redis, String> {
        let c = if target.starts_with('/') {
            let s = UnixStream::connect(target).map_err(|e| format!("{target}: {e}"))?;
            s.set_read_timeout(Some(TIMEOUT)).ok();
            s.set_write_timeout(Some(TIMEOUT)).ok();
            Conn::Unix(s)
        } else {
            Conn::Tcp(tcp(target)?)
        };
        let mut r = Redis { r: BufReader::new(c) };
        if let Some(p) = pass {
            let reply = match user {
                Some(u) => r.cmd(&["AUTH", u, p])?,
                None => r.cmd(&["AUTH", p])?,
            };
            if let Resp::Error(e) = reply {
                return Err(format!("AUTH refused: {e}"));
            }
        }
        Ok(r)
    }

    /// Send one command and read its reply.
    pub fn cmd(&mut self, args: &[&str]) -> Result<Resp, String> {
        let mut out = format!("*{}\r\n", args.len());
        for a in args {
            out.push_str(&format!("${}\r\n{a}\r\n", a.len()));
        }
        self.r.get_mut().write_all(out.as_bytes()).map_err(|e| e.to_string())?;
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
    let mut c = if target.starts_with('/') {
        let s = UnixStream::connect(target).map_err(|e| format!("{target}: {e}"))?;
        s.set_read_timeout(Some(TIMEOUT)).ok();
        s.set_write_timeout(Some(TIMEOUT)).ok();
        Conn::Unix(s)
    } else {
        Conn::Tcp(tcp(target)?)
    };
    c.write_all(&req).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    loop {
        let mut h = [0u8; 8];
        if c.read_exact(&mut h).is_err() {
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
        if out.len() as u64 > CAP {
            return Err("reply too large".into());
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
        assert_eq!(dechunk("5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n"), "hello world");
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
