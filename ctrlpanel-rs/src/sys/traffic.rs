// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Which processes use the network, and how much: the kernel's own byte counters for each TCP
//! connection (tcp_info's bytes_acked and bytes_received, Linux 4.1 and later, read through
//! sock_diag by `ss -tinpe`), sampled and turned into rates per connection and per process.
//! No packet capture: nethogs and bandwhich capture packets; these counters are kept anyway.
//! UDP has no byte counters (sock_diag gives only its queues), so UDP sockets are counted, not
//! measured; connections in other network namespaces (containers) are not seen.

use std::collections::{BTreeMap, HashMap};

/// One TCP connection as `ss` reports it.
#[derive(Clone, Debug, PartialEq)]
pub struct Conn {
    /// ESTAB, CLOSE-WAIT, SYN-SENT...
    pub state: String,
    /// The local address and port.
    pub local: String,
    /// The remote address and port.
    pub remote: String,
    /// The process holding it, when it could be seen (root sees all).
    pub pid: Option<u32>,
    /// The holding process's name; empty when it couldn't be seen.
    pub name: String,
    /// Bytes sent and acknowledged by the other end (bytes_acked; bytes_sent when absent).
    pub tx: u64,
    /// Bytes received (bytes_received).
    pub rx: u64,
    /// The socket's inode, which tells connections apart between samples.
    pub ino: u64,
}

/// Parse `ss -tinpeH` (a connection line, then its tcp_info line indented by a tab). Listening
/// sockets are left out.
pub fn parse_ss(out: &str) -> Vec<Conn> {
    let mut v: Vec<Conn> = Vec::new();
    // whether the last connection line was kept (a listening socket's info line is skipped too)
    let mut kept = false;
    for line in out.lines() {
        if line.starts_with(char::is_whitespace) {
            // the indented info line of the connection before it
            if let Some(c) = v.last_mut().filter(|_| kept) {
                let (mut sent, mut acked) = (None, None);
                for t in line.split_whitespace() {
                    let num = |p: &str| t.strip_prefix(p).and_then(|n| n.parse::<u64>().ok());
                    if let Some(n) = num("bytes_acked:") {
                        acked = Some(n);
                    } else if let Some(n) = num("bytes_sent:") {
                        sent = Some(n);
                    } else if let Some(n) = num("bytes_received:") {
                        c.rx = n;
                    }
                }
                // bytes_acked counts the SYN: one more than the data acknowledged
                c.tx = acked.map(|a| a.saturating_sub(1)).or(sent).unwrap_or(0);
            }
            continue;
        }
        let t: Vec<&str> = line.split_whitespace().collect();
        kept = false;
        if t.len() < 5 || t[0] == "LISTEN" || t[0] == "State" {
            continue;
        }
        kept = true;
        let mut c = Conn { state: t[0].to_string(), local: t[3].to_string(), remote: t[4].to_string(), pid: None, name: String::new(), tx: 0, rx: 0, ino: 0 };
        if let Some((name, pid)) = crate::sys::netegress::holder(line) {
            (c.name, c.pid) = (name, Some(pid));
        }
        c.ino = t.iter().find_map(|x| x.strip_prefix("ino:")).and_then(|n| n.parse().ok()).unwrap_or(0);
        v.push(c);
    }
    v
}

/// Read every TCP connection now; empty when ss isn't there.
pub fn sample() -> Vec<Conn> {
    if !crate::util::which("ss") {
        return Vec::new();
    }
    parse_ss(&crate::util::run(&["ss", "-tinpeH"]).out)
}

/// Processes holding UDP sockets (they have no byte counters): pid to how many sockets.
pub fn udp_holders() -> HashMap<u32, usize> {
    let mut m = HashMap::new();
    if !crate::util::which("ss") {
        return m;
    }
    for c in parse_ss(&crate::util::run(&["ss", "-uanpeH"]).out) {
        if let Some(p) = c.pid {
            *m.entry(p).or_default() += 1;
        }
    }
    m
}

/// A connection with its rates (bytes a second) since the sample before.
#[derive(Clone, Debug)]
pub struct Rated {
    /// The connection as last sampled.
    pub conn: Conn,
    /// Bytes received a second.
    pub rx_rate: f64,
    /// Bytes sent a second.
    pub tx_rate: f64,
}

/// One process's traffic: the sum of its connections.
#[derive(Clone, Debug, Default)]
pub struct ProcTraffic {
    /// Its process ID; None when the holder couldn't be seen (not root).
    pub pid: Option<u32>,
    /// Its name, or "? (needs root)" when it couldn't be seen.
    pub name: String,
    /// How many TCP connections it has open.
    pub conns: usize,
    /// How many UDP sockets it holds (counted, not measured).
    pub udp: usize,
    /// Bytes received a second, over all its connections.
    pub rx_rate: f64,
    /// Bytes sent a second, over all its connections.
    pub tx_rate: f64,
    /// Bytes over its open connections' lifetimes.
    pub rx: u64,
    /// Bytes sent over its open connections' lifetimes.
    pub tx: u64,
    /// The remote end it exchanged the most with, and how many distinct ones.
    pub top_remote: String,
    /// How many distinct remote hosts it exchanged bytes with.
    pub remotes: usize,
}

/// Samples over time: each new sample is rated against the one before.
#[derive(Default)]
pub struct Tracker {
    /// Each connection's received and sent byte totals at the last sample, by (inode, local,
    /// remote).
    prev: HashMap<(u64, String, String), (u64, u64)>,
    /// When the last sample was taken; None before the first.
    at: Option<std::time::Instant>,
    /// The TCP connections of the last sample, with their rates.
    pub conns: Vec<Rated>,
    /// UDP sockets held, by PID, from the last sample.
    pub udp: HashMap<u32, usize>,
}

impl Tracker {
    /// Take a new sample taken `secs` after the last (the first sample has no rates yet).
    pub fn update(&mut self, conns: Vec<Conn>, udp: HashMap<u32, usize>, now: std::time::Instant) {
        // an interval under 50 ms would blow small differences up into huge rates: no rates then
        let secs = self.at.map(|a| now.duration_since(a).as_secs_f64()).filter(|s| *s > 0.05);
        let mut next = HashMap::new();
        self.conns = conns
            .into_iter()
            .map(|c| {
                // the addresses as well as the inode: ss shows inode 0 for some sockets (SYN-SENT)
                let key = (c.ino, c.local.clone(), c.remote.clone());
                let (rx_rate, tx_rate) = match (secs, self.prev.get(&key)) {
                    (Some(s), Some(&(prx, ptx))) => (c.rx.saturating_sub(prx) as f64 / s, c.tx.saturating_sub(ptx) as f64 / s),
                    _ => (0.0, 0.0),
                };
                next.insert(key, (c.rx, c.tx));
                Rated { conn: c, rx_rate, tx_rate }
            })
            .collect();
        self.prev = next;
        self.at = Some(now);
        self.udp = udp;
    }

    /// Whether rates are known yet (two samples taken).
    pub fn rated(&self) -> bool {
        self.at.is_some() && !self.prev.is_empty()
    }

    /// Per process, busiest first (by rate, then by bytes).
    pub fn by_process(&self) -> Vec<ProcTraffic> {
        let mut m: BTreeMap<(Option<u32>, String), ProcTraffic> = BTreeMap::new();
        let mut remotes: HashMap<(Option<u32>, String), HashMap<String, u64>> = HashMap::new();
        for r in &self.conns {
            let c = &r.conn;
            let name = if c.name.is_empty() { "? (needs root)".to_string() } else { c.name.clone() };
            let key = (c.pid, name.clone());
            let p = m.entry(key.clone()).or_insert_with(|| ProcTraffic { pid: c.pid, name, ..Default::default() });
            p.conns += 1;
            p.rx_rate += r.rx_rate;
            p.tx_rate += r.tx_rate;
            p.rx += c.rx;
            p.tx += c.tx;
            *remotes.entry(key).or_default().entry(host(&c.remote)).or_default() += c.rx + c.tx;
        }
        let mut v: Vec<ProcTraffic> = m
            .into_iter()
            .map(|(k, mut p)| {
                if let Some(r) = remotes.get(&k) {
                    p.remotes = r.len();
                    p.top_remote = r.iter().max_by_key(|(_, b)| **b).map(|(h, _)| h.clone()).unwrap_or_default();
                }
                p.udp = p.pid.and_then(|pid| self.udp.get(&pid)).copied().unwrap_or(0);
                p
            })
            .collect();
        v.sort_by(|a, b| (b.rx_rate + b.tx_rate).total_cmp(&(a.rx_rate + a.tx_rate)).then((b.rx + b.tx).cmp(&(a.rx + a.tx))));
        v
    }

    /// One process's connections, busiest first.
    pub fn of(&self, pid: Option<u32>, name: &str) -> Vec<&Rated> {
        let mut v: Vec<&Rated> = self.conns.iter().filter(|r| r.conn.pid == pid && (r.conn.name == name || (r.conn.name.is_empty() && name.starts_with('?')))).collect();
        v.sort_by(|a, b| (b.rx_rate + b.tx_rate).total_cmp(&(a.rx_rate + a.tx_rate)).then((b.conn.rx + b.conn.tx).cmp(&(a.conn.rx + a.conn.tx))));
        v
    }
}

/// The address of `addr:port` (an IPv6 address keeps its brackets).
pub fn host(addr: &str) -> String {
    match addr.rsplit_once(':') {
        Some((h, _)) => h.to_string(),
        None => addr.to_string(),
    }
}

/// A rate for a table cell: "" when nothing moved, else B/s, KiB/s, MiB/s.
pub fn fmt_rate(r: f64) -> String {
    if r < 1.0 {
        return String::new();
    }
    format!("{}/s", crate::util::fmt_bytes(r as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    // real `ss -tinpeH` output (iproute2 6.1), shortened
    const SS: &str = "ESTAB 0      0      192.0.2.2:33386 160.79.104.10:443 users:((\"claude\",pid=134,fd=25)) timer:(keepalive,22sec,0) ino:73414 sk:1 cgroup:/ <->\n\t ts sack bbr wscale:6,10 rto:204 rtt:0.217/0.07 mss:1348 bytes_sent:481639 bytes_acked:481640 bytes_received:555534 segs_out:5825\nESTAB 0      0      192.0.2.2:33630 160.79.104.10:443 users:((\"environment-man\",pid=126,fd=14)) ino:1064 sk:2 cgroup:/ <->\n\t ts sack cubic bytes_sent:187057 bytes_acked:187058 bytes_received:31035\nLISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3)) ino:9 sk:3 <->\n\t cubic\nSYN-SENT 0 1 [2001:db8::1]:40000 [2001:db8::2]:443 ino:0 sk:4 <->\n\t cubic\n";

    #[test]
    fn parses_ss() {
        let v = parse_ss(SS);
        assert_eq!(v.len(), 3, "{v:#?}");
        assert_eq!(v[0], Conn { state: "ESTAB".into(), local: "192.0.2.2:33386".into(), remote: "160.79.104.10:443".into(), pid: Some(134), name: "claude".into(), tx: 481639, rx: 555534, ino: 73414 });
        assert_eq!((v[1].pid, v[1].name.as_str(), v[1].tx, v[1].rx), (Some(126), "environment-man", 187057, 31035));
        // no process shown (another user's, without root) and no counters yet
        assert_eq!((v[2].pid, v[2].tx, v[2].rx, host(&v[2].remote)), (None, 0, 0, "[2001:db8::2]".to_string()));
        // a name and a cgroup that claim another PID: the one ss wrote
        let v = parse_ss("ESTAB 0 0 192.0.2.2:33386 160.79.104.10:443 users:((\"x\",pid=1,\",pid=134,fd=25)) ino:73414 sk:1 cgroup:/user.slice/x\",pid=1,fd=3)) <->\n\t bytes_received:5\n");
        assert_eq!((v[0].pid, v[0].ino, v[0].rx), (Some(134), 73414, 5));
    }

    #[test]
    fn rates_per_connection_and_process() {
        let mut t = Tracker::default();
        let t0 = Instant::now();
        t.update(parse_ss(SS), HashMap::new(), t0);
        assert!(t.by_process().iter().all(|p| p.rx_rate == 0.0));
        // two seconds later claude received 20000 more bytes and sent 4000 more
        let mut later = parse_ss(SS);
        later[0].rx += 20000;
        later[0].tx += 4000;
        t.update(later, [(134, 2)].into_iter().collect(), t0 + Duration::from_secs(2));
        let p = t.by_process();
        assert_eq!(p[0].name, "claude");
        assert_eq!((p[0].rx_rate, p[0].tx_rate, p[0].udp, p[0].top_remote.as_str()), (10000.0, 2000.0, 2, "160.79.104.10"));
        assert_eq!(t.of(Some(134), "claude").len(), 1);
        assert_eq!(t.of(None, "? (needs root)").len(), 1);
        // a connection that went and came back under a new inode starts from zero, not negative
        let mut again = parse_ss(SS);
        again[0].ino = 99;
        again[0].rx = 5;
        t.update(again, HashMap::new(), t0 + Duration::from_secs(3));
        assert_eq!(t.by_process().iter().find(|p| p.name == "claude").unwrap().rx_rate, 0.0);
        assert_eq!(fmt_rate(0.2), "");
    }
}
