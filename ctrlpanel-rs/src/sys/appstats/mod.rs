// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Apps › Activity: what each server app is doing right now, read the way its own tools read
//! it, with what that means and what can be done about it.
//!
//! Every app gets the generic layer: CPU, memory, I/O and tasks from its units' cgroups
//! (cgroup v2: cpu.stat, memory.current, io.stat, pids.current), its open TCP connections by
//! listening port and by client, and, for apps without a reader of their own, a Prometheus or
//! OpenMetrics page found on its own listening ports. Known apps add their own reader:
//!
//! | App | Read from | Without a password |
//! |---|---|---|
//! | nginx | stub_status (found in `nginx -T`, or offered as a local-only page), the access log | yes |
//! | Apache | mod_status `?auto` on its own port (Debian ships it; offered on RHEL), the access log | yes |
//! | HAProxy | the stats socket (`show info`, `show stat`) | yes |
//! | MariaDB / MySQL | `SHOW GLOBAL STATUS`, the process list, replica status | root's unix socket, or root's ~/.my.cnf, or /etc/mysql/debian.cnf by path |
//! | PostgreSQL | pg_stat_database, pg_stat_activity, settings | peer login as postgres |
//! | Redis / Valkey | INFO, SLOWLOG over the Redis protocol | requirepass from its config, kept in memory, sent over the socket only |
//! | Memcached | `stats` | yes |
//! | Postfix | `postqueue -j` | yes |
//! | Dovecot | `doveadm who` | yes |
//! | Unbound | `unbound-control stats_noreset` | yes (the control socket) |
//! | BIND | `rndc status` | yes (rndc.key) |
//! | fail2ban | `fail2ban-client status` | yes |
//! | Squid | the cache manager's counters and info pages | yes (localhost manager access is Squid's default) |
//! | PHP-FPM | each pool's status page over FastCGI on the pool's own socket (offered where off) | yes |
//! | Exim | `exim -bp` | yes |
//! | Varnish | `varnishstat -j`, `varnishadm backend.list` | yes (/etc/varnish/secret, root only) |
//! | Samba | `smbstatus -j` (or its tables before 4.16) | yes |
//! | CUPS | `lpstat -o`, `-p`, `-a` | yes |
//! | RabbitMQ | `rabbitmqctl list_queues`, `list_connections`, `rabbitmq-diagnostics alarms` | yes (the Erlang cookie, root only) |
//!
//! Counters are turned into rates between two reads; a counter that goes down was reset
//! (a restart, FLUSH STATUS, CONFIG RESETSTAT, `unbound-control stats`) and gives no rate for
//! that interval. Insights compare a figure with a threshold that rises at one value and clears
//! at a lower one (hysteresis, as Netdata's alerts do), and say where the threshold comes from:
//! the defaults of Netdata, Datadog, Zabbix, Elastic, Percona PMM or Checkmk, or "no common
//! default" where none of them sets one.

pub mod db;
pub mod mail;
pub mod net;
pub mod php;
pub mod prom;
pub mod proxy;
pub mod svc;
pub mod web;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Serialize;

use crate::sys::apps::App;

/// A counter only goes up (a rate is worked out from two reads); a gauge is a value now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Counter,
    Gauge,
}

/// How bad something is, best first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Ok,
    Note,
    Warn,
    Crit,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Note => "note",
            Level::Warn => "warn",
            Level::Crit => "CRIT",
        }
    }
}

/// One figure as the app reports it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Metric {
    /// Stable key: "requests", "Threads_connected".
    pub key: String,
    pub value: f64,
    pub kind: Kind,
}

/// A headline figure for the top of the view, with its history kept for a sparkline.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Signal {
    /// History key.
    pub key: String,
    pub label: String,
    /// The number the sparkline plots.
    pub value: f64,
    /// How it is shown: "42.0/s", "3 of 151".
    pub text: String,
    pub level: Level,
}

/// A table: sessions, queries, servers, the queue, top paths.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct List {
    pub id: String,
    pub title: String,
    pub cols: Vec<String>,
    pub rows: Vec<Row>,
}

/// A table row: the key actions use (a process-list id, a queue id, backend/server), its cells.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Row {
    pub key: String,
    pub cells: Vec<String>,
    pub level: Level,
}

/// Something the app could be set up to show, and what turning it on costs.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Offer {
    pub id: String,
    pub what: String,
    /// "reload", "restart": what applying it does to the app.
    pub cost: String,
}

/// A figure judged against a threshold; the reader states the figure and the rule, the engine
/// applies hysteresis across reads.
#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    pub id: String,
    pub value: f64,
    /// What it is, with the value: "connections at 85% of max_connections (128 of 151)".
    pub what: String,
    /// Raise and clear points for warn and critical, on the value's own scale.
    pub warn: Option<(f64, f64)>,
    pub crit: Option<(f64, f64)>,
    /// True where a lower value is worse (a hit ratio).
    pub lower_worse: bool,
    /// The thresholds and where they come from.
    pub rule: String,
    /// What it means and what to do.
    pub why: String,
}

impl Check {
    /// A higher-is-worse check.
    pub fn new(id: &str, value: f64, what: impl Into<String>, rule: &str, why: &str) -> Check {
        Check { id: id.into(), value, what: what.into(), warn: None, crit: None, lower_worse: false, rule: rule.into(), why: why.into() }
    }
    pub fn warn(mut self, raise: f64, clear: f64) -> Check {
        self.warn = Some((raise, clear));
        self
    }
    pub fn crit(mut self, raise: f64, clear: f64) -> Check {
        self.crit = Some((raise, clear));
        self
    }
    pub fn lower(mut self) -> Check {
        self.lower_worse = true;
        self
    }
}

/// A judged check.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Insight {
    pub id: String,
    pub level: Level,
    pub what: String,
    pub rule: String,
    pub why: String,
}

/// One read of one app.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Sample {
    pub app: String,
    /// Seconds since 1970, with fractions.
    pub at: f64,
    /// Where each part came from: "stub_status at http://127.0.0.1:8091/nginx_status".
    pub sources: Vec<String>,
    pub signals: Vec<Signal>,
    pub metrics: Vec<Metric>,
    pub lists: Vec<List>,
    pub offers: Vec<Offer>,
    pub errors: Vec<String>,
    pub insights: Vec<Insight>,
    #[serde(skip)]
    pub checks: Vec<Check>,
}

impl Sample {
    pub fn counter(&mut self, key: &str, v: f64) {
        self.metrics.push(Metric { key: key.into(), value: v, kind: Kind::Counter });
    }
    pub fn gauge(&mut self, key: &str, v: f64) {
        self.metrics.push(Metric { key: key.into(), value: v, kind: Kind::Gauge });
    }
    pub fn get(&self, key: &str) -> Option<f64> {
        self.metrics.iter().find(|m| m.key == key).map(|m| m.value)
    }
    pub fn signal(&mut self, key: &str, label: &str, value: f64, text: impl Into<String>) {
        self.signals.push(Signal { key: key.into(), label: label.into(), value, text: text.into(), level: Level::Ok });
    }
    pub fn list(&mut self, id: &str, title: &str, cols: &[&str], rows: Vec<Row>) {
        self.lists.push(List { id: id.into(), title: title.into(), cols: cols.iter().map(|c| c.to_string()).collect(), rows });
    }
    pub fn offer(&mut self, id: &str, what: impl Into<String>, cost: &str) {
        self.offers.push(Offer { id: id.into(), what: what.into(), cost: cost.into() });
    }
    /// The worst insight.
    pub fn level(&self) -> Level {
        self.insights.iter().map(|i| i.level).max().unwrap_or(Level::Ok)
    }
}

/// A row from cells.
pub fn row(key: impl Into<String>, cells: Vec<String>) -> Row {
    Row { key: key.into(), cells, level: Level::Ok }
}

/// What is kept between reads of one app: the last read (for rates), the insights' levels (for
/// hysteresis), sparkline history, what was found once (status page, socket, how to log in),
/// the access logs' read positions and recent hits, and credentials given in the panel.
#[derive(Default)]
pub struct Session {
    pub prev: Option<Sample>,
    pub levels: BTreeMap<String, Level>,
    pub history: BTreeMap<String, VecDeque<f64>>,
    /// Found once: endpoint addresses, socket paths, the login that worked ("" = none found).
    pub found: BTreeMap<String, String>,
    /// When `found` was filled (seconds since 1970); refreshed every 5 minutes.
    pub found_at: f64,
    pub logs: Vec<web::LogTail>,
    pub hits: VecDeque<web::Hit>,
    /// Listening TCP ports of the app, and when they were read.
    pub ports: Vec<(String, u16)>,
    pub ports_at: f64,
    /// A user name and password given in the panel for this app; memory only.
    pub login: Option<(String, String)>,
}

impl Session {
    /// The rate of a counter since the last read: None on the first read, or when it went down
    /// (it was reset).
    pub fn rate(&self, key: &str, now_v: f64, now: f64) -> Option<f64> {
        let p = self.prev.as_ref()?;
        let old = p.get(key)?;
        let dt = now - p.at;
        (dt > 0.05 && now_v >= old).then(|| (now_v - old) / dt)
    }

    /// The change of a counter since the last read (None as for `rate`).
    pub fn delta(&self, key: &str, now_v: f64) -> Option<f64> {
        let old = self.prev.as_ref()?.get(key)?;
        (now_v >= old).then_some(now_v - old)
    }

    /// Something found once, or found again after 5 minutes.
    pub fn stale(&self, now: f64) -> bool {
        now - self.found_at > 300.0
    }
}

/// Seconds since 1970 with fractions.
pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// Read the app once and judge it. `s` carries state between reads.
pub fn read(app: &App, s: &mut Session) -> Sample {
    let mut x = Sample { app: app.id.clone(), at: now(), ..Default::default() };
    if s.stale(x.at) {
        s.found.clear();
        s.found_at = x.at;
    }
    generic(app, s, &mut x);
    match app.id.as_str() {
        "nginx" => web::nginx(app, s, &mut x),
        "apache2" | "httpd" => web::apache(app, s, &mut x),
        "haproxy" => proxy::haproxy(s, &mut x),
        "squid" => proxy::squid(s, &mut x),
        "mariadb" => db::mysql(s, &mut x),
        "postgresql" => db::postgres(app, s, &mut x),
        "redis" => db::redis(app, s, &mut x),
        "memcached" => db::memcached(s, &mut x),
        "postfix" => mail::postfix(s, &mut x),
        "dovecot" => mail::dovecot(&mut x),
        "unbound" => mail::unbound(s, &mut x),
        "named" => mail::bind(&mut x),
        "fail2ban" => mail::fail2ban(&mut x),
        "php-fpm" => php::php_fpm(s, &mut x),
        "exim" => mail::exim(&mut x),
        "varnish" => proxy::varnish(app, s, &mut x),
        "samba" => svc::samba(&mut x),
        "cups" => svc::cups(&mut x),
        "rabbitmq" => svc::rabbitmq(s, &mut x),
        _ => prom::probe(app, s, &mut x),
    }
    judge(s, &mut x);
    clean(&mut x);
    for sig in &x.signals {
        let h = s.history.entry(sig.key.clone()).or_default();
        h.push_back(sig.value);
        while h.len() > 120 {
            h.pop_front();
        }
    }
    let mut keep = x.clone();
    keep.lists.clear();
    s.prev = Some(keep);
    x
}

/// Strip control characters from everything a reader brought back: request paths, query texts
/// and Redis command arguments come from clients, and an escape sequence in one must not reach
/// the terminal.
fn clean(x: &mut Sample) {
    let c = |v: &mut String| *v = crate::util::sanitize(v);
    x.lists.iter_mut().flat_map(|l| l.rows.iter_mut()).for_each(|r| {
        c(&mut r.key);
        r.cells.iter_mut().for_each(c);
    });
    x.signals.iter_mut().for_each(|g| c(&mut g.text));
    x.insights.iter_mut().for_each(|i| {
        c(&mut i.what);
        // some quote the app: a replica's last error is the source server's text
        c(&mut i.why);
    });
    x.errors.iter_mut().for_each(c);
    x.sources.iter_mut().for_each(c);
}

/// Apply the checks with hysteresis: a level holds until the value passes its clear point.
pub fn judge(s: &mut Session, x: &mut Sample) {
    let mut seen = BTreeSet::new();
    for c in std::mem::take(&mut x.checks) {
        let before = s.levels.get(&c.id).copied().unwrap_or(Level::Ok);
        let past = |t: f64| if c.lower_worse { c.value <= t } else { c.value >= t };
        let level = match (c.warn, c.crit) {
            (_, Some((raise, _))) if past(raise) => Level::Crit,
            (_, Some((_, clear))) if before == Level::Crit && past(clear) => Level::Crit,
            (Some((raise, _)), _) if past(raise) => Level::Warn,
            (Some((_, clear)), _) if before >= Level::Warn && past(clear) => Level::Warn,
            _ => Level::Ok,
        };
        s.levels.insert(c.id.clone(), level);
        seen.insert(c.id.clone());
        x.insights.push(Insight { id: c.id, level, what: c.what, rule: c.rule, why: c.why });
    }
    s.levels.retain(|k, _| seen.contains(k));
    x.insights.sort_by_key(|i| std::cmp::Reverse(i.level));
    // a signal takes the level of the insight with its key
    for sig in &mut x.signals {
        if let Some(i) = x.insights.iter().find(|i| i.id == sig.key) {
            sig.level = i.level;
        }
    }
}

/// A count for people: 1234567 → "1.2M".
pub fn short(v: f64) -> String {
    let a = v.abs();
    if a >= 1e9 {
        format!("{:.1}G", v / 1e9)
    } else if a >= 1e6 {
        format!("{:.1}M", v / 1e6)
    } else if a >= 1e4 {
        format!("{:.1}k", v / 1e3)
    } else if a.fract() == 0.0 || a >= 100.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

/// HH:MM:SS (UTC) of a time.
pub fn clock(t: f64) -> String {
    let s = (t as i64).rem_euclid(86400);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// An age in seconds for people: "45 s", "12 min", "3 h", "2 d".
pub fn age(secs: f64) -> String {
    match secs.max(0.0) as u64 {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min", s / 60),
        s if s < 172_800 => format!("{} h", s / 3600),
        s => format!("{} d", s / 86400),
    }
}

/// A rate for people: "42.0/s", "-" before the second read.
pub fn per_s(r: Option<f64>) -> String {
    r.map_or("-".into(), |r| if r < 10.0 { format!("{r:.1}/s") } else { format!("{}/s", short(r)) })
}

// ------------------------------------------------------------------------------- generic

/// The app's listening TCP ports, read again every minute (it walks the app's processes' fds).
pub fn ports(app: &App, s: &mut Session) -> Vec<(String, u16)> {
    let t = now();
    if t - s.ports_at > 60.0 || s.ports.is_empty() {
        s.ports = crate::sys::apps::ports(app)
            .iter()
            .filter(|p| p.starts_with("tcp"))
            .filter_map(|p| {
                let addr = p.split_whitespace().nth(1)?;
                let (host, port) = addr.rsplit_once(':')?;
                Some((host.trim_matches(['[', ']']).to_string(), port.parse().ok()?))
            })
            .collect();
        s.ports.sort();
        s.ports.dedup();
        s.ports_at = t;
    }
    s.ports.clone()
}

/// A local address to reach a listening socket: its own address, or loopback where it listens
/// on every address.
pub fn local(host: &str, port: u16) -> String {
    match host {
        "0.0.0.0" | "*" | "" => format!("127.0.0.1:{port}"),
        "::" => format!("[::1]:{port}"),
        h if h.contains(':') => format!("[{h}]:{port}"),
        h => format!("{h}:{port}"),
    }
}

/// CPU, memory, I/O and tasks from the units' cgroups; TCP connections by port and client.
fn generic(app: &App, s: &mut Session, x: &mut Sample) {
    let root = "/sys/fs/cgroup";
    let (mut cpu, mut mem, mut rd, mut wr, mut pids, mut any) = (0.0, 0.0, 0.0, 0.0, 0.0, false);
    // where the memory or io controller isn't enabled for the unit (a container's own systemd),
    // the processes' own figures stand in: RSS from statm, read_bytes and write_bytes from io
    let (mut mem_proc, mut io_proc) = (false, false);
    for u in app.units.iter().filter(|u| !u.cgroup.is_empty()) {
        let d = format!("{root}{}", u.cgroup);
        let Ok(stat) = std::fs::read_to_string(format!("{d}/cpu.stat")) else { continue };
        any = true;
        cpu += parse_kv_ws(&stat).get("usage_usec").copied().unwrap_or(0.0);
        pids += crate::util::read(&format!("{d}/pids.current")).trim().parse::<f64>().unwrap_or(0.0);
        let procs = cgroup_pids(&d, 0);
        match std::fs::read_to_string(format!("{d}/memory.current")).ok().and_then(|v| v.trim().parse::<f64>().ok()) {
            Some(m) => mem += m,
            None => {
                mem_proc = true;
                // SAFETY: sysconf with a valid name only reads a value
                let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as f64;
                mem += procs.iter().filter_map(|p| crate::util::read(&format!("/proc/{p}/statm")).split_whitespace().nth(1).and_then(|v| v.parse::<f64>().ok())).sum::<f64>() * page;
            }
        }
        match std::fs::read_to_string(format!("{d}/io.stat")) {
            Ok(t) => {
                let (r, w) = io_stat(&t);
                rd += r;
                wr += w;
            }
            Err(_) => {
                io_proc = true;
                for p in &procs {
                    let io = parse_kv_ws(&crate::util::read(&format!("/proc/{p}/io")).replace(':', ""));
                    rd += io.get("read_bytes").copied().unwrap_or(0.0);
                    wr += io.get("write_bytes").copied().unwrap_or(0.0);
                }
            }
        }
        if pids == 0.0 {
            pids += procs.len() as f64;
        }
    }
    if any {
        x.counter("cpu_usec", cpu);
        x.gauge("memory_bytes", mem);
        x.gauge("tasks", pids);
        x.counter("io_read_bytes", rd);
        x.counter("io_write_bytes", wr);
        let c = s.rate("cpu_usec", cpu, x.at).map(|r| r / 10_000.0);
        x.signal("cpu", "CPU", c.unwrap_or(0.0), c.map_or("-".into(), |c| format!("{c:.1}%")));
        x.signal("memory", "Memory", mem, crate::util::fmt_bytes(mem as u64));
        let io = s.rate("io_read_bytes", rd, x.at).zip(s.rate("io_write_bytes", wr, x.at));
        x.signal("disk", "Disk r/w", io.map_or(0.0, |(a, b)| a + b), io.map_or("-".into(), |(a, b)| format!("{}/s {}/s", crate::util::fmt_bytes(a as u64), crate::util::fmt_bytes(b as u64))));
        x.sources.push(match (mem_proc, io_proc) {
            (false, false) => "CPU, memory, disk I/O and tasks from the units' cgroups".into(),
            _ => "CPU and tasks from the units' cgroups; memory and disk I/O from their processes (the cgroup has no memory or io controller)".into(),
        });
    }
    // TCP connections to the app's listening ports, by client
    let ps = ports(app, s);
    if ps.is_empty() {
        return;
    }
    let mine: BTreeSet<u16> = ps.iter().map(|p| p.1).collect();
    let socks = crate::sys::proc::sockets();
    let est: Vec<&crate::sys::proc::Sock> = socks.iter().filter(|k| k.proto.starts_with("tcp") && k.state == "ESTAB" && mine.contains(&k.port)).collect();
    x.gauge("connections", est.len() as f64);
    x.signal("connections", "Connections", est.len() as f64, format!("{}", est.len()));
    let mut by: BTreeMap<String, (usize, BTreeSet<u16>)> = BTreeMap::new();
    for k in &est {
        let ip = k.remote.rsplit_once(':').map_or(k.remote.as_str(), |(h, _)| h).trim_matches(['[', ']']).to_string();
        let e = by.entry(ip).or_default();
        e.0 += 1;
        e.1.insert(k.port);
    }
    let mut v: Vec<(String, (usize, BTreeSet<u16>))> = by.into_iter().collect();
    v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    let rows = v.into_iter().take(50).map(|(ip, (n, p))| row(ip.clone(), vec![ip, n.to_string(), p.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")])).collect();
    x.list("clients", "Connected clients (TCP)", &["CLIENT", "CONNECTIONS", "TO PORT"], rows);
    x.sources.push(format!("connections to {} from /proc/net/tcp", ps.iter().map(|p| p.1.to_string()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")));
}

/// The processes in a cgroup and the cgroups below it (three levels down at most).
fn cgroup_pids(dir: &str, depth: u32) -> Vec<i32> {
    let mut v: Vec<i32> = crate::util::read(&format!("{dir}/cgroup.procs")).lines().filter_map(|l| l.trim().parse().ok()).collect();
    if depth < 3
        && let Ok(rd) = std::fs::read_dir(dir)
    {
        for e in rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            v.extend(cgroup_pids(&e.path().to_string_lossy(), depth + 1));
        }
    }
    v
}

/// "key value" lines (cpu.stat) as numbers.
pub fn parse_kv_ws(t: &str) -> BTreeMap<String, f64> {
    t.lines().filter_map(|l| l.split_once(char::is_whitespace)).filter_map(|(k, v)| Some((k.to_string(), v.trim().parse().ok()?))).collect()
}

/// io.stat: each device's rbytes= and wbytes=, summed.
fn io_stat(t: &str) -> (f64, f64) {
    let (mut r, mut w) = (0.0, 0.0);
    for f in t.split_whitespace() {
        if let Some(v) = f.strip_prefix("rbytes=") {
            r += v.parse::<f64>().unwrap_or(0.0);
        } else if let Some(v) = f.strip_prefix("wbytes=") {
            w += v.parse::<f64>().unwrap_or(0.0);
        }
    }
    (r, w)
}

/// What an action on an app does, as a plan; `key` is the row it acts on.
pub fn action_plan(app: &App, act: &str, key: &str, s: &Session) -> Result<crate::engine::Plan, String> {
    match app.id.as_str() {
        "mariadb" => db::mysql_action(act, key, s),
        "postgresql" => db::pg_action(act, key),
        "haproxy" => proxy::haproxy_action(act, key, s),
        "postfix" => mail::postfix_action(act, key),
        "unbound" => mail::unbound_action(act),
        "named" => mail::bind_action(act),
        "fail2ban" => mail::fail2ban_action(act, key),
        "dovecot" => mail::dovecot_action(act, key),
        "exim" => mail::exim_action(act, key),
        "varnish" => proxy::varnish_action(app, act, key),
        "samba" => svc::samba_action(act, key),
        "cups" => svc::cups_action(act, key),
        "rabbitmq" => svc::rabbitmq_action(act, key),
        _ => Err(format!("{} has no action {act}", app.title)),
    }
}

/// The plan for an offer (a status page, a control socket).
pub fn offer_plan(app: &App, id: &str, s: &Session) -> Result<crate::engine::Plan, String> {
    match (app.id.as_str(), id) {
        ("nginx", "status-page") => web::nginx_status_plan(app, s),
        ("apache2" | "httpd", "status-page") => web::apache_status_plan(app),
        ("unbound", "control") => mail::unbound_control_plan(app),
        ("php-fpm", "status-page") => php::status_plan(app),
        _ => Err(format!("nothing to set up for {} ({id})", app.title)),
    }
}

/// The actions each app offers, for the key bar and `ctrlpanel apps act`: (name, list it acts
/// on, what it does).
pub fn actions(app_id: &str) -> &'static [(&'static str, &'static str, &'static str)] {
    match app_id {
        "mariadb" => &[("kill-query", "sessions", "stop the session's statement (KILL QUERY)"), ("kill", "sessions", "close the session (KILL CONNECTION)")],
        "postgresql" => &[("cancel", "sessions", "cancel the session's query (pg_cancel_backend)"), ("terminate", "sessions", "end the session (pg_terminate_backend)")],
        "haproxy" => &[("drain", "servers", "send no new connections to the server"), ("maint", "servers", "take the server out (maintenance)"), ("ready", "servers", "put the server back")],
        "postfix" => &[("flush", "queue", "try to deliver everything queued now"), ("deliver", "queue", "try this message now"), ("hold", "queue", "hold the message"), ("release", "queue", "release a held message"), ("delete", "queue", "delete the message (can't be undone)")],
        "unbound" => &[("flush-cache", "", "empty the cache"), ("reload", "", "reload the configuration (empties the cache)")],
        "named" => &[("flush-cache", "", "empty the cache"), ("reload", "", "reload the configuration and zones")],
        "fail2ban" => &[("unban", "bans", "lift the ban")],
        "dovecot" => &[("kick", "sessions", "disconnect the user's sessions")],
        "exim" => &[("flush", "", "try to deliver everything queued now"), ("deliver", "queue", "try this message now"), ("freeze", "queue", "freeze the message"), ("thaw", "queue", "thaw a frozen message"), ("delete", "queue", "remove the message (can't be undone)")],
        "varnish" => &[("sick", "backends", "send the backend nothing (sick)"), ("auto", "backends", "let the backend follow its probe"), ("flush-cache", "", "invalidate everything cached (ban)")],
        "samba" => &[("kick", "sessions", "disconnect every session from the client's address"), ("close-share", "shares", "close every connection to the share")],
        "cups" => &[("cancel", "jobs", "cancel the job (can't be undone)"), ("hold", "jobs", "hold the job"), ("release", "jobs", "release a held job"), ("stop", "printers", "stop the printer"), ("start", "printers", "start the printer")],
        "rabbitmq" => &[("purge", "queues", "delete the queue's ready messages (can't be undone)")],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hysteresis: warn rises at 80, holds down to 70, critical at 90 holds to 80; a lower-is-
    /// worse check mirrors it.
    #[test]
    fn hysteresis() {
        let mut s = Session::default();
        let mut lv = |v: f64| {
            let mut x = Sample { checks: vec![Check::new("c", v, "x", "r", "w").warn(80.0, 70.0).crit(90.0, 80.0)], ..Default::default() };
            judge(&mut s, &mut x);
            x.insights[0].level
        };
        assert_eq!([lv(50.0), lv(81.0), lv(75.0), lv(69.0), lv(95.0), lv(85.0), lv(79.0), lv(10.0)], [Level::Ok, Level::Warn, Level::Warn, Level::Ok, Level::Crit, Level::Crit, Level::Warn, Level::Ok]);
        let mut s2 = Session::default();
        let mut lo = |v: f64| {
            let mut x = Sample { checks: vec![Check::new("h", v, "x", "r", "w").warn(0.90, 0.95).lower()], ..Default::default() };
            judge(&mut s2, &mut x);
            x.insights[0].level
        };
        assert_eq!([lo(0.99), lo(0.89), lo(0.93), lo(0.96)], [Level::Ok, Level::Warn, Level::Warn, Level::Ok]);
    }

    /// What a client controls (a request path, a query) can't carry an escape sequence to the
    /// terminal.
    #[test]
    fn cleaned() {
        let mut x = Sample::default();
        x.list("paths", "t", &["PATH"], vec![row("/a\x1b]0;pwned\x07", vec!["/a\x1b[2Jb".into()])]);
        x.insights.push(Insight { id: "i".into(), level: Level::Crit, what: "a\x1b[2J".into(), rule: "r".into(), why: "error connecting: \x1b]0;pwned\x07".into() });
        clean(&mut x);
        assert!(x.insights.iter().all(|i| !i.what.contains('\x1b') && !i.why.contains(char::is_control)), "{:?}", x.insights);
        assert!(x.lists[0].rows[0].cells[0].chars().all(|c| !c.is_control()) && x.lists[0].rows[0].key.chars().all(|c| !c.is_control()));
    }

    /// Rates: none on the first read, none when the counter went down (a reset).
    #[test]
    fn rates() {
        let mut s = Session::default();
        assert_eq!(s.rate("q", 100.0, 10.0), None);
        let mut p = Sample { at: 10.0, ..Default::default() };
        p.counter("q", 100.0);
        s.prev = Some(p);
        assert_eq!(s.rate("q", 150.0, 12.0), Some(25.0));
        assert_eq!(s.rate("q", 5.0, 12.0), None);
        assert_eq!((short(1_234_567.0), short(12.0), short(3.25), per_s(Some(2.0)), per_s(None)), ("1.2M".into(), "12".into(), "3.2".into(), "2.0/s".into(), "-".into()));
        assert_eq!(io_stat("8:0 rbytes=100 wbytes=50 rios=1\n8:16 rbytes=1 wbytes=2\n"), (101.0, 52.0));
        assert_eq!((local("0.0.0.0", 80), local("::", 80), local("127.0.0.1", 8080), local("::1", 6379)), ("127.0.0.1:80".into(), "[::1]:80".into(), "127.0.0.1:8080".into(), "[::1]:6379".into()));
    }
}
