// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Web servers: nginx and Apache.
//!
//! | Source | Format | Reference |
//! |---|---|---|
//! | nginx stub_status | "Active connections: N", "server accepts handled requests", three totals, "Reading: Writing: Waiting:" (lines may end in spaces) | nginx.org ngx_http_stub_status_module |
//! | Apache mod_status `?auto` | the server name alone on line 1, then "Key: value": Total Accesses, Total kBytes, Total Duration, BusyWorkers, IdleWorkers, Scoreboard...; ReqPerSec is an average since start, so rates come from Total Accesses | httpd mod_status.c (2.4) |
//! | access logs | the combined format: `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"` (nginx), `%h %l %u %t "%r" %>s %b ...` (Apache; Debian uses %O); vhost_combined adds "host:port " in front | nginx ngx_http_log_module; httpd logs.html |
//!
//! The 5xx share uses Netdata's web_log rule: warn at 2% (clears at 1%), critical at 5%
//! (clears at 2%), counted over the last minute and only with at least 120 requests in it.

use std::collections::BTreeMap;

use super::{Check, Level, Sample, Session, row};
use crate::engine::{Plan, Step};
use crate::sys::apps::App;

/// Where an access log was read up to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogTail {
    pub path: String,
    pub inode: u64,
    pub offset: u64,
}

/// One request from an access log.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hit {
    /// When it was logged (seconds since 1970).
    pub at: f64,
    pub client: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub bytes: u64,
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's days_from_civil).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// "13/Dec/2026:01:13:11 +0000" as seconds since 1970.
pub fn log_time(t: &str) -> Option<f64> {
    let (dt, zone) = t.split_once(' ').unwrap_or((t, "+0000"));
    let mut p = dt.split([':', '/']);
    let d: i64 = p.next()?.parse().ok()?;
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| Some(*m) == p.clone().next())? as i64 + 1;
    p.next();
    let y: i64 = p.next()?.parse().ok()?;
    let (h, mi, s): (i64, i64, i64) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?);
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let z = zone.trim_start_matches(['+', '-']);
    let off = z.get(..2).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0) * 3600 + z.get(2..4).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0) * 60;
    Some((days(y, mon, d) * 86400 + h * 3600 + mi * 60 + s - sign * off) as f64)
}

/// One combined-format line (with or without a leading "vhost:port"); None if it isn't one.
///
/// The user name in it is the client's to choose (nginx logs the one in the Authorization header
/// whether or not the page asks for a login) and can hold spaces and brackets: the client is taken
/// from the line's start, and the time from the brackets right before the request. Both servers
/// escape a quote in it, so `] "` can't be part of it.
pub fn parse_line(l: &str) -> Option<Hit> {
    let t1 = l.find("] \"").or_else(|| l.find(']'))?;
    let t0 = l[..t1].rfind('[')?;
    let pre: Vec<&str> = l[..t0].split_whitespace().collect();
    // vhost_combined: "www.example.com:80 1.2.3.4 - - [...", where combined has the address, then
    // the identd name, which is "-"
    let vhost = pre.len() > 2 && pre[1] != "-" && pre[0].parse::<std::net::IpAddr>().is_err();
    let client = pre.get(usize::from(vhost))?.to_string();
    let q0 = t1 + l[t1..].find('"')?;
    let q1 = q0 + 1 + closing_quote(&l[q0 + 1..])?;
    let req = &l[q0 + 1..q1];
    let mut rw = req.split_whitespace();
    let method = rw.next().unwrap_or("").to_string();
    let path = rw.next().unwrap_or("").split('?').next().unwrap_or("").to_string();
    let mut after = l[q1 + 1..].split_whitespace();
    let status: u16 = after.next()?.parse().ok()?;
    let bytes = after.next().and_then(|b| b.parse().ok()).unwrap_or(0);
    Some(Hit { at: log_time(&l[t0 + 1..t1]).unwrap_or(0.0), client, method, path, status, bytes })
}

/// Where a quoted field ends: at the first quote that isn't escaped (Apache writes one in the
/// request as `\"`, nginx as `\x22`).
fn closing_quote(s: &str) -> Option<usize> {
    let mut esc = false;
    s.bytes().position(|b| {
        let end = b == b'"' && !esc;
        esc = b == b'\\' && !esc;
        end
    })
}

/// The lines added to a log since the last read: from the end of the last read, from the start
/// of a rotated file, and from the last 256 KiB on the first read (some recent history).
/// At most 4 MiB a read.
pub fn tail(t: &mut LogTail) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = std::fs::metadata(&t.path) else { return Vec::new() };
    let first = t.inode == 0;
    if first {
        t.offset = md.len().saturating_sub(256 << 10);
    } else if md.ino() != t.inode || md.len() < t.offset {
        t.offset = 0;
    }
    t.inode = md.ino();
    let Ok(mut f) = std::fs::File::open(&t.path) else { return Vec::new() };
    if f.seek(SeekFrom::Start(t.offset)).is_err() {
        return Vec::new();
    }
    let mut b = Vec::new();
    let _ = f.take(4 << 20).read_to_end(&mut b);
    // only whole lines; the rest is read next time
    let end = b.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
    t.offset += end as u64;
    let text = String::from_utf8_lossy(&b[..end]);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // the first read starts mid-file: its first line is likely cut
    if first && md.len() > 256 << 10 && !lines.is_empty() {
        lines.remove(0);
    }
    lines
}

/// Read the access logs, keep the last 5 minutes of hits, and add the request figures, the 5xx
/// check and the top lists.
pub fn logs(paths: &[String], s: &mut Session, x: &mut Sample) {
    for p in paths {
        if !s.logs.iter().any(|t| &t.path == p) && std::path::Path::new(p).exists() {
            s.logs.push(LogTail { path: p.clone(), ..Default::default() });
        }
    }
    if s.logs.is_empty() {
        return;
    }
    let mut new = 0u64;
    for t in s.logs.iter_mut() {
        for l in tail(t) {
            if let Some(h) = parse_line(&l) {
                new += 1;
                s.hits.push_back(h);
            }
        }
    }
    let now = x.at;
    while s.hits.front().is_some_and(|h| h.at < now - 300.0) || s.hits.len() > 50_000 {
        s.hits.pop_front();
    }
    x.sources.push(format!("requests from {}", s.logs.iter().map(|t| t.path.as_str()).collect::<Vec<_>>().join(", ")));
    // a session-long count of logged requests, as a counter for the rate
    let seen = s.prev.as_ref().and_then(|p| p.get("log_requests")).unwrap_or(0.0) + new as f64;
    x.counter("log_requests", seen);
    let last_min: Vec<&Hit> = s.hits.iter().filter(|h| h.at >= now - 60.0).collect();
    let per_min = last_min.len() as f64;
    let e5 = last_min.iter().filter(|h| h.status >= 500).count() as f64;
    let e4 = last_min.iter().filter(|h| (400..500).contains(&h.status)).count() as f64;
    x.signal("log_rate", "Logged req/min", per_min, format!("{per_min:.0}/min"));
    let pct = if per_min > 0.0 { e5 * 100.0 / per_min } else { 0.0 };
    x.signal("5xx", "5xx", pct, format!("{pct:.1}%"));
    x.signal("4xx", "4xx", if per_min > 0.0 { e4 * 100.0 / per_min } else { 0.0 }, format!("{:.1}%", if per_min > 0.0 { e4 * 100.0 / per_min } else { 0.0 }));
    if per_min >= 120.0 {
        x.checks.push(Check::new("5xx", pct, format!("{pct:.1}% of the last minute's {per_min:.0} requests answered 5xx"), "warn at 2% (clears at 1), critical at 5% (clears at 2), over a minute with at least 120 requests: Netdata's web_log defaults (Elastic: 5% over 15 min)", "Server errors: the app behind the server, or the server itself, is failing. The recent errors list shows which requests.").warn(2.0, 1.0).crit(5.0, 2.0));
    }
    // top lists over the last 5 minutes
    let top = |f: &dyn Fn(&Hit) -> String| {
        let mut m: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
        for h in &s.hits {
            let e = m.entry(f(h)).or_default();
            e.0 += 1;
            e.1 += h.bytes;
            if h.status >= 500 {
                e.2 += 1;
            }
        }
        let mut v: Vec<(String, (u64, u64, u64))> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
        v.truncate(30);
        v
    };
    let mk = |v: Vec<(String, (u64, u64, u64))>| v.into_iter().map(|(k, (n, b, e))| {
        let mut r = row(k.clone(), vec![k, n.to_string(), crate::util::fmt_bytes(b), e.to_string()]);
        if e > 0 {
            r.level = Level::Warn;
        }
        r
    }).collect::<Vec<_>>();
    x.list("paths", "Top paths, last 5 minutes", &["PATH", "REQUESTS", "SENT", "5XX"], mk(top(&|h| h.path.clone())));
    x.list("log-clients", "Top clients, last 5 minutes", &["CLIENT", "REQUESTS", "SENT", "5XX"], mk(top(&|h| h.client.clone())));
    x.list("status", "Status codes, last 5 minutes", &["STATUS", "REQUESTS", "SENT", "5XX"], mk(top(&|h| h.status.to_string())));
    let errs: Vec<super::Row> = s.hits.iter().rev().filter(|h| h.status >= 400).take(30).map(|h| {
        let mut r = row(format!("{}", h.at), vec![super::clock(h.at), h.status.to_string(), h.method.clone(), h.path.clone(), h.client.clone()]);
        r.level = if h.status >= 500 { Level::Warn } else { Level::Note };
        r
    }).collect();
    x.list("errors", "Recent errors (4xx, 5xx)", &["TIME", "STATUS", "METHOD", "PATH", "CLIENT"], errs);
}

// ------------------------------------------------------------------------------- nginx

/// nginx's configuration as blocks: each server's listen addresses, the locations that serve
/// stub_status, and every access_log path.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NginxConf {
    /// (listen address, location path) of each stub_status.
    pub status: Vec<(String, String)>,
    pub access_logs: Vec<String>,
}

/// Read `nginx -T`'s output: statements end in ';', blocks in '{' '}', comments run to the end
/// of the line.
pub fn nginx_conf(t: &str) -> NginxConf {
    let mut toks: Vec<String> = Vec::new();
    for l in t.lines() {
        let l = l.split('#').next().unwrap_or("");
        let mut cur = String::new();
        for c in l.chars() {
            if c == '{' || c == '}' || c == ';' {
                if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
                toks.push(c.to_string());
            } else if c.is_whitespace() {
                if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            toks.push(cur);
        }
    }
    let mut out = NginxConf::default();
    // a stack of (block words, the server's listens)
    let mut stack: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut stmt: Vec<String> = Vec::new();
    for tk in toks {
        match tk.as_str() {
            "{" => {
                stack.push((std::mem::take(&mut stmt), Vec::new()));
            }
            "}" => {
                stack.pop();
            }
            ";" => {
                let w = std::mem::take(&mut stmt);
                match w.first().map(String::as_str) {
                    Some("listen") if w.len() > 1 => {
                        if let Some(srv) = stack.iter_mut().rev().find(|b| b.0.first().map(String::as_str) == Some("server")) {
                            srv.1.push(w[1].clone());
                        }
                    }
                    Some("stub_status") => {
                        let loc = stack.iter().rev().find(|b| b.0.first().map(String::as_str) == Some("location")).map(|b| b.0.last().cloned().unwrap_or_default()).unwrap_or_default();
                        let listen = stack.iter().rev().find(|b| b.0.first().map(String::as_str) == Some("server")).and_then(|b| b.1.iter().find(|l| !l.starts_with("unix:")).cloned()).unwrap_or_else(|| "80".into());
                        out.status.push((listen, loc));
                    }
                    Some("access_log") if w.len() > 1 && w[1] != "off" && w[1].starts_with('/') && !out.access_logs.contains(&w[1]) => {
                        out.access_logs.push(w[1].clone());
                    }
                    _ => {}
                }
            }
            _ => stmt.push(tk),
        }
    }
    out
}

/// A listen value ("127.0.0.1:8091", "80", "[::]:80") as a local address.
fn listen_addr(l: &str) -> Option<String> {
    if let Ok(p) = l.parse::<u16>() {
        return Some(format!("127.0.0.1:{p}"));
    }
    let (h, p) = l.rsplit_once(':')?;
    Some(super::local(h.trim_matches(['[', ']']), p.parse().ok()?))
}

/// stub_status: active connections, reading/writing/waiting, and the accepts, handled and
/// requests totals.
pub fn parse_stub(t: &str) -> Option<BTreeMap<&'static str, f64>> {
    let w: Vec<&str> = t.split_whitespace().collect();
    let num = |i: usize| w.get(i).and_then(|x| x.parse::<f64>().ok());
    let at = |k: &str| w.iter().position(|x| *x == k);
    let mut m = BTreeMap::new();
    m.insert("active", num(at("connections:")? + 1)?);
    let r = at("requests")?;
    m.insert("accepts", num(r + 1)?);
    m.insert("handled", num(r + 2)?);
    m.insert("requests", num(r + 3)?);
    m.insert("reading", num(at("Reading:")? + 1)?);
    m.insert("writing", num(at("Writing:")? + 1)?);
    m.insert("waiting", num(at("Waiting:")? + 1)?);
    Some(m)
}

pub fn nginx(_app: &App, s: &mut Session, x: &mut Sample) {
    if !s.found.contains_key("nginx-status") {
        let c = nginx_conf(&crate::util::run(&["nginx", "-T"]).out);
        let url = c.status.iter().find_map(|(l, p)| Some(format!("{}{}", listen_addr(l)?, if p.is_empty() { "/" } else { p }))).unwrap_or_default();
        s.found.insert("nginx-status".into(), url);
        let mut logs = c.access_logs;
        if logs.is_empty() {
            logs.push("/var/log/nginx/access.log".into());
        }
        s.found.insert("nginx-logs".into(), logs.join("\n"));
    }
    let url = s.found["nginx-status"].clone();
    if url.is_empty() {
        x.offer("status-page", "nginx has no status page: add one on the loopback address (stub_status, local only) for its connections and request rate", "reload");
    } else {
        let (addr, path) = url.split_at(url.find('/').unwrap_or(url.len()));
        match super::net::get(addr, path) {
            Ok(r) if r.status == 200 => match parse_stub(&r.body) {
                Some(m) => {
                    for k in ["active", "reading", "writing", "waiting"] {
                        x.gauge(&format!("nginx_{k}"), m[k]);
                    }
                    for k in ["accepts", "handled", "requests"] {
                        x.counter(&format!("nginx_{k}"), m[k]);
                    }
                    let r = s.rate("nginx_requests", m["requests"], x.at);
                    x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
                    x.signal("active", "Active conns", m["active"], format!("{:.0} (r {:.0} w {:.0} idle {:.0})", m["active"], m["reading"], m["writing"], m["waiting"]));
                    if let (Some(a), Some(h)) = (s.delta("nginx_accepts", m["accepts"]), s.delta("nginx_handled", m["handled"])) {
                        let dropped = a - h;
                        x.checks.push(Check::new("dropped", dropped, format!("{dropped:.0} connections accepted but not handled since the last read"), "any: Elastic; Zabbix warns above 1/s", "nginx hit a resource limit (worker_connections, open files) and dropped connections.").warn(1.0, 0.5));
                    }
                    x.sources.push(format!("stub_status at http://{url}"));
                }
                None => x.errors.push(format!("http://{url} isn't a stub_status page")),
            },
            Ok(r) => x.errors.push(format!("http://{url} answered {}", r.status)),
            Err(e) => x.errors.push(e),
        }
    }
    let logs: Vec<String> = s.found["nginx-logs"].lines().map(str::to_string).collect();
    self::logs(&logs, s, x);
}

/// The local-only status page for nginx: a server of its own on the loopback address, so no
/// existing site changes. nginx -t checks it, nginx reloads, and either failing undoes it.
pub fn nginx_status_plan(app: &App, _s: &Session) -> Result<Plan, String> {
    let path = "/etc/nginx/conf.d/ctrlpanel-status.conf";
    if std::path::Path::new(path).exists() {
        return Err(format!("{path} is there already"));
    }
    let busy: std::collections::BTreeSet<u16> = crate::sys::proc::sockets().iter().filter(|k| k.state == "LISTEN").map(|k| k.port).collect();
    // 81 and 8008 are in SELinux's http_port_t, so nginx may bind them on RHEL as shipped
    let port = [81u16, 8008, 8091, 8092, 8093].into_iter().find(|p| !busy.contains(p)).ok_or("no free port for the status page (81, 8008, 8091-8093 are all taken)")?;
    let content = format!("# Added by ctrlpanel: nginx's connection and request counters for Apps › Activity, on the\n# loopback address only (ngx_http_stub_status_module). Roll the change back to remove it.\nserver {{\n    listen 127.0.0.1:{port};\n    access_log off;\n    location = /nginx_status {{\n        stub_status;\n        allow 127.0.0.1;\n        deny all;\n    }}\n}}\n");
    let mut p = crate::sys::apps::edit_plan(app, path, &content, false);
    p.title = format!("Add nginx's status page on 127.0.0.1:{port}");
    p.notes.insert(0, format!("http://127.0.0.1:{port}/nginx_status: connections and request counts, answering only on the loopback address"));
    Ok(p)
}

// ------------------------------------------------------------------------------- Apache

/// mod_status `?auto` as key/value pairs; the bare server-name line is skipped.
pub fn parse_auto(t: &str) -> BTreeMap<String, String> {
    t.lines().filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

/// The ports Apache listens on, from its Listen lines.
fn apache_ports() -> Vec<String> {
    let mut v = Vec::new();
    let mut files = vec!["/etc/apache2/ports.conf".to_string(), "/etc/httpd/conf/httpd.conf".to_string()];
    if let Ok(rd) = std::fs::read_dir("/etc/httpd/conf.d") {
        files.extend(rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|f| f.ends_with(".conf")).map(|f| format!("/etc/httpd/conf.d/{f}")));
    }
    for f in files {
        for l in crate::util::read(&f).lines() {
            let l = l.trim();
            if let Some(a) = l.strip_prefix("Listen ") {
                let a = a.split_whitespace().next().unwrap_or("");
                if let Some(addr) = listen_addr(a)
                    && !v.contains(&addr)
                {
                    v.push(addr);
                }
            }
        }
    }
    v
}

pub fn apache(app: &App, s: &mut Session, x: &mut Sample) {
    if !s.found.contains_key("apache-status") {
        let mut hit = String::new();
        for addr in apache_ports() {
            if let Ok(r) = super::net::get(&addr, "/server-status?auto")
                && r.status == 200
                && r.body.contains("Scoreboard:")
            {
                hit = addr;
                break;
            }
        }
        s.found.insert("apache-status".into(), hit);
    }
    let addr = s.found["apache-status"].clone();
    if addr.is_empty() {
        x.offer("status-page", "Apache answers no status page on its own ports: add /server-status (mod_status, local requests only) for its request rate and workers", "reload");
    } else {
        match super::net::get(&addr, "/server-status?auto") {
            Ok(r) if r.status == 200 => {
                let m = parse_auto(&r.body);
                let f = |k: &str| m.get(k).and_then(|v| v.parse::<f64>().ok());
                if let Some(v) = f("Total Accesses") {
                    x.counter("apache_accesses", v);
                    let r = s.rate("apache_accesses", v, x.at);
                    x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
                }
                if let Some(v) = f("Total kBytes") {
                    x.counter("apache_bytes", v * 1024.0);
                }
                let busy = f("BusyWorkers").unwrap_or(0.0);
                let idle = f("IdleWorkers").unwrap_or(0.0);
                x.gauge("apache_busy", busy);
                x.gauge("apache_idle", idle);
                let sb = m.get("Scoreboard").cloned().unwrap_or_default();
                let slots = sb.chars().count() as f64;
                x.signal("busy", "Busy workers", busy, format!("{busy:.0} busy, {idle:.0} idle of {slots:.0} slots"));
                // the scoreboard by state (mod_status.c's legend)
                let legend = [('_', "waiting for a connection"), ('S', "starting up"), ('R', "reading the request"), ('W', "sending the reply"), ('K', "keepalive"), ('D', "DNS lookup"), ('C', "closing"), ('L', "logging"), ('G', "finishing gracefully"), ('I', "idle cleanup"), ('.', "open slot, no process")];
                let rows = legend
                    .iter()
                    .filter_map(|(c, what)| {
                        let n = sb.chars().filter(|x| x == c).count();
                        (n > 0).then(|| row(c.to_string(), vec![format!("{c}"), what.to_string(), n.to_string()]))
                    })
                    .collect();
                x.list("workers", "Workers by state (the scoreboard)", &["STATE", "MEANING", "SLOTS"], rows);
                if busy + idle > 0.0 {
                    let pct = busy * 100.0 / (busy + idle);
                    x.checks.push(Check::new("busy", pct, format!("{pct:.0}% of running workers busy ({busy:.0} of {:.0})", busy + idle), "no common default (Datadog watches idle workers for anomalies; Checkmk and Zabbix set none): ctrlpanel notes 90%", "Nearly every worker is busy: new requests wait for one. MaxRequestWorkers may be too low, or requests too slow.").warn(90.0, 80.0));
                }
                x.sources.push(format!("mod_status at http://{addr}/server-status?auto"));
            }
            Ok(r) => x.errors.push(format!("http://{addr}/server-status answered {}", r.status)),
            Err(e) => x.errors.push(e),
        }
    }
    let logs: Vec<String> = ["/var/log/apache2/access.log", "/var/log/apache2/other_vhosts_access.log", "/var/log/httpd/access_log", "/var/log/httpd/ssl_access_log"].iter().map(|s| s.to_string()).collect();
    let _ = app;
    self::logs(&logs, s, x);
}

/// Apache's status page, local requests only. On Debian, mod_status is enabled (a2enmod's two
/// links); on RHEL a conf.d file sets the handler. The configuration is checked, Apache reloads,
/// and either failing undoes it.
pub fn apache_status_plan(app: &App) -> Result<Plan, String> {
    if app.id == "apache2" {
        let m = "/etc/apache2/mods-enabled";
        if std::path::Path::new(&format!("{m}/status.load")).exists() {
            return Err("mod_status is enabled already; its page may be limited to other addresses (status.conf)".into());
        }
        let mut p = Plan::new("Enable Apache's status page (mod_status, local requests only)", format!("app:{}", app.id));
        p.steps.push(Step::Symlink { path: format!("{m}/status.load"), target: "../mods-available/status.load".into() });
        p.steps.push(Step::Symlink { path: format!("{m}/status.conf"), target: "../mods-available/status.conf".into() });
        p.steps.push(Step::Check { argv: vec!["apache2ctl".into(), "configtest".into()] });
        p.after = app.after_change();
        p.notes.push("what a2enmod status does: Debian's status.conf answers /server-status to local requests only (Require local)".into());
        return Ok(p);
    }
    let path = "/etc/httpd/conf.d/ctrlpanel-status.conf";
    if std::path::Path::new(path).exists() {
        return Err(format!("{path} is there already"));
    }
    let content = "# Added by ctrlpanel: Apache's request and worker counters for Apps › Activity, for local\n# requests only (mod_status). Roll the change back to remove it.\n<IfModule status_module>\n<Location \"/server-status\">\n    SetHandler server-status\n    Require local\n</Location>\n</IfModule>\n";
    let mut p = crate::sys::apps::edit_plan(app, path, content, false);
    p.title = "Add Apache's status page (mod_status, local requests only)".into();
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_lines() {
        let h = parse_line(r#"127.0.0.1 - - [13/Dec/2026:01:13:11 +0000] "GET /info.php?x=1 HTTP/1.1" 200 312 "-" "curl/8.5.0""#).unwrap();
        assert_eq!((h.client.as_str(), h.method.as_str(), h.path.as_str(), h.status, h.bytes), ("127.0.0.1", "GET", "/info.php", 200, 312));
        assert_eq!(h.at, 1797124391.0);
        let v = parse_line(r#"lab.example:8080 10.0.0.5 - bob [13/Dec/2026:02:13:11 +0100] "POST /a HTTP/1.1" 502 0 "-" "x""#).unwrap();
        assert_eq!((v.client.as_str(), v.status, v.at), ("10.0.0.5", 502, 1797124391.0));
        assert!(parse_line("garbage").is_none());
        // the client picks the user name: with a space the client read "-", with a bracket the
        // time read 0 and the request was left out of the last minute's
        for user in ["a b", "a [b", "x] y [31/Dec/2099", "a b c d", "\\x22] \\x22"] {
            let h = parse_line(&format!(r#"203.0.113.9 - {user} [13/Dec/2026:01:13:11 +0000] "GET /x HTTP/1.1" 500 0 "-" "-""#)).unwrap();
            assert_eq!((h.client.as_str(), h.at, h.status), ("203.0.113.9", 1797124391.0, 500), "{user}");
            let h = parse_line(&format!(r#"lab.example:80 203.0.113.9 - {user} [13/Dec/2026:01:13:11 +0000] "GET /x HTTP/1.1" 500 0 "-" "-""#)).unwrap();
            assert_eq!((h.client.as_str(), h.at), ("203.0.113.9", 1797124391.0), "{user}");
        }
        // a quote in the request, as Apache writes it; a host name for the client (HostnameLookups)
        let h = parse_line(r#"host.example - - [13/Dec/2026:01:13:11 +0000] "GET /a\"b\\ HTTP/1.1" 404 12"#).unwrap();
        assert_eq!((h.client.as_str(), h.path.as_str(), h.status), ("host.example", "/a\\\"b\\\\", 404));
        // a field between the time and the request
        assert_eq!(parse_line(r#"10.0.0.5 - - [13/Dec/2026:01:13:11 +0000] lab.example "GET / HTTP/1.1" 200 5"#).unwrap().client, "10.0.0.5");
        assert_eq!(log_time("01/Jan/1970:00:00:00 +0000"), Some(0.0));
    }

    #[test]
    fn stub_and_auto() {
        let m = parse_stub("Active connections: 291 \nserver accepts handled requests\n 16630948 16630948 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n").unwrap();
        assert_eq!((m["active"], m["accepts"], m["handled"], m["requests"], m["reading"], m["writing"], m["waiting"]), (291.0, 16630948.0, 16630948.0, 31070465.0, 6.0, 179.0, 106.0));
        let a = parse_auto(include_str!("../../../tests/fixtures/appstats/apache-status-auto.txt"));
        assert_eq!(a.get("Total Accesses").map(String::as_str), Some("201"));
        assert!(a.contains_key("Scoreboard") && !a.contains_key("127.0.0.1"));
    }

    /// nginx -T: stub_status found with its server's listen and location; access logs.
    #[test]
    fn nginx_t() {
        let t = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n  access_log /var/log/nginx/access.log;\n  server { listen 80 default_server; listen [::]:80; root /var/www; location / { try_files $uri =404; } }\n  # configuration file /etc/nginx/conf.d/s.conf:\n  server {\n    listen 127.0.0.1:8091; access_log off;\n    location = /nginx_status { stub_status; allow 127.0.0.1; deny all; }\n  }\n  server { listen 8443 ssl; access_log /var/log/nginx/ssl.log main; }\n}\n";
        let c = nginx_conf(t);
        assert_eq!(c.status, vec![("127.0.0.1:8091".to_string(), "/nginx_status".to_string())]);
        assert_eq!(c.access_logs, ["/var/log/nginx/access.log", "/var/log/nginx/ssl.log"]);
        assert_eq!((listen_addr("80"), listen_addr("[::]:80"), listen_addr("unix:/x")), (Some("127.0.0.1:80".into()), Some("[::1]:80".into()), None));
    }

    /// Tailing a log: the last 256 KiB at first, then only what was added; a rotated file
    /// from its start.
    #[test]
    fn tailing() {
        let d = std::env::temp_dir().join(format!("cp-tail-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("access.log");
        std::fs::write(&p, "a\nb\n").unwrap();
        let mut t = LogTail { path: p.to_string_lossy().into(), ..Default::default() };
        assert_eq!(tail(&mut t), ["a", "b"]);
        std::fs::write(&p, "a\nb\nc\npartial").unwrap();
        assert_eq!(tail(&mut t), ["c"]);
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, "new\n").unwrap();
        assert_eq!(tail(&mut t), ["new"]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
