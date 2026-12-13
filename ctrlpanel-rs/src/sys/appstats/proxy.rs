// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Proxies: HAProxy and Squid.
//!
//! | Source | Format | Reference |
//! |---|---|---|
//! | HAProxy `show info` | "Key: value": CurrConns, CumConns, CumReq, ConnRate, SessRate, Maxconn | HAProxy management guide 3.2 |
//! | HAProxy `show stat` | CSV, the header line starting "# pxname,svname,...": read by name. scur/slim, stot, rate, req_rate (frontends), req_tot, hrsp_1xx-5xx, qcur, status, check_status, type (0 frontend, 1 backend, 2 server) | same |
//! | HAProxy `set server B/S state ready\|drain\|maint` | needs the socket at `level admin` (Debian's default; Fedora's socket has none, which means operator) | same |
//! | Squid cache manager | /squid-internal-mgr/counters ("key = value"), /info (tab-indented lines); localhost may read it (`http_access allow localhost manager`, Squid's default) | wiki.squid-cache.org Features/CacheManager |
//!
//! Insights follow Zabbix's HAProxy template: a server DOWN, a queue over 10, a frontend over
//! 80% of its session limit.

use std::collections::BTreeMap;

use super::{Check, Level, Sample, Session, row};
use crate::engine::{Plan, Step};

/// The stats socket's path and level, from haproxy.cfg's `stats socket` line.
pub fn socket_of(cfg: &str) -> Option<(String, String)> {
    for l in cfg.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() >= 3 && w[0] == "stats" && w[1] == "socket" && w[2].starts_with('/') {
            let level = w.iter().position(|x| *x == "level").and_then(|i| w.get(i + 1)).map_or("operator", |v| v);
            return Some((w[2].to_string(), level.to_string()));
        }
    }
    None
}

/// `show stat`: one map per row, by the header's column names.
pub fn parse_stat(t: &str) -> Vec<BTreeMap<String, String>> {
    let mut lines = t.lines();
    let Some(head) = lines.next().and_then(|h| h.strip_prefix("# ")) else { return Vec::new() };
    let cols: Vec<&str> = head.split(',').collect();
    lines.filter(|l| !l.trim().is_empty()).map(|l| cols.iter().zip(l.split(',')).filter(|(c, _)| !c.is_empty()).map(|(c, v)| (c.to_string(), v.to_string())).collect()).collect()
}

/// "Key: value" lines.
pub fn parse_info(t: &str) -> BTreeMap<String, String> {
    t.lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect()
}

pub fn haproxy(s: &mut Session, x: &mut Sample) {
    let Some((sock, level)) = socket_of(&crate::util::read("/etc/haproxy/haproxy.cfg")) else {
        x.errors.push("haproxy.cfg has no `stats socket` line: add one (stats socket /run/haproxy/admin.sock mode 660 level admin) to see its frontends and servers".into());
        return;
    };
    s.found.insert("haproxy-socket".into(), sock.clone());
    s.found.insert("haproxy-level".into(), level.clone());
    let info = match super::net::unix(&sock, "show info") {
        Ok(t) => parse_info(&t),
        Err(e) => return x.errors.push(e),
    };
    let n = |k: &str| info.get(k).and_then(|v| v.parse::<f64>().ok());
    if let Some(v) = n("CumReq") {
        x.counter("haproxy_requests", v);
        let r = s.rate("haproxy_requests", v, x.at);
        x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
    }
    if let (Some(c), Some(m)) = (n("CurrConns"), n("Maxconn")) {
        x.gauge("haproxy_conns", c);
        x.signal("conns", "Connections", c, format!("{c:.0} of {m:.0}"));
    }
    x.sources.push(format!("the stats socket {sock} (level {level})"));
    let rows = match super::net::unix(&sock, "show stat") {
        Ok(t) => parse_stat(&t),
        Err(e) => return x.errors.push(e),
    };
    servers(&rows, s, x);
    if level != "admin" {
        x.errors.push(format!("the stats socket is at level {level}: drain and maintenance need `level admin` on the stats socket line"));
    }
}

/// The frontends, backends and servers, and their checks.
pub fn servers(rows: &[BTreeMap<String, String>], s: &Session, x: &mut Sample) {
    let g = |r: &BTreeMap<String, String>, k: &str| r.get(k).cloned().unwrap_or_default();
    let f = |r: &BTreeMap<String, String>, k: &str| r.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    let (mut up, mut all) = (0, 0);
    let mut srv = Vec::new();
    let mut fe = Vec::new();
    let (mut req_tot, mut e5) = (0.0, 0.0);
    for r in rows {
        let (px, sv, st) = (g(r, "pxname"), g(r, "svname"), g(r, "status"));
        match g(r, "type").as_str() {
            "0" => {
                req_tot += f(r, "req_tot");
                e5 += f(r, "hrsp_5xx");
                let (cur, lim) = (f(r, "scur"), f(r, "slim"));
                let mut rw = row(px.clone(), vec![px.clone(), st.clone(), format!("{cur:.0} of {lim:.0}"), format!("{}/s", g(r, "req_rate")), g(r, "req_tot"), g(r, "hrsp_5xx"), g(r, "ereq")]);
                if lim > 0.0 {
                    let pct = cur * 100.0 / lim;
                    x.checks.push(Check::new(&format!("sessions:{px}"), pct, format!("frontend {px}: {cur:.0} sessions, {pct:.0}% of its limit {lim:.0}"), "warn at 80% (clears at 70): Zabbix's HAProxy template", "New connections queue or are refused once the limit (maxconn) is reached.").warn(80.0, 70.0));
                    if pct >= 80.0 {
                        rw.level = Level::Warn;
                    }
                }
                fe.push(rw);
            }
            "1" => {
                let q = f(r, "qcur");
                x.checks.push(Check::new(&format!("queue:{px}"), q, format!("backend {px}: {q:.0} requests queued"), "warn above 10 (clears at 5): Zabbix's HAProxy template", "Requests wait for a free server: the servers are at their maxconn, or too few are up.").warn(11.0, 5.0));
                if st == "DOWN" {
                    x.checks.push(Check::new(&format!("backend:{px}"), 1.0, format!("backend {px} is DOWN: no server can take its traffic"), "any: Zabbix", "Every request to it fails. Look at its servers' checks.").crit(1.0, 1.0));
                }
            }
            "2" => {
                all += 1;
                if st.starts_with("UP") {
                    up += 1;
                }
                let lvl = match st.as_str() {
                    s if s.starts_with("UP") => Level::Ok,
                    s if s.starts_with("MAINT") || s.starts_with("DRAIN") || s == "NOLB" => Level::Note,
                    _ => Level::Crit,
                };
                if lvl == Level::Crit {
                    x.checks.push(Check::new(&format!("down:{px}/{sv}"), 1.0, format!("server {px}/{sv} is {st} ({})", g(r, "check_status")), "any: Zabbix (after 5 polls)", "Its health check fails: HAProxy sends it nothing. Look at the server itself.").crit(1.0, 1.0));
                }
                let mut rw = row(format!("{px}/{sv}"), vec![px.clone(), sv.clone(), st.clone(), g(r, "check_status"), format!("{}/{}", g(r, "scur"), if g(r, "slim").is_empty() { "-".into() } else { g(r, "slim") }), format!("{}/s", g(r, "rate")), g(r, "stot"), g(r, "hrsp_5xx"), g(r, "qcur"), g(r, "weight")]);
                rw.level = lvl;
                srv.push(rw);
            }
            _ => {}
        }
    }
    x.counter("haproxy_fe_requests", req_tot);
    x.counter("haproxy_fe_5xx", e5);
    if let (Some(dr), Some(de)) = (s.delta("haproxy_fe_requests", req_tot), s.delta("haproxy_fe_5xx", e5))
        && dr >= 50.0
    {
        let pct = de * 100.0 / dr;
        x.checks.push(Check::new("5xx", pct, format!("{pct:.1}% of {dr:.0} requests since the last read answered 5xx"), "warn at 2% (clears at 1), critical at 5% (clears at 2): Netdata's web_log defaults (Zabbix sets none for HAProxy)", "Server errors from the backends, or HAProxy's own (no server available, timeouts).").warn(2.0, 1.0).crit(5.0, 2.0));
    }
    if all > 0 {
        x.signal("servers", "Servers up", up as f64, format!("{up} of {all}"));
    }
    x.list("servers", "Servers", &["BACKEND", "SERVER", "STATUS", "CHECK", "SESSIONS", "RATE", "TOTAL", "5XX", "QUEUE", "WEIGHT"], srv);
    x.list("frontends", "Frontends", &["FRONTEND", "STATUS", "SESSIONS", "REQ RATE", "REQUESTS", "5XX", "BAD REQ"], fe);
}

/// A backend/server name as HAProxy allows it, and only that (it goes into a socket command).
fn valid(n: &str) -> bool {
    let ok = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    n.split_once('/').is_some_and(|(b, s)| ok(b) && ok(s))
}

/// Drain, take out (maint) or put back (ready) a server; a rollback puts it back as it was.
pub fn haproxy_action(act: &str, key: &str, s: &Session) -> Result<Plan, String> {
    if !matches!(act, "drain" | "maint" | "ready") {
        return Err(format!("HAProxy servers can be drained, taken out (maint) or put back (ready), not {}", crate::util::sanitize(act)));
    }
    if !valid(key) {
        return Err(format!("{} isn't BACKEND/SERVER", crate::util::sanitize(key)));
    }
    let (sock, level) = match (s.found.get("haproxy-socket"), s.found.get("haproxy-level")) {
        (Some(a), Some(b)) => (a.clone(), b.clone()),
        _ => socket_of(&crate::util::read("/etc/haproxy/haproxy.cfg")).ok_or("haproxy.cfg has no stats socket")?,
    };
    if level != "admin" {
        return Err(format!("the stats socket {sock} is at level {level}: changing a server needs `level admin` on its stats socket line"));
    }
    // its state now, for the rollback
    let rows = parse_stat(&super::net::unix(&sock, "show stat")?);
    let (b, sv) = key.split_once('/').unwrap_or_default();
    let now = rows.iter().find(|r| r.get("pxname").map(String::as_str) == Some(b) && r.get("svname").map(String::as_str) == Some(sv)).ok_or_else(|| format!("HAProxy has no server {key}"))?.get("status").cloned().unwrap_or_default();
    let back = if now.starts_with("MAINT") { "maint" } else if now.starts_with("DRAIN") { "drain" } else { "ready" };
    if back == act {
        return Err(format!("{key} is {now} already"));
    }
    let what = match act {
        "drain" => "Drain",
        "maint" => "Take out (maintenance)",
        _ => "Put back",
    };
    let mut p = Plan::new(format!("{what} HAProxy server {key}"), "app:haproxy").step(Step::Socket { path: sock, send: format!("set server {key} state {act}"), undo: Some(format!("set server {key} state {back}")) });
    p.notes.push(match act {
        "drain" => "drain: no new connections, but persistent ones and health checks still reach it".into(),
        "maint" => "maint: HAProxy sends it nothing and stops checking it; connections on it finish".into(),
        _ => "ready: back in rotation once its health check passes".into(),
    });
    p.notes.push(format!("until HAProxy restarts or reloads (the runtime API); a rollback sets it {back} again"));
    Ok(p)
}

// ------------------------------------------------------------------------------- Squid

/// "key = value" lines of the counters page.
pub fn parse_counters(t: &str) -> BTreeMap<String, f64> {
    t.lines().filter_map(|l| l.split_once(" = ")).filter_map(|(k, v)| Some((k.trim().to_string(), v.split_whitespace().next()?.parse().ok()?))).collect()
}

/// Squid's first http_port, as a local address.
fn squid_addr() -> String {
    for l in crate::util::read("/etc/squid/squid.conf").lines() {
        if let Some(p) = l.trim().strip_prefix("http_port ") {
            let a = p.split_whitespace().next().unwrap_or("3128");
            return if let Ok(n) = a.parse::<u16>() { format!("127.0.0.1:{n}") } else { a.rsplit_once(':').and_then(|(h, n)| Some(super::local(h, n.parse().ok()?))).unwrap_or_else(|| "127.0.0.1:3128".into()) };
        }
    }
    "127.0.0.1:3128".into()
}

pub fn squid(s: &mut Session, x: &mut Sample) {
    let addr = squid_addr();
    let c = match super::net::get(&addr, "/squid-internal-mgr/counters") {
        Ok(r) if r.status == 200 => parse_counters(&r.body),
        Ok(r) => return x.errors.push(format!("Squid's cache manager at {addr} answered {} (http_access must allow localhost manager)", r.status)),
        Err(e) => return x.errors.push(e),
    };
    let g = |k: &str| c.get(k).copied().unwrap_or(0.0);
    let (req, hits) = (g("client_http.requests"), g("client_http.hits"));
    x.counter("squid_requests", req);
    x.counter("squid_hits", hits);
    x.counter("squid_errors", g("client_http.errors"));
    x.counter("squid_kbytes_out", g("client_http.kbytes_out"));
    x.counter("squid_server_requests", g("server.all.requests"));
    let r = s.rate("squid_requests", req, x.at);
    x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
    if let (Some(dr), Some(dh)) = (s.delta("squid_requests", req), s.delta("squid_hits", hits))
        && dr > 0.0
    {
        x.signal("hit", "Cache hits", dh * 100.0 / dr, format!("{:.0}% of requests", dh * 100.0 / dr));
    }
    if let Ok(r) = super::net::get(&addr, "/squid-internal-mgr/info")
        && r.status == 200
    {
        let info: BTreeMap<String, String> = r.body.lines().filter_map(|l| l.trim().split_once(":\t").or_else(|| l.trim().split_once(':'))).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
        if let Some(n) = info.get("Number of clients accessing cache").and_then(|v| v.parse::<f64>().ok()) {
            x.signal("clients", "Clients", n, format!("{n:.0}"));
        }
        let rows = ["Hits as % of all requests", "Hits as % of bytes sent", "Average HTTP requests per minute since start", "Number of file desc currently in use", "Storage Mem size", "UP Time"].iter().filter_map(|k| info.get(*k).map(|v| row(*k, vec![k.to_string(), v.clone()]))).collect();
        x.list("info", "Cache manager info", &["WHAT", "VALUE"], rows);
    }
    x.sources.push(format!("Squid's cache manager at http://{addr}/squid-internal-mgr/"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx(n: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/appstats").join(n)).unwrap()
    }

    /// HAProxy 2.8's real output (the lab: two servers behind one frontend).
    #[test]
    fn haproxy_real() {
        let rows = parse_stat(&fx("haproxy-stat.csv"));
        assert_eq!(rows.iter().map(|r| format!("{}/{} {}", r["pxname"], r["svname"], r["status"])).collect::<Vec<_>>(), ["lab/FRONTEND OPEN", "webs/nginx UP", "webs/apache UP", "webs/BACKEND UP"]);
        let s = Session::default();
        let mut x = Sample::default();
        servers(&rows, &s, &mut x);
        let srv = x.lists.iter().find(|l| l.id == "servers").unwrap();
        assert_eq!(srv.rows.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(), ["webs/nginx", "webs/apache"]);
        assert_eq!(x.signals.iter().find(|g| g.key == "servers").unwrap().text, "2 of 2");
        let info = parse_info(&fx("haproxy-info.txt"));
        assert!(info.contains_key("CumReq") && info.contains_key("CurrConns"));
        assert_eq!(socket_of("global\n    stats socket /run/haproxy/admin.sock mode 660 level admin\n"), Some(("/run/haproxy/admin.sock".into(), "admin".into())));
        assert_eq!(socket_of("global\n  stats socket /var/lib/haproxy/stats\n"), Some(("/var/lib/haproxy/stats".into(), "operator".into())));
        assert!(valid("webs/nginx") && !valid("webs/a b") && !valid("webs") && !valid("a/b;c"));
    }

    /// A server down and a queue: critical and warn, named.
    #[test]
    fn haproxy_down() {
        let t = "# pxname,svname,qcur,scur,slim,status,type,check_status\nfe,FRONTEND,,900,1000,OPEN,0,\nb,s1,0,0,,DOWN,2,L4CON\nb,s2,0,3,,UP,2,L7OK\nb,BACKEND,12,3,,UP,1,\n";
        let mut s = Session::default();
        let mut x = Sample::default();
        servers(&parse_stat(t), &s, &mut x);
        super::super::judge(&mut s, &mut x);
        let lv: Vec<(&str, Level)> = x.insights.iter().map(|i| (i.id.as_str(), i.level)).collect();
        assert!(lv.contains(&("down:b/s1", Level::Crit)) && lv.contains(&("queue:b", Level::Warn)) && lv.contains(&("sessions:fe", Level::Warn)), "{lv:?}");
    }

    #[test]
    fn squid_real() {
        let c = parse_counters(&fx("squid-counters.txt"));
        assert_eq!((c["client_http.requests"], c["client_http.hits"]), (135.0, 133.0));
    }
}
