// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Proxies and caches: HAProxy, Varnish and Squid.
//!
//! | Source | Format | Reference |
//! |---|---|---|
//! | HAProxy `show info` | "Key: value": CurrConns, CumConns, CumReq, ConnRate, SessRate, Maxconn | HAProxy management guide 3.2 |
//! | HAProxy `show stat` | CSV, the header line starting "# pxname,svname,...": read by name. scur/slim, stot, rate, req_rate (frontends), req_tot, hrsp_1xx-5xx, qcur, status, check_status, type (0 frontend, 1 backend, 2 server) | same |
//! | HAProxy `set server B/S state ready\|drain\|maint` | needs the socket at `level admin` (Debian's default; Fedora's socket has none, which means operator) | same |
//! | `varnishstat -j` | {"version": 1, "counters": {name: {value, flag, format}}} in 6.5+, counters at the top level before: MAIN.client_req, cache_hit/miss, backend_fail, sess_dropped, threads_limited, thread_queue_len, n_lru_nuked; MGT.child_panic; VBE.<vcl>.<backend>.req/conn/fail | varnishstat(1), varnish-counters(7) |
//! | `varnishadm backend.list -j` / `backend.set_health NAME sick\|healthy\|auto` / `ban req.url ~ .` | admin_health and probe_message per backend; the name is a glob | varnish-cli(7) |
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
    let (mut up, mut all, mut unknown) = (0, 0, 0);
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
                // no `check` on its server line: HAProxy sends it traffic and can't say how it is
                let unchecked = st == "no check";
                if unchecked {
                    unknown += 1;
                } else {
                    all += 1;
                }
                if st.starts_with("UP") {
                    up += 1;
                }
                let lvl = match st.as_str() {
                    s if s.starts_with("UP") => Level::Ok,
                    s if unchecked || s.starts_with("MAINT") || s.starts_with("DRAIN") || s.starts_with("NOLB") => Level::Note,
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
    if all + unknown > 0 {
        let rest = if unknown > 0 { format!("{unknown} not checked") } else { String::new() };
        x.signal("servers", "Servers up", up as f64, [if all > 0 { format!("{up} of {all}") } else { String::new() }, rest].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", "));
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

// ------------------------------------------------------------------------------- Varnish

/// `varnishstat -j`: name -> value. Varnish 6.5 and later nest the counters under "counters"
/// next to "version"; older ones put them at the top level next to "timestamp".
pub fn parse_varnishstat(t: &str) -> BTreeMap<String, f64> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(t) else { return BTreeMap::new() };
    let c = v.get("counters").unwrap_or(&v);
    c.as_object().map(|m| m.iter().filter_map(|(k, x)| Some((k.clone(), x.get("value")?.as_f64()?))).collect()).unwrap_or_default()
}

/// One backend from `varnishadm backend.list -j`: name, admin state, probe result.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VBackend {
    pub name: String,
    /// "probe" (follows its probe), "healthy" or "sick" (set by hand; without a probe "auto"
    /// shows as healthy too).
    pub admin: String,
    /// The probe's good/total and verdict: "0/0 healthy" without a probe.
    pub probe: String,
    pub healthy: bool,
}

/// `backend.list -j`: [version, [argv], time, {name: {admin_health, probe_message: [good,
/// total, "healthy"|"sick"]}}]. Varnish without JSON for it: the text table (name, admin,
/// then the rest).
pub fn parse_backends(t: &str) -> Vec<VBackend> {
    if let Ok(serde_json::Value::Array(a)) = serde_json::from_str::<serde_json::Value>(t)
        && let Some(m) = a.get(3).and_then(|m| m.as_object())
    {
        return m
            .iter()
            .map(|(name, b)| {
                let pm = b.get("probe_message").and_then(|p| p.as_array()).cloned().unwrap_or_default();
                let verdict = pm.get(2).and_then(|x| x.as_str()).unwrap_or("").to_string();
                let probe = match (pm.first().and_then(|x| x.as_u64()), pm.get(1).and_then(|x| x.as_u64())) {
                    (Some(g), Some(n)) => format!("{g}/{n} {verdict}"),
                    _ => verdict.clone(),
                };
                let admin = b.get("admin_health").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let healthy = admin == "healthy" || (admin != "sick" && verdict != "sick");
                VBackend { name: name.clone(), admin, probe, healthy }
            })
            .collect();
    }
    t.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 3).then(|| {
                let rest = f[2..].join(" ");
                let healthy = f[1] != "sick" && !rest.to_lowercase().contains("sick");
                VBackend { name: f[0].to_string(), admin: f[1].to_lowercase(), probe: rest, healthy }
            })
        })
        .collect()
}

/// The instance name varnishd was started with (`-n NAME`), if any: varnishstat and varnishadm
/// need it to find a named instance.
pub fn instance(app: &crate::sys::apps::App) -> Option<String> {
    app.units.iter().find_map(|u| {
        let w: Vec<&str> = u.argv.split_whitespace().collect();
        w.iter().position(|a| *a == "-n").and_then(|i| w.get(i + 1)).map(|n| n.to_string())
    })
}

/// varnishstat or varnishadm with the instance's -n first.
fn vcmd<'a>(bin: &'a str, n: &'a Option<String>, rest: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec![bin];
    if let Some(n) = n {
        v.extend(["-n", n.as_str()]);
    }
    v.extend(rest);
    v
}

pub fn varnish(app: &crate::sys::apps::App, s: &mut Session, x: &mut Sample) {
    let n = instance(app);
    let o = crate::util::run(&vcmd("varnishstat", &n, &["-j"]));
    let c = parse_varnishstat(&o.out);
    if c.is_empty() {
        return x.errors.push(format!("varnishstat -j: {}", o.err.lines().next().unwrap_or("no counters (is varnishd running? a named instance needs -n)")));
    }
    let g = |k: &str| c.get(k).copied().unwrap_or(0.0);
    for k in ["MAIN.client_req", "MAIN.cache_hit", "MAIN.cache_miss", "MAIN.cache_hitpass", "MAIN.backend_conn", "MAIN.backend_fail", "MAIN.sess_dropped", "MAIN.sess_fail", "MAIN.threads_limited", "MAIN.n_lru_nuked", "MGT.child_panic", "MGT.child_died"] {
        x.counter(k, g(k));
    }
    let r = s.rate("MAIN.client_req", g("MAIN.client_req"), x.at);
    x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
    // the hit ratio over the last interval, or since start on the first read
    let (h, m) = match (s.delta("MAIN.cache_hit", g("MAIN.cache_hit")), s.delta("MAIN.cache_miss", g("MAIN.cache_miss"))) {
        (Some(h), Some(m)) => (h, m),
        _ => (g("MAIN.cache_hit"), g("MAIN.cache_miss")),
    };
    if h + m > 0.0 {
        let ratio = h * 100.0 / (h + m);
        x.signal("hits", "Cache hits", ratio, format!("{ratio:.1}% of lookups"));
        if h + m >= 100.0 {
            x.checks.push(Check::new("hit_ratio", ratio, format!("{ratio:.1}% of cache lookups hit"), "warn under 70% (clears at 75%), critical under 60% (clears at 65%), over at least 100 lookups: Checkmk's varnish_ratios", "Most requests go to the backend: cookies, Vary or Cache-Control: private/no-cache on responses usually stop caching (varnishlog shows why per request). Some sites can't cache much, and then a low ratio is normal.").warn(70.0, 75.0).crit(60.0, 65.0).lower());
        }
    }
    let objects = g("MAIN.n_object");
    x.gauge("objects", objects);
    let used = g("SMA.s0.g_bytes");
    let free = g("SMA.s0.g_space");
    x.signal("objects", "Objects", objects, if used + free > 0.0 { format!("{objects:.0} cached, {} of {} memory", crate::util::fmt_bytes(used as u64), crate::util::fmt_bytes((used + free) as u64)) } else { format!("{objects:.0} cached") });
    x.signal("threads", "Threads", g("MAIN.threads"), format!("{:.0} worker threads, {:.0} requests waiting", g("MAIN.threads"), g("MAIN.thread_queue_len")));
    // backend connections that worked, of all tried, since the last read
    if let (Some(ok), Some(bad)) = (s.delta("MAIN.backend_conn", g("MAIN.backend_conn")), s.delta("MAIN.backend_fail", g("MAIN.backend_fail")))
        && ok + bad >= 10.0
    {
        let pct = ok * 100.0 / (ok + bad);
        x.checks.push(Check::new("backend_ok", pct, format!("{pct:.0}% of backend connections worked ({bad:.0} failed) since the last read"), "warn under 70% (clears at 80%), critical under 60% (clears at 70%), over at least 10 attempts: Checkmk's varnish_ratios backend success ratio", "Varnish couldn't connect to a backend: it is down, refusing or at max_connections. The backends list shows which.").warn(70.0, 80.0).crit(60.0, 70.0).lower());
    }
    if let Some(d) = s.delta("MAIN.sess_dropped", g("MAIN.sess_dropped")) {
        x.checks.push(Check::new("dropped", d, format!("{d:.0} client connections dropped since the last read"), "any: no threads were free and the queue was full (thread_queue_limit)", "Raise thread_pool_max, or find what keeps workers busy (slow backends).").warn(1.0, 1.0).crit(10.0, 1.0));
    }
    if let Some(d) = s.delta("MAIN.threads_limited", g("MAIN.threads_limited")) {
        x.checks.push(Check::new("threads_limited", d, format!("Varnish wanted more threads {d:.0} times since the last read"), "any: thread_pool_max was reached", "Requests wait for a free worker thread (thread_queue_len shows how many).").warn(1.0, 1.0));
    }
    if let Some(d) = s.delta("MAIN.n_lru_nuked", g("MAIN.n_lru_nuked")) {
        x.signal("nuked", "Evicted", d, format!("{d:.0} objects pushed out for space since the last read"));
    }
    if let Some(d) = s.delta("MGT.child_panic", g("MGT.child_panic")).filter(|d| *d > 0.0) {
        x.checks.push(Check::new("panic", d, format!("the cache process panicked {d:.0} times since the last read"), "any: a panic restarts the cache process and empties the cache", "varnishadm panic.show prints the last panic.").crit(1.0, 1.0));
    }
    // the backends and their counters (VBE.<vcl>.<backend>.req, .fail)
    let b = crate::util::run(&vcmd("varnishadm", &n, &["backend.list", "-j"]));
    let mut bs = parse_backends(&b.out);
    if bs.is_empty() {
        bs = parse_backends(&crate::util::run(&vcmd("varnishadm", &n, &["backend.list"])).out);
    }
    let sick = bs.iter().filter(|b| !b.healthy).count() as f64;
    let rows = bs
        .iter()
        .map(|vb| {
            let k = |n: &str| c.get(&format!("VBE.{}.{n}", vb.name)).copied();
            let mut r = row(vb.name.clone(), vec![vb.name.clone(), vb.admin.clone(), vb.probe.clone(), k("conn").map_or("-".into(), |v| format!("{v:.0}")), k("req").map_or("-".into(), super::short), k("fail").map_or("-".into(), |v| format!("{v:.0}"))]);
            r.level = if vb.healthy { Level::Ok } else { Level::Warn };
            r
        })
        .collect();
    if !bs.is_empty() {
        x.checks.push(Check::new("sick", sick, format!("{sick:.0} of {} backends sick", bs.len()), "any: Datadog's varnish.backend_healthy check is critical for a sick backend", "Varnish sends nothing to a sick backend; with all of them sick it serves only what it has cached (or errors). u lets a backend follow its probe again.").warn(1.0, 1.0).crit(bs.len() as f64, bs.len() as f64));
        x.list("backends", "Backends", &["BACKEND", "ADMIN", "PROBE", "CONNS", "REQUESTS", "FAILED"], rows);
    } else if b.code != 0 {
        x.errors.push(format!("varnishadm backend.list: {}", b.err.lines().next().unwrap_or("failed (it reads /etc/varnish/secret)")));
    }
    x.sources.push("varnishstat -j; varnishadm backend.list".into());
}

/// A backend name as backend.list shows it (vcl.backend). set_health takes a glob, so `*`, `?`,
/// `[` would reach more than one backend: names with them are refused.
fn backend_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 128 && !n.starts_with('-') && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn varnish_action(app: &crate::sys::apps::App, act: &str, key: &str) -> Result<Plan, String> {
    let n = instance(app);
    if act == "flush-cache" {
        let mut p = Plan::new("Invalidate everything Varnish has cached", "app:varnish").step(Step::run(&vcmd("varnishadm", &n, &["ban", "req.url", "~", "."])));
        p.notes.push("one-way: every object is banned (varnishadm ban req.url ~ .), so each is fetched from the backends again on its next request; expect a burst of backend traffic".into());
        return Ok(p);
    }
    if !matches!(act, "sick" | "auto") {
        return Err(format!("Varnish backends can be set sick or back to auto, or the cache emptied, not {}", crate::util::sanitize(act)));
    }
    if !backend_name(key) {
        return Err(format!("{} isn't a backend name", crate::util::sanitize(key)));
    }
    // its state now, for the rollback: probe -> auto, healthy and sick as they are
    let bs = parse_backends(&crate::util::run(&vcmd("varnishadm", &n, &["backend.list", "-j"])).out);
    let now = bs.iter().find(|b| b.name == key).ok_or_else(|| format!("Varnish has no backend {key}"))?;
    let back = match now.admin.as_str() {
        "sick" => "sick",
        "healthy" => "healthy",
        _ => "auto",
    };
    if (act == "sick" && back == "sick") || (act == "auto" && back == "auto") {
        return Err(format!("{key} is {} already", now.admin));
    }
    let what = if act == "sick" { "Take Varnish backend {key} out (sick)" } else { "Let Varnish backend {key} follow its probe (auto)" }.replace("{key}", key);
    let mut p = Plan::new(what, "app:varnish").step(Step::run_undo(&vcmd("varnishadm", &n, &["backend.set_health", key, act]), &vcmd("varnishadm", &n, &["backend.set_health", key, back])));
    p.notes.push(if act == "sick" { "Varnish sends it no new requests; what is cached is still served".into() } else { "with a probe, its health follows the probe; without one it counts as healthy".to_string() });
    p.notes.push(format!("until the VCL is reloaded or Varnish restarts; a rollback sets it {back} again"));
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

    /// Varnish 7.1's counters (nested under "counters") and the older shape (top level, next to
    /// "timestamp"); backend.list -j and its text table.
    #[test]
    fn varnish_counters_and_backends() {
        let c = parse_varnishstat(&fx("varnishstat.json"));
        assert!(c.len() > 300);
        assert!(c["MAIN.client_req"] >= c["MAIN.cache_hit"] && c.contains_key("VBE.boot.default.req") && c.contains_key("MGT.child_panic"));
        let old = parse_varnishstat(r#"{"timestamp": "2020-01-01T00:00:00", "MAIN.client_req": {"description": "Good client requests received", "flag": "c", "format": "i", "value": 42}}"#);
        assert_eq!(old.get("MAIN.client_req"), Some(&42.0));
        assert!(!old.contains_key("timestamp"));
        let b = parse_backends(&fx("varnish-backends.json"));
        assert_eq!(b, vec![VBackend { name: "boot.default".into(), admin: "healthy".into(), probe: "0/0 healthy".into(), healthy: true }]);
        let t = parse_backends("Backend name   Admin      Probe    Health     Last change\nboot.web1   sick     0/0      healthy    Sun, 13 Dec 2026 02:43:02 GMT\nboot.web2   probe    2/5      sick    Sun, 13 Dec 2026 02:43:02 GMT\n");
        assert_eq!((t[0].admin.as_str(), t[0].healthy, t[1].healthy), ("sick", false, false));
        assert!(!backend_name("boot.*") && !backend_name("boot.web1 sick") && backend_name("boot.web-1_a"));
        assert_eq!(vcmd("varnishadm", &Some("web".into()), &["backend.list"]), ["varnishadm", "-n", "web", "backend.list"]);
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

    /// A server without `check` has the status "no check" (stats-proxy.c, srv_hlt_st) and takes traffic:
    /// it isn't down. One leaving the balance while its check fails is "NOLB 1/2".
    #[test]
    fn haproxy_servers_without_checks() {
        let t = "# pxname,svname,qcur,scur,slim,status,type,check_status\nb,s1,0,0,,no check,2,\nb,s2,0,3,,no check,2,\nb,s3,0,0,,NOLB 1/2,2,L7STS\nb,s4,0,0,,UP,2,L7OK\n";
        let mut s = Session::default();
        let mut x = Sample::default();
        servers(&parse_stat(t), &s, &mut x);
        super::super::judge(&mut s, &mut x);
        assert!(x.insights.iter().all(|i| i.level < Level::Warn), "{:?}", x.insights);
        assert_eq!(x.signals.iter().find(|g| g.key == "servers").unwrap().text, "1 of 2, 2 not checked");
        let rows = &x.lists.iter().find(|l| l.id == "servers").unwrap().rows;
        assert_eq!(rows.iter().map(|r| r.level).collect::<Vec<_>>(), [Level::Note, Level::Note, Level::Note, Level::Ok]);
    }

    #[test]
    fn squid_real() {
        let c = parse_counters(&fx("squid-counters.txt"));
        assert_eq!((c["client_http.requests"], c["client_http.hits"]), (135.0, 133.0));
    }
}
