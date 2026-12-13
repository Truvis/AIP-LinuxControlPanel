// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! PHP-FPM: each pool's status page, read straight from the pool's socket over FastCGI (what
//! `cgi-fcgi -bind -connect` does), so no web server has to route it.
//!
//! | Source | What | Reference |
//! |---|---|---|
//! | the pools: /etc/php/*/fpm/pool.d/*.conf (Debian), /etc/php-fpm.d/*.conf (RHEL) | `[name]` sections; `listen`, `pm`, `pm.max_children`, `pm.status_path` (not set by default) | php.net fpm configuration; www.conf |
//! | the status page, `?json&full` | "accepted conn", "listen queue", "max listen queue", "idle processes", "active processes", "total processes", "max children reached", "slow requests"; per process: pid, state, requests, "request duration" (µs), "request method", "request uri", script, "last request cpu", "last request memory" | php.net fpm.status |
//!
//! Without a status page the pool is offered one (`pm.status_path = /fpm-status`): only what
//! reaches the pool's own socket can ask for it, the config is checked with `php-fpm -t`, and
//! the pools reload.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Check, Level, Sample, Session, row};
use crate::engine::{Plan, Step};
use crate::sys::apps::App;

/// One pool, as its file says.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pool {
    pub name: String,
    pub file: String,
    pub listen: String,
    pub status_path: String,
    pub max_children: Option<f64>,
}

/// The pool files' `[name]` sections and their settings (`;` comments).
pub fn parse_pools(file: &str, text: &str) -> Vec<Pool> {
    let mut v: Vec<Pool> = Vec::new();
    for l in text.lines() {
        let l = l.split(';').next().unwrap_or("").trim();
        if let Some(n) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            if n != "global" {
                v.push(Pool { name: n.to_string(), file: file.to_string(), ..Default::default() });
            }
            continue;
        }
        let Some((k, val)) = l.split_once('=') else { continue };
        let Some(p) = v.last_mut() else { continue };
        let val = val.trim().trim_matches('"').to_string();
        match k.trim() {
            "listen" => p.listen = val,
            "pm.status_path" => p.status_path = val,
            "pm.max_children" => p.max_children = val.parse().ok(),
            _ => {}
        }
    }
    v
}

/// Every pool on the machine.
pub fn pools() -> Vec<Pool> {
    let mut files: Vec<String> = Vec::new();
    for dir in std::fs::read_dir("/etc/php").into_iter().flatten().flatten().map(|e| e.path().join("fpm/pool.d")).chain([std::path::PathBuf::from("/etc/php-fpm.d")]) {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            files.extend(rd.flatten().map(|e| e.path().to_string_lossy().into_owned()).filter(|f| f.ends_with(".conf")));
        }
    }
    files.sort();
    files.iter().flat_map(|f| parse_pools(f, &crate::util::read(f))).collect()
}

/// A pool's listen setting as a FastCGI target: a socket path, or "host:port" ("9000" alone is
/// every address on that port).
fn target(listen: &str) -> String {
    if listen.starts_with('/') {
        return listen.to_string();
    }
    match listen.parse::<u16>() {
        Ok(p) => format!("127.0.0.1:{p}"),
        Err(_) => listen.rsplit_once(':').and_then(|(h, p)| Some(super::local(h.trim_matches(['[', ']']), p.parse().ok()?))).unwrap_or_else(|| listen.to_string()),
    }
}

pub fn php_fpm(s: &mut Session, x: &mut Sample) {
    let ps = pools();
    if ps.is_empty() {
        return x.errors.push("no PHP-FPM pool files found (/etc/php/*/fpm/pool.d, /etc/php-fpm.d)".into());
    }
    let mut procs: Vec<super::Row> = Vec::new();
    let mut prows = Vec::new();
    let (mut accepted, mut active, mut idle, mut queue, mut slow, mut maxed, mut read_any) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, false);
    for p in &ps {
        if p.status_path.is_empty() {
            prows.push(row(p.name.clone(), vec![p.name.clone(), p.listen.clone(), "no status page".into(), "-".into(), "-".into(), "-".into(), "-".into()]));
            continue;
        }
        let t = target(&p.listen);
        let body = match super::net::fastcgi(&t, &[("SCRIPT_NAME", &p.status_path), ("SCRIPT_FILENAME", &p.status_path), ("REQUEST_METHOD", "GET"), ("QUERY_STRING", "json&full"), ("SERVER_PROTOCOL", "HTTP/1.1")]) {
            Ok(b) => b,
            Err(e) => {
                x.errors.push(format!("pool {}: {e}", p.name));
                continue;
            }
        };
        let Ok(v) = serde_json::from_str::<Value>(&body) else {
            x.errors.push(format!("pool {}: the status page isn't JSON", p.name));
            continue;
        };
        read_any = true;
        let f = |k: &str| v.get(k).and_then(Value::as_f64).unwrap_or(0.0);
        accepted += f("accepted conn");
        active += f("active processes");
        idle += f("idle processes");
        queue += f("listen queue");
        slow += f("slow requests");
        maxed += f("max children reached");
        prows.push(row(p.name.clone(), vec![p.name.clone(), p.listen.clone(), v.get("process manager").and_then(Value::as_str).unwrap_or("").to_string(), format!("{:.0}", f("active processes")), format!("{:.0}", f("idle processes")), p.max_children.map_or("-".into(), |m| format!("{m:.0}")), format!("{:.0}", f("listen queue"))]));
        for pr in v.get("processes").and_then(Value::as_array).into_iter().flatten() {
            let g = |k: &str| pr.get(k).cloned().unwrap_or(Value::Null);
            let n = |k: &str| g(k).as_f64().unwrap_or(0.0);
            let st = g("state").as_str().unwrap_or("").to_string();
            let mut r = row(n("pid").to_string(), vec![p.name.clone(), format!("{:.0}", n("pid")), st.clone(), format!("{:.0}", n("requests")), format!("{:.0}", n("request duration") / 1000.0), g("request method").as_str().unwrap_or("").to_string(), g("request uri").as_str().unwrap_or("").to_string(), g("script").as_str().unwrap_or("").to_string(), format!("{:.1}", n("last request cpu")), crate::util::fmt_bytes(n("last request memory") as u64)]);
            r.level = if st == "Running" && n("request duration") > 30_000_000.0 { Level::Warn } else { Level::Ok };
            procs.push(r);
        }
    }
    x.list("pools", "Pools", &["POOL", "LISTEN", "PM", "ACTIVE", "IDLE", "MAX", "QUEUE"], prows);
    if ps.iter().any(|p| p.status_path.is_empty()) {
        x.offer("status-page", format!("{} of {} pools have no status page: add one (pm.status_path, answered only on the pool's own socket) for their workers, queue and requests", ps.iter().filter(|p| p.status_path.is_empty()).count(), ps.len()), "reload");
    }
    if !read_any {
        return;
    }
    x.counter("fpm_accepted", accepted);
    x.counter("fpm_slow", slow);
    x.counter("fpm_maxed", maxed);
    let r = s.rate("fpm_accepted", accepted, x.at);
    x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
    let max: f64 = ps.iter().filter_map(|p| p.max_children).sum();
    x.signal("workers", "Workers busy", active, format!("{active:.0} busy, {idle:.0} idle{}", if max > 0.0 { format!(" of {max:.0}") } else { String::new() }));
    x.signal("queue", "Waiting", queue, format!("{queue:.0} requests"));
    x.checks.push(Check::new("queue", queue, format!("{queue:.0} requests waiting for a free worker"), "no common default: ctrlpanel warns at any (PHP-FPM's own pm.status page counts them)", "Every worker is busy: requests wait in the socket's backlog. pm.max_children may be too low, or scripts too slow (the processes list shows what each runs).").warn(1.0, 1.0));
    if let Some(d) = s.delta("fpm_maxed", maxed) {
        x.checks.push(Check::new("maxed", d, format!("the process limit (pm.max_children) was hit {d:.0} times since the last read"), "any: the limit stops new workers, so requests queue", "Raise pm.max_children if the memory allows, or find the slow requests.").warn(1.0, 1.0));
    }
    if let Some(d) = s.delta("fpm_slow", slow) {
        x.signal("slow", "Slow requests", d, format!("{d:.0} since the last read"));
    }
    x.list("processes", "Workers", &["POOL", "PID", "STATE", "REQUESTS", "LAST MS", "METHOD", "URI", "SCRIPT", "CPU %", "MEMORY"], procs);
    x.sources.push("each pool's status page over FastCGI on its own socket".into());
}

/// Add `pm.status_path = /fpm-status` to every pool without one: the pool files are written,
/// `php-fpm -t` checks them (each written file comes back if it fails), and the pools reload.
/// The page answers only what reaches the pool's socket.
pub fn status_plan(app: &App) -> Result<Plan, String> {
    let ps = pools();
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in ps.iter().filter(|p| p.status_path.is_empty()) {
        files.entry(p.file.clone()).or_default().push(p.name.clone());
    }
    if files.is_empty() {
        return Err("every pool has a status page already".into());
    }
    let mut plan: Option<Plan> = None;
    for (file, names) in &files {
        let content = with_status(&crate::util::read(file), names);
        match plan.as_mut() {
            // the first file makes the plan (its check, reload and undo); the others are written
            // before the check
            None => plan = Some(crate::sys::apps::edit_plan(app, file, &content, true)),
            Some(p) => {
                let at = p.steps.iter().position(|s| matches!(s, Step::Check { .. })).unwrap_or(p.steps.len());
                p.steps.insert(at, Step::Write { path: file.clone(), content, mode: 0o644 });
            }
        }
    }
    let mut p = plan.unwrap_or_else(|| Plan::new("", ""));
    p.title = format!("Add PHP-FPM's status page (pm.status_path) to {} pools", files.values().map(Vec::len).sum::<usize>());
    p.notes.push("PHP-FPM answers /fpm-status only to what reaches the pool's socket; nginx and Apache pass it on only if a location is added for it".into());
    Ok(p)
}

/// A pool file with `pm.status_path = /fpm-status` under each of these pools' `[name]` lines.
fn with_status(text: &str, names: &[String]) -> String {
    let mut out = String::new();
    for l in text.lines() {
        out.push_str(l);
        out.push('\n');
        if let Some(n) = l.trim().strip_prefix('[').and_then(|r| r.strip_suffix(']'))
            && names.iter().any(|x| x == n)
        {
            out.push_str("; Added by ctrlpanel: the pool's status for Apps > Activity, on its own socket only\npm.status_path = /fpm-status\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_files() {
        let p = parse_pools("/etc/php/8.3/fpm/pool.d/www.conf", "; a comment\n[www]\nuser = www-data\nlisten = /run/php/php8.3-fpm.sock\npm = dynamic\npm.max_children = 5\n;pm.status_path = /status\n[api]\nlisten = 127.0.0.1:9001\npm.status_path = /st ; inline\n");
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].listen.as_str(), p[0].status_path.as_str(), p[0].max_children), ("/run/php/php8.3-fpm.sock", "", Some(5.0)));
        assert_eq!((p[1].listen.as_str(), p[1].status_path.as_str()), ("127.0.0.1:9001", "/st"));
        assert_eq!((target("9000"), target("/run/a.sock"), target("[::1]:9000")), ("127.0.0.1:9000".into(), "/run/a.sock".into(), "[::1]:9000".into()));
    }
}
