// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Prometheus and OpenMetrics pages: many apps serve one (Grafana, etcd, InfluxDB, Caddy's
//! admin API, Prometheus itself, exporters). For an app without a reader of its own, its own
//! listening ports are tried for `/metrics` once every 5 minutes; a page with `# TYPE` lines
//! counts. Ports of protocols that log a stray HTTP request as an attack (Redis) or an error
//! (SMTP, IMAP, databases) are never tried.
//!
//! The text format (exposition 0.0.4, prometheus.io/docs/instrumenting/exposition_formats):
//! `# TYPE name counter|gauge|histogram|summary|untyped`, samples `name{label="v",...} value
//! [timestamp]`; OpenMetrics 1.0 adds `# UNIT`, `# EOF` and `_total` counters.

use std::collections::BTreeMap;

use super::{Level, Sample, Session, row};
use crate::sys::apps::App;

/// One sample line.
#[derive(Clone, Debug, PartialEq)]
pub struct PSample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

/// A page: its samples and each family's type.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    pub samples: Vec<PSample>,
    pub types: BTreeMap<String, String>,
}

/// Labels in braces, with \\, \" and \n escapes.
fn labels(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    loop {
        let name: String = it.by_ref().skip_while(|c| *c == ',' || c.is_whitespace()).take_while(|c| *c != '=').collect();
        if name.is_empty() || it.next() != Some('"') {
            break;
        }
        let mut v = String::new();
        while let Some(c) = it.next() {
            match c {
                '\\' => match it.next() {
                    Some('n') => v.push('\n'),
                    Some(o) => v.push(o),
                    None => break,
                },
                '"' => break,
                o => v.push(o),
            }
        }
        out.push((name.trim().to_string(), v));
    }
    out
}

/// Parse a page; lines that don't parse are skipped.
pub fn parse(text: &str) -> Page {
    let mut p = Page::default();
    for l in text.lines() {
        let l = l.trim();
        if let Some(rest) = l.strip_prefix("# TYPE ") {
            let mut w = rest.split_whitespace();
            if let (Some(n), Some(t)) = (w.next(), w.next()) {
                p.types.insert(n.to_string(), t.to_string());
            }
            continue;
        }
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (head, rest) = match l.find('{') {
            Some(i) => {
                // the last one after it: a line that closes before it opens has no labels
                let Some(j) = l[i..].rfind('}').map(|j| i + j) else { continue };
                (&l[..i], (labels(&l[i + 1..j]), l[j + 1..].trim()))
            }
            None => match l.split_once(char::is_whitespace) {
                Some((n, r)) => (n, (Vec::new(), r.trim())),
                None => continue,
            },
        };
        let Some(v) = rest.1.split_whitespace().next().and_then(|v| match v {
            "+Inf" => Some(f64::INFINITY),
            "-Inf" => Some(f64::NEG_INFINITY),
            o => o.parse::<f64>().ok(),
        }) else {
            continue;
        };
        p.samples.push(PSample { name: head.to_string(), labels: rest.0, value: v });
    }
    p
}

impl Page {
    /// The sum of a family's samples.
    pub fn sum(&self, name: &str) -> Option<f64> {
        let v: Vec<f64> = self.samples.iter().filter(|s| s.name == name).map(|s| s.value).collect();
        (!v.is_empty()).then(|| v.iter().sum())
    }

    /// HTTP request counters (names ending in `requests_total` with "http" in them) summed, and
    /// those whose code or status label starts with 5.
    pub fn http_requests(&self) -> Option<(f64, f64)> {
        let reqs: Vec<&PSample> = self.samples.iter().filter(|s| s.name.ends_with("requests_total") && s.name.contains("http")).collect();
        if reqs.is_empty() {
            return None;
        }
        let total = reqs.iter().map(|s| s.value).sum();
        let errs = reqs.iter().filter(|s| s.labels.iter().any(|(k, v)| (k == "code" || k == "status" || k == "status_code") && v.starts_with('5'))).map(|s| s.value).sum();
        Some((total, errs))
    }
}

/// Ports that speak something other than HTTP and log a stray request: never probed.
const NOT_HTTP: [u16; 21] = [21, 22, 25, 53, 110, 143, 389, 465, 587, 636, 993, 995, 1433, 1521, 3306, 5432, 5672, 6379, 9092, 11211, 27017];

/// Look for a metrics page on the app's ports (cached), and read it.
pub fn probe(app: &App, s: &mut Session, x: &mut Sample) {
    let key = "prom".to_string();
    if !s.found.contains_key(&key) {
        let mut hit = String::new();
        for (h, port) in super::ports(app, s).into_iter().filter(|p| !NOT_HTTP.contains(&p.1)).take(6) {
            let addr = super::local(&h, port);
            if let Ok(r) = super::net::get(&addr, "/metrics")
                && r.status == 200
                && r.body.contains("# TYPE ")
            {
                hit = addr;
                break;
            }
        }
        s.found.insert(key.clone(), hit);
    }
    let addr = s.found[&key].clone();
    if addr.is_empty() {
        return;
    }
    let page = match super::net::get(&addr, "/metrics") {
        Ok(r) if r.status == 200 => parse(&r.body),
        Ok(r) => return x.errors.push(format!("http://{addr}/metrics answered {}", r.status)),
        Err(e) => return x.errors.push(e),
    };
    x.sources.push(format!("Prometheus metrics at http://{addr}/metrics"));
    read_page(&page, s, x);
}

/// The headline figures of a metrics page, and its families.
pub fn read_page(page: &Page, s: &Session, x: &mut Sample) {
    if let Some((total, errs)) = page.http_requests() {
        x.counter("http_requests", total);
        x.counter("http_5xx", errs);
        let r = s.rate("http_requests", total, x.at);
        x.signal("requests", "Requests", r.unwrap_or(0.0), super::per_s(r));
        if let (Some(dr), Some(de)) = (s.delta("http_requests", total), s.delta("http_5xx", errs))
            && dr >= 50.0
        {
            let pct = de * 100.0 / dr;
            x.checks.push(super::Check::new("5xx", pct, format!("{pct:.1}% of {dr:.0} requests since the last read answered 5xx"), "warn at 2% (clears at 1), critical at 5% (clears at 2), with at least 50 requests: Netdata's web_log defaults (Elastic: 5%)", "Server errors: the app or what it calls is failing. Its log says which requests.").warn(2.0, 1.0).crit(5.0, 2.0));
        }
    }
    if let Some(c) = page.sum("process_cpu_seconds_total") {
        x.counter("process_cpu_seconds", c);
    }
    // the families, largest series count first
    let mut fam: BTreeMap<&str, (usize, f64)> = BTreeMap::new();
    for smp in &page.samples {
        let base = ["_bucket", "_sum", "_count", "_total", "_created"].iter().find_map(|suf| smp.name.strip_suffix(suf)).unwrap_or(&smp.name);
        let e = fam.entry(base).or_default();
        e.0 += 1;
        if !smp.name.ends_with("_bucket") {
            e.1 += smp.value;
        }
    }
    let mut v: Vec<(&str, (usize, f64))> = fam.into_iter().collect();
    v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
    let rows = v.into_iter().take(60).map(|(n, (c, sum))| {
        let t = page.types.get(n).or_else(|| page.types.get(&format!("{n}_total"))).cloned().unwrap_or_else(|| "untyped".into());
        let mut r = row(n, vec![n.to_string(), t, c.to_string(), super::short(sum)]);
        r.level = Level::Ok;
        r
    });
    x.list("metrics", "Prometheus metrics (families)", &["FAMILY", "TYPE", "SERIES", "SUM"], rows.collect());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page() {
        let t = "# HELP http_requests_total Total.\n# TYPE http_requests_total counter\nhttp_requests_total{code=\"200\",method=\"get\"} 1027 1395066363000\nhttp_requests_total{code=\"500\",path=\"/a\\\"b\"} 3\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 12.5\nhttp_request_duration_seconds_bucket{le=\"+Inf\"} 1030\nbad line\nbad} 1 {\n# EOF\n";
        let p = parse(t);
        assert_eq!(p.samples.len(), 4);
        assert_eq!(p.samples[1].labels, vec![("code".to_string(), "500".to_string()), ("path".to_string(), "/a\"b".to_string())]);
        assert_eq!(p.http_requests(), Some((1030.0, 3.0)));
        assert_eq!(p.sum("process_cpu_seconds_total"), Some(12.5));
        assert_eq!(p.types.get("http_requests_total").map(String::as_str), Some("counter"));
        assert_eq!(p.samples[3].value, 1030.0);
    }
}
