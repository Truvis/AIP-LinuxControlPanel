// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! WHOIS over RDAP, the registries' JSON service (RFC 9082 queries, RFC 9083 answers): who holds
//! an address's network, an AS number or a domain name, and where to report abuse.
//!
//! The registry is found from IANA's bootstrap files (RFC 9224: data.iana.org/rdap/ipv4.json,
//! ipv6.json, asn.json, dns.json), kept for a week in the panel's cache; the longest matching
//! entry wins and only HTTPS servers are used. Registries redirect queries for what another
//! registry holds (ARIN to the RIPE NCC and back), so up to 4 redirects are followed, HTTPS only.
//!
//! A query goes over the network only when someone asks for it, and never for an address or AS
//! number that is private, reserved or for documentation (RFC 6890, RFC 6996, RFC 5398,
//! RFC 7300): those are answered here. Answers are capped at 2 MB and 20 seconds, and every
//! string in them is escaped before it is shown.

use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value as J;

use crate::util::sanitize;

const BOOTSTRAP: &str = "https://data.iana.org/rdap";
/// The largest answer read.
const CAP: usize = 2_000_000;
/// How long a bootstrap file is used before it is fetched again.
const BOOT_AGE: Duration = Duration::from_secs(7 * 86_400);
/// Where IP and AS queries go when there is no bootstrap file: ARIN's server redirects queries
/// for other registries' resources to them.
const FALLBACK: &str = "https://rdap.arin.net/registry/";

/// What was asked about.
#[derive(Clone, Debug, PartialEq)]
pub enum Query {
    Ip(IpAddr),
    Asn(u32),
    Domain(String),
}

impl std::fmt::Display for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Query::Ip(a) => write!(f, "{a}"),
            Query::Asn(n) => write!(f, "AS{n}"),
            Query::Domain(d) => write!(f, "{d}"),
        }
    }
}

/// An address, "AS15169" (or a bare number), or a domain name.
pub fn parse(s: &str) -> Result<Query, String> {
    let s = s.trim();
    if let Ok(ip) = s.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return Ok(Query::Ip(ip));
    }
    let digits = s.strip_prefix("AS").or_else(|| s.strip_prefix("as")).or_else(|| s.strip_prefix("As")).unwrap_or(s);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return digits.parse::<u32>().map(Query::Asn).map_err(|_| format!("{}: not an AS number (0 to 4294967295)", sanitize(s)));
    }
    let d = s.trim_end_matches('.').to_ascii_lowercase();
    let ok_label = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if d.len() <= 253 && d.contains('.') && d.split('.').all(ok_label) {
        return Ok(Query::Domain(d));
    }
    Err(format!("{}: not an address, an AS number or a domain name (a non-ASCII name needs its xn-- form)", sanitize(s)))
}

/// What an AS number is when it isn't anyone's on the Internet.
pub fn special_asn(n: u32) -> Option<&'static str> {
    Some(match n {
        0 => "reserved (RFC 7607)",
        23_456 => "AS_TRANS (RFC 6793)",
        64_496..=64_511 | 65_536..=65_551 => "for documentation (RFC 5398)",
        64_512..=65_534 | 4_200_000_000..=4_294_967_294 => "private use (RFC 6996)",
        65_535 | 4_294_967_295 => "reserved (RFC 7300)",
        _ => return None,
    })
}

/// A contact in the answer.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Contact {
    pub roles: Vec<String>,
    pub handle: String,
    pub name: String,
    pub emails: Vec<String>,
    pub phone: String,
    pub address: String,
    /// How deep in the answer it was (a registrant's abuse contact is 1).
    pub depth: u8,
}

/// The registry's answer.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Answer {
    pub query: String,
    /// "ip network", "autnum" or "domain".
    pub kind: String,
    /// The server that answered (after redirects).
    pub url: String,
    pub handle: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind_detail: String,
    pub country: String,
    /// "8.8.8.0 - 8.8.8.255", "AS15169".
    pub range: String,
    pub cidrs: Vec<String>,
    pub parent: String,
    pub status: Vec<String>,
    pub registered: String,
    pub changed: String,
    pub expires: String,
    pub abuse: Vec<String>,
    pub contacts: Vec<Contact>,
    pub nameservers: Vec<String>,
    pub registrar: String,
    pub remarks: Vec<String>,
    /// The registry's terms of use, where it links them.
    pub terms: String,
    pub port43: String,
    /// Set instead of the rest when nothing was asked: what the address or number is.
    pub local: String,
}

fn s(v: &J, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).map(sanitize).unwrap_or_default()
}

fn strs(v: &J, k: &str) -> Vec<String> {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).map(sanitize).take(20).collect()).unwrap_or_default()
}

/// A jCard property's text value (RFC 7095: [name, params, type, value...]).
fn vcard(e: &J, prop: &str) -> Vec<String> {
    let Some(props) = e.get("vcardArray").and_then(|v| v.get(1)).and_then(|v| v.as_array()) else { return vec![] };
    let mut out = vec![];
    for p in props.iter().take(200) {
        let Some(a) = p.as_array() else { continue };
        if a.first().and_then(|x| x.as_str()) != Some(prop) {
            continue;
        }
        if prop == "adr" {
            // the label parameter has the whole address; else the structured value's parts
            let label = a.get(1).and_then(|x| x.get("label")).and_then(|x| x.as_str()).unwrap_or("");
            let text = if !label.is_empty() {
                label.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(", ")
            } else {
                a.get(3).and_then(|x| x.as_array()).map(|p| p.iter().flat_map(|x| if let Some(a) = x.as_array() { a.iter().filter_map(|y| y.as_str()).collect() } else { x.as_str().into_iter().collect::<Vec<_>>() }).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(", ")).unwrap_or_default()
            };
            if !text.is_empty() {
                out.push(sanitize(&text));
            }
        } else if let Some(v) = a.get(3).and_then(|x| x.as_str()) {
            let v = v.strip_prefix("mailto:").or_else(|| v.strip_prefix("tel:")).unwrap_or(v);
            out.push(sanitize(v));
        }
    }
    out
}

fn contacts(es: &J, depth: u8, out: &mut Vec<Contact>) {
    let Some(a) = es.as_array() else { return };
    if depth > 4 {
        return;
    }
    for e in a.iter().take(40) {
        if out.len() >= 40 {
            return;
        }
        let mut emails = vcard(e, "email");
        emails.dedup();
        out.push(Contact {
            roles: strs(e, "roles"),
            handle: s(e, "handle"),
            name: vcard(e, "fn").into_iter().next().unwrap_or_default(),
            emails,
            phone: vcard(e, "tel").into_iter().next().unwrap_or_default(),
            address: vcard(e, "adr").into_iter().next().unwrap_or_default(),
            depth,
        });
        if let Some(sub) = e.get("entities") {
            contacts(sub, depth + 1, out);
        }
    }
}

/// Read an RDAP answer.
pub fn read(query: &str, url: &str, v: &J) -> Answer {
    let mut a = Answer { query: sanitize(query), url: sanitize(url), kind: s(v, "objectClassName"), handle: s(v, "handle"), name: s(v, "name"), kind_detail: s(v, "type"), country: s(v, "country"), parent: s(v, "parentHandle"), status: strs(v, "status"), port43: s(v, "port43"), ..Default::default() };
    if a.kind == "domain" {
        a.name = s(v, "ldhName");
        if let Some(u) = v.get("unicodeName").and_then(|x| x.as_str())
            && !u.eq_ignore_ascii_case(&a.name)
        {
            a.name = format!("{} ({})", a.name, sanitize(u));
        }
    }
    let (st, en) = (s(v, "startAddress"), s(v, "endAddress"));
    if !st.is_empty() {
        a.range = format!("{st} - {en}");
    }
    if let Some(n) = v.get("startAutnum").and_then(|x| x.as_u64()) {
        let e = v.get("endAutnum").and_then(|x| x.as_u64()).unwrap_or(n);
        a.range = if e == n { format!("AS{n}") } else { format!("AS{n} - AS{e}") };
    }
    if let Some(cs) = v.get("cidr0_cidrs").and_then(|x| x.as_array()) {
        for c in cs.iter().take(20) {
            let p = c.get("v4prefix").or_else(|| c.get("v6prefix")).and_then(|x| x.as_str()).unwrap_or("");
            // the length is a number, or (LACNIC) a string
            let l = c.get("length").and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|t| t.parse().ok())));
            if let (false, Some(l)) = (p.is_empty(), l) {
                a.cidrs.push(sanitize(&format!("{p}/{l}")));
            }
        }
    }
    if let Some(ev) = v.get("events").and_then(|x| x.as_array()) {
        for e in ev.iter().take(30) {
            let date = s(e, "eventDate");
            match e.get("eventAction").and_then(|x| x.as_str()) {
                Some("registration") => a.registered = date,
                Some("last changed") => a.changed = date,
                Some("expiration") => a.expires = date,
                _ => {}
            }
        }
    }
    if let Some(es) = v.get("entities") {
        contacts(es, 0, &mut a.contacts);
    }
    for c in &a.contacts {
        if c.roles.iter().any(|r| r == "abuse") {
            for e in &c.emails {
                if !a.abuse.contains(e) {
                    a.abuse.push(e.clone());
                }
            }
        }
        if a.registrar.is_empty() && c.roles.iter().any(|r| r == "registrar") {
            a.registrar = c.name.clone();
        }
    }
    if let Some(ns) = v.get("nameservers").and_then(|x| x.as_array()) {
        a.nameservers = ns.iter().take(20).map(|n| s(n, "ldhName")).filter(|n| !n.is_empty()).collect();
    }
    if let Some(rs) = v.get("remarks").and_then(|x| x.as_array()) {
        for r in rs.iter().take(6) {
            let d: Vec<String> = r.get("description").and_then(|x| x.as_array()).map(|d| d.iter().filter_map(|x| x.as_str()).take(4).map(sanitize).filter(|l| !l.trim().is_empty()).collect()).unwrap_or_default();
            let t = s(r, "title");
            let line = match (t.is_empty(), d.is_empty()) {
                (true, true) => continue,
                (false, true) => t,
                (true, false) => d.join(" "),
                (false, false) => format!("{t}: {}", d.join(" ")),
            };
            a.remarks.push(line);
        }
    }
    // the terms of use: a notice titled so, its link
    if let Some(ns) = v.get("notices").and_then(|x| x.as_array()) {
        for n in ns.iter().take(10) {
            let t = s(n, "title").to_ascii_lowercase();
            if t.contains("terms") {
                let link = n.get("links").and_then(|l| l.as_array()).and_then(|l| l.iter().find_map(|x| x.get("href").and_then(|h| h.as_str()))).unwrap_or("");
                a.terms = sanitize(link);
                break;
            }
        }
    }
    a
}

impl Answer {
    /// The answer as label and value pairs: what the CLI prints and the popup shows.
    pub fn rows(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = vec![];
        let mut add = |k: &str, val: String| {
            if !val.is_empty() {
                v.push((k.to_string(), val));
            }
        };
        if !self.local.is_empty() {
            add("query", self.query.clone());
            add("what it is", self.local.clone());
            add("lookup", "not sent: no registry holds it".into());
            return v;
        }
        add("query", self.query.clone());
        add("object", self.kind.clone());
        add("name", self.name.clone());
        add("handle", self.handle.clone());
        add("range", self.range.clone());
        add("networks", self.cidrs.join(", "));
        add("type", self.kind_detail.clone());
        add("country", self.country.clone());
        add("parent", self.parent.clone());
        add("status", self.status.join(", "));
        add("registrar", self.registrar.clone());
        add("registered", self.registered.clone());
        add("last changed", self.changed.clone());
        add("expires", self.expires.clone());
        add("abuse contact", self.abuse.join(", "));
        add("name servers", self.nameservers.join(", "));
        for c in self.contacts.iter().take(16) {
            let mut parts = vec![];
            if !c.name.is_empty() {
                parts.push(c.name.clone());
            }
            if !c.handle.is_empty() && c.handle != c.name {
                parts.push(format!("[{}]", c.handle));
            }
            if !c.emails.is_empty() {
                parts.push(c.emails.join(", "));
            }
            if !c.phone.is_empty() {
                parts.push(c.phone.clone());
            }
            if !c.address.is_empty() {
                parts.push(c.address.clone());
            }
            let roles = if c.roles.is_empty() { "contact".to_string() } else { c.roles.join(", ") };
            add(&format!("{}{roles}", "  ".repeat(usize::from(c.depth.min(3)))), parts.join("  "));
        }
        for r in &self.remarks {
            add("remark", r.clone());
        }
        add("server", self.url.clone());
        add("terms of use", self.terms.clone());
        add("whois (port 43)", self.port43.clone());
        v
    }
}

/// The cache directory: the panel's state directory as root, else the user's cache. None in a dry
/// run, which looks everything up afresh rather than make it.
fn cache_dir() -> Option<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    if crate::util::dry_run() {
        return None;
    }
    let d = if crate::util::is_root() {
        return crate::sys::netmon::state_subdir("rdap", 0o700).ok();
    } else if let Some(x) = std::env::var_os("XDG_CACHE_HOME").filter(|x| x.as_encoded_bytes().starts_with(b"/")) {
        PathBuf::from(x).join("ctrlpanel")
    } else {
        PathBuf::from(std::env::var_os("HOME")?).join(".cache/ctrlpanel")
    };
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&d).ok()?;
    Some(d)
}

/// GET an HTTPS URL with the limits above: (HTTP status, the URL that answered, the body).
fn fetch(url: &str) -> Result<(u16, String, String), String> {
    if !crate::util::which("curl") {
        return Err("curl isn't installed: WHOIS lookups use it".into());
    }
    let ua = format!("ctrlpanel/{}", env!("CARGO_PKG_VERSION"));
    let cap = CAP.to_string();
    let mut c = Command::new("curl")
        .args(["-q", "-sS", "--proto", "=https", "--proto-redir", "=https", "-L", "--max-redirs", "4", "--connect-timeout", "8", "--max-time", "20", "--max-filesize", &cap, "-A", &ua, "-H", "Accept: application/rdap+json, application/json", "-w", "\n%{http_code} %{url_effective}", "--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    let mut buf = Vec::new();
    let read = c.stdout.take().map(|o| o.take(CAP as u64 + 4096).read_to_end(&mut buf));
    if buf.len() > CAP + 2048 {
        let _ = c.kill();
        let _ = c.wait();
        return Err(format!("{}: the answer is larger than 2 MB", sanitize(url)));
    }
    let mut err = String::new();
    if let Some(mut e) = c.stderr.take() {
        let _ = (&mut e).take(8192).read_to_string(&mut err);
    }
    let st = c.wait().map_err(|e| format!("curl: {e}"))?;
    if let Some(Err(e)) = read {
        return Err(format!("curl: {e}"));
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (body, trailer) = text.rsplit_once('\n').unwrap_or(("", &text));
    let (code, eff) = trailer.split_once(' ').unwrap_or((trailer, ""));
    let code: u16 = code.trim().parse().unwrap_or(0);
    // a failure partway (the time or size limit) is one too, whatever status came first
    if !st.success() {
        let why = err.lines().last().unwrap_or("").trim_start_matches("curl: ").to_string();
        return Err(format!("{}: {}", sanitize(url), sanitize(if why.is_empty() { "the request failed" } else { &why })));
    }
    Ok((code, eff.to_string(), body.to_string()))
}

/// An IANA bootstrap file ("ipv4", "ipv6", "asn", "dns"), from the cache when it is under a
/// week old, else fetched (and the cache used if that fails).
fn bootstrap(name: &str) -> Option<J> {
    let dir = cache_dir();
    let path = dir.as_ref().map(|d| d.join(format!("bootstrap-{name}.json")));
    let cached = path.as_ref().and_then(|p| {
        let m = std::fs::symlink_metadata(p).ok()?;
        if !m.is_file() || m.len() > CAP as u64 {
            return None;
        }
        let fresh = m.modified().ok()?.elapsed().map(|a| a < BOOT_AGE).unwrap_or(false);
        Some((serde_json::from_slice::<J>(&std::fs::read(p).ok()?).ok()?, fresh))
    });
    if let Some((j, true)) = &cached {
        return Some(j.clone());
    }
    match fetch(&format!("{BOOTSTRAP}/{name}.json")) {
        Ok((200, _, body)) => match serde_json::from_str::<J>(&body) {
            Ok(j) if j.get("services").is_some_and(|s| s.is_array()) => {
                if let Some(p) = &path {
                    let tmp = p.with_extension("new");
                    let _ = std::fs::remove_file(&tmp);
                    if std::fs::write(&tmp, &body).is_ok() {
                        let _ = std::fs::rename(&tmp, p);
                    }
                }
                Some(j)
            }
            _ => cached.map(|c| c.0),
        },
        _ => cached.map(|c| c.0),
    }
}

/// The HTTPS base URLs of a bootstrap entry.
fn https(urls: &J) -> Option<String> {
    urls.as_array()?.iter().filter_map(|u| u.as_str()).find(|u| u.starts_with("https://")).map(|u| if u.ends_with('/') { u.to_string() } else { format!("{u}/") })
}

/// The server for a query from a bootstrap file: the longest matching entry.
pub fn server(boot: &J, q: &Query) -> Option<String> {
    let services = boot.get("services")?.as_array()?;
    let mut best: Option<(u32, String)> = None;
    for s in services {
        let (Some(keys), Some(urls)) = (s.get(0).and_then(|k| k.as_array()), s.get(1)) else { continue };
        let Some(url) = https(urls) else { continue };
        for k in keys.iter().filter_map(|k| k.as_str()) {
            let score = match q {
                Query::Ip(ip) => {
                    let Some((net, len)) = k.split_once('/') else { continue };
                    let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u32>()) else { continue };
                    let inside = match (ip, net) {
                        (IpAddr::V4(a), IpAddr::V4(n)) if len <= 32 => len == 0 || (u32::from(*a) ^ u32::from(n)) >> (32 - len) == 0,
                        (IpAddr::V6(a), IpAddr::V6(n)) if len <= 128 => len == 0 || (u128::from(*a) ^ u128::from(n)) >> (128 - len) == 0,
                        _ => false,
                    };
                    if !inside {
                        continue;
                    }
                    len
                }
                Query::Asn(n) => {
                    let (lo, hi) = k.split_once('-').unwrap_or((k, k));
                    let (Ok(lo), Ok(hi)) = (lo.parse::<u32>(), hi.parse::<u32>()) else { continue };
                    if !(lo..=hi).contains(n) {
                        continue;
                    }
                    // the narrowest range wins
                    u32::MAX - (hi - lo)
                }
                Query::Domain(d) => {
                    let k = k.to_ascii_lowercase();
                    if !(d == &k || d.ends_with(&format!(".{k}"))) {
                        continue;
                    }
                    k.split('.').count() as u32
                }
            };
            if best.as_ref().is_none_or(|b| score > b.0) {
                best = Some((score, url.clone()));
            }
        }
    }
    best.map(|b| b.1)
}

/// Answers kept for an hour, so looking again costs nothing.
static SEEN: Mutex<Vec<(String, Instant, Answer)>> = Mutex::new(Vec::new());

/// Ask the registry about `q`.
pub fn lookup(q: &Query) -> Result<Answer, String> {
    let key = q.to_string();
    let local = match q {
        Query::Ip(ip) => crate::sys::geo::special(*ip).map(|s| format!("a {s} address")),
        Query::Asn(n) => special_asn(*n).map(|s| format!("an AS number {s}")),
        Query::Domain(_) => None,
    };
    if let Some(l) = local {
        return Ok(Answer { query: key, local: l, ..Default::default() });
    }
    if let Ok(seen) = SEEN.lock()
        && let Some((_, _, a)) = seen.iter().find(|(k, t, _)| *k == key && t.elapsed() < Duration::from_secs(3600))
    {
        return Ok(a.clone());
    }
    let a = ask(q)?;
    if let Ok(mut seen) = SEEN.lock() {
        seen.retain(|(k, t, _)| *k != key && t.elapsed() < Duration::from_secs(3600));
        if seen.len() >= 256 {
            seen.remove(0);
        }
        seen.push((key, Instant::now(), a.clone()));
    }
    Ok(a)
}

fn ask(q: &Query) -> Result<Answer, String> {
    let (file, path) = match q {
        Query::Ip(IpAddr::V4(a)) => ("ipv4", format!("ip/{a}")),
        Query::Ip(IpAddr::V6(a)) => ("ipv6", format!("ip/{a}")),
        Query::Asn(n) => ("asn", format!("autnum/{n}")),
        Query::Domain(_) => ("dns", String::new()),
    };
    let base = bootstrap(file).and_then(|b| server(&b, q));
    if let Query::Domain(d) = q {
        let base = base.ok_or_else(|| format!("{d}: its top-level domain has no RDAP service in IANA's list (try whois {d})"))?;
        // the registered name: the last three labels, then the last two
        let labels: Vec<&str> = d.split('.').collect();
        let mut tried = vec![];
        for n in [3usize, 2] {
            if labels.len() < n || (n == 3 && labels.len() == 2) {
                continue;
            }
            let name = labels[labels.len() - n..].join(".");
            let (code, eff, body) = fetch(&format!("{base}domain/{name}"))?;
            tried.push(name.clone());
            if code == 404 {
                continue;
            }
            return answer(&q.to_string(), code, &eff, &body);
        }
        return Err(format!("{}: the registry has no record of it", tried.join(" or ")));
    }
    let base = base.unwrap_or_else(|| FALLBACK.to_string());
    let (code, eff, body) = fetch(&format!("{base}{path}"))?;
    if code == 404 {
        return Err(format!("{q}: the registry has no record of it"));
    }
    answer(&q.to_string(), code, &eff, &body)
}

fn answer(q: &str, code: u16, eff: &str, body: &str) -> Result<Answer, String> {
    let host = eff.split('/').nth(2).unwrap_or(eff);
    match code {
        200 => {}
        429 => return Err(format!("{}: too many queries; the registry asks to wait before the next", sanitize(host))),
        c => {
            // RFC 9083 error answers carry a title and a description
            let why = serde_json::from_str::<J>(body).ok().map(|j| s(&j, "title")).filter(|t| !t.is_empty()).unwrap_or_default();
            return Err(format!("{}: HTTP {c}{}", sanitize(host), if why.is_empty() { String::new() } else { format!(" ({why})") }));
        }
    }
    let j: J = serde_json::from_str(body).map_err(|_| format!("{}: the answer isn't RDAP JSON", sanitize(host)))?;
    if j.get("objectClassName").is_none() {
        return Err(format!("{}: the answer isn't an RDAP object", sanitize(host)));
    }
    Ok(read(q, eff, &j))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_and_special_numbers() {
        assert_eq!(parse("8.8.8.8"), Ok(Query::Ip("8.8.8.8".parse().unwrap())));
        assert_eq!(parse("[2001:4860::8888]"), Ok(Query::Ip("2001:4860::8888".parse().unwrap())));
        assert_eq!(parse("AS15169"), Ok(Query::Asn(15169)));
        assert_eq!(parse("as3333"), Ok(Query::Asn(3333)));
        assert_eq!(parse("13335"), Ok(Query::Asn(13335)));
        assert_eq!(parse("Example.COM."), Ok(Query::Domain("example.com".into())));
        assert!(parse("AS99999999999").is_err());
        assert!(parse("bad name.com").is_err());
        assert!(parse("-x.com").is_err());
        assert!(parse("localhost").is_err());
        assert!(parse("--output=/etc/x").is_err());
        assert_eq!(special_asn(64_512), Some("private use (RFC 6996)"));
        assert_eq!(special_asn(4_200_000_001), Some("private use (RFC 6996)"));
        assert_eq!(special_asn(64_500), Some("for documentation (RFC 5398)"));
        assert_eq!(special_asn(15_169), None);
        // nothing is sent for these
        let a = lookup(&Query::Ip("192.168.1.10".parse().unwrap())).unwrap();
        assert_eq!(a.local, "a private address");
        assert!(a.rows().iter().any(|(k, v)| k == "lookup" && v.contains("not sent")));
        assert_eq!(lookup(&Query::Asn(65_000)).unwrap().local, "an AS number private use (RFC 6996)");
        assert_eq!(lookup(&Query::Ip("fe80::1".parse().unwrap())).unwrap().local, "a link-local address");
    }

    #[test]
    fn bootstrap_longest_match() {
        let b: J = serde_json::from_str(r#"{"services":[
            [["8.0.0.0/8"],["http://plain.example/","https://wide.example/rdap"]],
            [["8.8.0.0/16"],["https://narrow.example/"]],
            [["2001:4800::/23"],["https://v6.example/"]],
            [["1-1876","15000-16000"],["https://asn-wide.example/"]],
            [["15169-15169"],["https://asn-one.example/"]],
            [["com","net"],["https://com.example/v1/"]],
            [["co.uk"],["https://couk.example/"]],
            [["uk"],["https://uk.example/"]],
            [["org"],["http://only-http.example/"]]
        ]}"#).unwrap();
        let sv = |q: &str| server(&b, &parse(q).unwrap());
        assert_eq!(sv("8.8.8.8").as_deref(), Some("https://narrow.example/"));
        assert_eq!(sv("8.1.1.1").as_deref(), Some("https://wide.example/rdap/"), "the HTTPS URL, with a slash");
        assert_eq!(sv("9.9.9.9"), None);
        assert_eq!(sv("2001:4860::1").as_deref(), Some("https://v6.example/"));
        assert_eq!(sv("AS15169").as_deref(), Some("https://asn-one.example/"));
        assert_eq!(sv("AS15000").as_deref(), Some("https://asn-wide.example/"));
        assert_eq!(sv("www.google.com").as_deref(), Some("https://com.example/v1/"));
        assert_eq!(sv("bbc.co.uk").as_deref(), Some("https://couk.example/"));
        assert_eq!(sv("nominet.uk").as_deref(), Some("https://uk.example/"));
        assert_eq!(sv("notcom.example.xcom"), None);
        assert_eq!(sv("example.org"), None, "an HTTP-only service is never used");
    }

    #[test]
    fn answers_from_each_registry_shape() {
        // shapes of real answers (ARIN, LACNIC, a domain), with hostile text in them
        let arin: J = serde_json::from_str(r#"{"objectClassName":"ip network","handle":"NET-8-8-8-0-2","name":"GOGL","type":"DIRECT ALLOCATION","startAddress":"8.8.8.0","endAddress":"8.8.8.255","parentHandle":"NET-8-0-0-0-0","status":["active"],"port43":"whois.arin.net",
          "cidr0_cidrs":[{"v4prefix":"8.8.8.0","length":24}],
          "events":[{"eventAction":"last changed","eventDate":"2023-12-28T17:24:56-05:00"},{"eventAction":"registration","eventDate":"2023-12-28T17:24:33-05:00"}],
          "notices":[{"title":"Terms of Service","links":[{"href":"https://www.arin.net/resources/registry/whois/tou/"}]}],
          "entities":[{"handle":"GOGL","roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Google LLC"],["adr",{"label":"1600 Amphitheatre Parkway\nMountain View\nCA"},"text",["","","","","","",""]],["kind",{},"text","org"]]],
            "entities":[{"handle":"ABUSE5250-ARIN","roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse\u001b[2J"],["email",{},"text","network-abuse@google.com"],["tel",{"type":["work","voice"]},"uri","tel:+1-650-253-0000"]]]}]}],
          "remarks":[{"title":"Note","description":["line one","line two"]}]}"#).unwrap();
        let a = read("8.8.8.8", "https://rdap.arin.net/registry/ip/8.8.8.8", &arin);
        assert_eq!((a.kind.as_str(), a.name.as_str(), a.range.as_str(), a.cidrs.clone()), ("ip network", "GOGL", "8.8.8.0 - 8.8.8.255", vec!["8.8.8.0/24".to_string()]));
        assert_eq!(a.abuse, vec!["network-abuse@google.com".to_string()]);
        assert_eq!((a.registered.as_str(), a.changed.as_str()), ("2023-12-28T17:24:33-05:00", "2023-12-28T17:24:56-05:00"));
        assert_eq!(a.terms, "https://www.arin.net/resources/registry/whois/tou/");
        assert_eq!(a.contacts[0].address, "1600 Amphitheatre Parkway, Mountain View, CA");
        assert_eq!((a.contacts[1].depth, a.contacts[1].phone.as_str()), (1, "+1-650-253-0000"));
        assert!(!a.contacts[1].name.contains('\u{1b}'), "escaped: {}", a.contacts[1].name);
        assert_eq!(a.remarks, vec!["Note: line one line two".to_string()]);
        let rows = a.rows();
        assert!(rows.iter().any(|(k, v)| k == "abuse contact" && v == "network-abuse@google.com"));
        assert!(rows.iter().any(|(k, v)| k == "  abuse" && v.contains("network-abuse@google.com")));
        let lacnic: J = serde_json::from_str(r#"{"objectClassName":"ip network","handle":"200.160.0.0/20","startAddress":"200.160.0.0","endAddress":"200.160.15.255","country":"BR","cidr0_cidrs":[{"length":"20","v4prefix":"200.160.0.0"}],
          "entities":[{"roles":["technical","abuse"],"vcardArray":["vcard",[["fn",{},"text","N"],["email",{},"text","a@b.br"],["adr",{},"text",["","","","","","","BR"]]]]}]}"#).unwrap();
        let l = read("200.160.2.3", "https://rdap.registro.br/ip/200.160.0.0/20", &lacnic);
        assert_eq!((l.cidrs.clone(), l.country.as_str(), l.abuse.clone(), l.contacts[0].address.as_str()), (vec!["200.160.0.0/20".to_string()], "BR", vec!["a@b.br".to_string()], "BR"));
        let asn: J = serde_json::from_str(r#"{"objectClassName":"autnum","handle":"AS15169","startAutnum":15169,"endAutnum":15169,"name":"GOOGLE"}"#).unwrap();
        assert_eq!(read("AS15169", "", &asn).range, "AS15169");
        let dom: J = serde_json::from_str(r#"{"objectClassName":"domain","ldhName":"GOOGLE.COM","status":["client delete prohibited"],
          "events":[{"eventAction":"registration","eventDate":"1997-09-15T04:00:00Z"},{"eventAction":"expiration","eventDate":"2028-09-14T04:00:00Z"}],
          "nameservers":[{"objectClassName":"nameserver","ldhName":"NS1.GOOGLE.COM"}],
          "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","MarkMonitor Inc."]]],"entities":[{"roles":["abuse"],"vcardArray":["vcard",[["email",{},"text","abusecomplaints@markmonitor.com"]]]}]}]}"#).unwrap();
        let d = read("google.com", "", &dom);
        assert_eq!((d.name.as_str(), d.registrar.as_str(), d.expires.as_str(), d.nameservers.clone(), d.abuse.clone()), ("GOOGLE.COM", "MarkMonitor Inc.", "2028-09-14T04:00:00Z", vec!["NS1.GOOGLE.COM".to_string()], vec!["abusecomplaints@markmonitor.com".to_string()]));
        // an answer that isn't an object of RDAP's, and an error answer
        assert!(answer("x", 200, "https://h/x", "[1,2]").unwrap_err().contains("isn't an RDAP object"));
        assert!(answer("x", 400, "https://h/x", r#"{"errorCode":400,"title":"Bad request"}"#).unwrap_err().contains("HTTP 400 (Bad request)"));
        assert!(answer("x", 429, "https://h/x", "").unwrap_err().contains("too many queries"));
    }
}
