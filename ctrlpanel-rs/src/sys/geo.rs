// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Where an address is: its country and the network (AS) it belongs to, from MaxMind DB files
//! on this machine (sys::mmdb). Nothing is sent anywhere: a lookup reads a local file.
//!
//! The databases are found in the panel's own directory (GEO_DIR, where `net geoip update` puts
//! DB-IP's free Country and ASN Lite databases) and where geoipupdate and the distributions put
//! theirs (/usr/share/GeoIP, /var/lib/GeoIP, /usr/local/share/GeoIP). The newest of each kind is
//! used: a Country (or City) database for the country, an ASN database for the network; IPinfo's
//! Lite database has both.
//!
//! DB-IP Lite is licensed CC BY 4.0 ("provided you give attribution to DB-IP.com for the data",
//! https://db-ip.com/db/download/ip-to-country-lite): wherever its data is shown, `credit` says
//! where it came from.
//!
//! Addresses no database places (IANA's special-purpose registries, RFC 6890: private networks
//! (RFC 1918), shared address space (RFC 6598), loopback, link-local, documentation (RFC 5737,
//! RFC 3849), benchmarking, multicast, unique local (RFC 4193)) are named by what they are.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::Serialize;

use crate::sys::mmdb::{Db, Value};

/// The panel's own databases.
pub const GEO_DIR: &str = "/var/lib/ctrlpanel-net/geoip";
/// Where databases are looked for, the panel's own first.
pub const SEARCH: [&str; 4] = [GEO_DIR, "/usr/share/GeoIP", "/var/lib/GeoIP", "/usr/local/share/GeoIP"];
/// DB-IP's free downloads: dbip-{country,asn}-lite-YYYY-MM.mmdb.gz, monthly.
pub const DBIP_URL: &str = "https://download.db-ip.com/free";

/// What an address is, when it isn't a place on the Internet.
pub fn special(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(a) => special4(a),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return special4(v4);
            }
            let s = a.segments();
            if a.is_unspecified() {
                Some("unspecified")
            } else if a.is_loopback() {
                Some("loopback")
            } else if s[0] & 0xfe00 == 0xfc00 {
                Some("unique local")
            } else if s[0] & 0xffc0 == 0xfe80 {
                Some("link-local")
            } else if s[0] & 0xff00 == 0xff00 {
                Some("multicast")
            } else if s[0] == 0x2001 && s[1] == 0x0db8 {
                Some("documentation")
            } else if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
                Some("discard")
            } else {
                None
            }
        }
    }
}

fn special4(a: Ipv4Addr) -> Option<&'static str> {
    let o = a.octets();
    Some(match o {
        [0, ..] => "this network",
        [10, ..] | [192, 168, ..] => "private",
        [172, b, ..] if (16..32).contains(&b) => "private",
        [100, b, ..] if (64..128).contains(&b) => "shared (CGNAT)",
        [127, ..] => "loopback",
        [169, 254, ..] => "link-local",
        [192, 0, 0, _] => "IETF protocol",
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => "documentation",
        [198, b, ..] if b == 18 || b == 19 => "benchmarking",
        [255, 255, 255, 255] => "broadcast",
        [a, ..] if (224..240).contains(&a) => "multicast",
        [a, ..] if a >= 240 => "reserved",
        _ => return None,
    })
}

/// The address to look up for one that carries an IPv4 address inside (IPv4-mapped, NAT64's
/// well-known prefix 64:ff9b::/96).
fn inner(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = a.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return IpAddr::V4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8));
            }
            ip
        }
        v4 => v4,
    }
}

/// A database found.
#[derive(Clone, Debug, Serialize)]
pub struct Found {
    pub path: String,
    pub database_type: String,
    pub build_epoch: u64,
    pub size: u64,
    /// "country", "city", "asn", "both" (country and AS in one), or "" (another kind).
    pub kind: &'static str,
}

fn kind_of(t: &str) -> &'static str {
    let t = t.to_ascii_lowercase();
    if t.contains("ipinfo") {
        "both"
    } else if t.contains("asn") {
        "asn"
    } else if t.contains("city") {
        "city"
    } else if t.contains("country") {
        "country"
    } else {
        ""
    }
}

/// Every .mmdb file in the places searched, with what it is (its metadata only is read).
pub fn find() -> Vec<Found> {
    let mut v = Vec::new();
    for dir in SEARCH {
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "mmdb")).collect();
        files.sort();
        for p in files {
            let Ok(m) = std::fs::metadata(&p) else { continue };
            if !m.is_file() {
                continue;
            }
            if let Ok(i) = crate::sys::mmdb::peek(&p) {
                v.push(Found { path: p.display().to_string(), kind: kind_of(&i.database_type), database_type: i.database_type, build_epoch: i.build_epoch, size: m.len() });
            }
        }
    }
    v
}

/// Where an address is.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Place {
    /// ISO 3166 code ("US"), empty where not known.
    pub country: String,
    pub country_name: String,
    pub city: String,
    pub asn: Option<u32>,
    pub org: String,
    /// What it is instead of a place ("private", "loopback"...).
    pub special: String,
    /// The network the answer covers ("8.8.8.0/24").
    pub network: String,
}

impl Place {
    /// "US AS15169 Google LLC", "private", or "" when nothing is known.
    pub fn label(&self) -> String {
        if !self.special.is_empty() {
            return self.special.clone();
        }
        let mut v = Vec::new();
        if !self.country.is_empty() {
            v.push(self.country.clone());
        }
        if let Some(a) = self.asn {
            v.push(format!("AS{a}"));
        }
        if !self.org.is_empty() {
            v.push(self.org.clone());
        }
        v.join(" ")
    }
}

/// The databases in use.
pub struct Geo {
    country: Option<(Db, Found)>,
    asn: Option<(Db, Found)>,
}

fn network(ip: IpAddr, len: u8) -> String {
    match ip {
        IpAddr::V4(a) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len.min(32))) };
            format!("{}/{len}", Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) };
            format!("{}/{len}", Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

/// Text from a database, made safe to show.
fn txt(v: &Value, path: &[&str]) -> Option<String> {
    v.str(path).map(crate::util::sanitize).filter(|s| !s.is_empty())
}

impl Geo {
    /// Load the newest database of each kind found.
    pub fn load() -> Geo {
        let found = find();
        let newest = |kinds: &[&str]| found.iter().filter(|f| kinds.contains(&f.kind)).max_by_key(|f| f.build_epoch).cloned();
        let open = |f: Option<Found>| f.and_then(|f| Db::open(Path::new(&f.path)).ok().map(|d| (d, f)));
        Geo { country: open(newest(&["country", "city", "both"])), asn: open(newest(&["asn", "both"])) }
    }

    pub fn any(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }

    /// The databases used: (what for, the file).
    pub fn used(&self) -> Vec<(&'static str, &Found)> {
        let mut v = vec![];
        if let Some((_, f)) = &self.country {
            v.push(("country", f));
        }
        if let Some((_, f)) = &self.asn {
            v.push(("network (AS)", f));
        }
        v
    }

    /// The attribution the data's licenses ask for.
    pub fn credit(&self) -> Option<String> {
        let mut v: Vec<&str> = vec![];
        for (_, f) in self.used() {
            let t = f.database_type.to_ascii_lowercase();
            let c = if t.contains("dbip") || t.contains("db-ip") {
                "IP geolocation by DB-IP (db-ip.com, CC BY 4.0)"
            } else if t.starts_with("geolite") || t.starts_with("geoip") {
                "GeoLite2 data created by MaxMind (maxmind.com)"
            } else if t.contains("ipinfo") {
                "IP data by IPinfo (ipinfo.io)"
            } else {
                continue;
            };
            if !v.contains(&c) {
                v.push(c);
            }
        }
        (!v.is_empty()).then(|| v.join("; "))
    }

    /// Where `ip` is.
    pub fn lookup(&self, ip: IpAddr) -> Place {
        if let Some(s) = special(ip) {
            return Place { special: s.into(), ..Default::default() };
        }
        let ip = inner(ip);
        let mut p = Place::default();
        if let Some((db, _)) = &self.country
            && let Ok(Some((v, len))) = db.lookup(ip)
        {
            p.country = txt(&v, &["country", "iso_code"]).or_else(|| txt(&v, &["registered_country", "iso_code"])).or_else(|| txt(&v, &["country_code"])).unwrap_or_default();
            p.country_name = txt(&v, &["country", "names", "en"]).or_else(|| txt(&v, &["country"])).or_else(|| txt(&v, &["registered_country", "names", "en"])).unwrap_or_default();
            p.city = txt(&v, &["city", "names", "en"]).unwrap_or_default();
            p.network = network(ip, len);
            if let Some(a) = v.uint(&["autonomous_system_number"]).or_else(|| v.str(&["asn"]).and_then(|s| s.trim_start_matches("AS").parse().ok())) {
                p.asn = u32::try_from(a).ok();
                p.org = txt(&v, &["autonomous_system_organization"]).or_else(|| txt(&v, &["as_name"])).unwrap_or_default();
            }
        }
        if let Some((db, _)) = &self.asn
            && let Ok(Some((v, len))) = db.lookup(ip)
        {
            if let Some(a) = v.uint(&["autonomous_system_number"]).or_else(|| v.str(&["asn"]).and_then(|s| s.trim_start_matches("AS").parse().ok())) {
                p.asn = u32::try_from(a).ok();
            }
            if let Some(o) = txt(&v, &["autonomous_system_organization"]).or_else(|| txt(&v, &["as_name"])) {
                p.org = o;
            }
            // the AS's network: the routing view, more use than the country's
            p.network = network(ip, len);
        }
        p
    }
}

/// The address in an endpoint as the panel writes them: "8.8.8.8", "8.8.8.8:53",
/// "[2001:db8::1]:443", "tcp 1.1.1.1:443".
pub fn addr_in(s: &str) -> Option<IpAddr> {
    let w = s.split_whitespace().last()?;
    if let Some(r) = w.strip_prefix('[') {
        return r.split(']').next()?.parse().ok();
    }
    if let Ok(ip) = w.parse() {
        return Some(ip);
    }
    let (a, port) = w.rsplit_once(':')?;
    if port.bytes().all(|b| b.is_ascii_digit()) && !a.contains(':') { a.parse().ok() } else { None }
}

/// The label for an endpoint ("US AS15169 Google LLC", "private"), "" when nothing is known.
pub fn label_of(endpoint: &str) -> String {
    addr_in(endpoint).map(|ip| shared().lookup(ip).label()).unwrap_or_default()
}

/// A GeoIP label for an address that isn't on the Internet.
pub fn is_local_label(l: &str) -> bool {
    matches!(l, "private" | "loopback" | "link-local" | "unique local" | "multicast" | "broadcast" | "shared (CGNAT)" | "this network" | "unspecified")
}

/// Labels for the tables, each address looked up once (a capture's table is rebuilt often).
#[derive(Default)]
pub struct Labels {
    map: std::collections::HashMap<IpAddr, String>,
    geo: Option<Arc<Geo>>,
    era: u64,
}

impl Labels {
    fn geo(&mut self) -> Arc<Geo> {
        let era = GEN.load(std::sync::atomic::Ordering::Relaxed);
        if self.era != era {
            self.map.clear();
            self.geo = None;
            self.era = era;
        }
        self.geo.get_or_insert_with(shared).clone()
    }

    /// The label for an endpoint (see `label_of`).
    pub fn of(&mut self, endpoint: &str) -> String {
        let Some(ip) = addr_in(endpoint) else { return String::new() };
        let g = self.geo();
        if let Some(l) = self.map.get(&ip) {
            return l.clone();
        }
        let l = g.lookup(ip).label();
        if self.map.len() >= 20_000 {
            self.map.clear();
        }
        self.map.insert(ip, l.clone());
        l
    }

    /// The far end's label: the first of `ends` on the Internet, else the first known.
    pub fn far(&mut self, ends: &[&str]) -> String {
        let ls: Vec<String> = ends.iter().map(|e| self.of(e)).collect();
        ls.iter().find(|l| !l.is_empty() && !is_local_label(l)).or_else(|| ls.iter().find(|l| !l.is_empty())).cloned().unwrap_or_default()
    }

    /// Whether there is a database to look in.
    pub fn any(&mut self) -> bool {
        self.geo().any()
    }
}

/// Bumped when the databases change: tables look up their labels again.
static GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

static SHARED: RwLock<Option<Arc<Geo>>> = RwLock::new(None);

/// The databases, loaded once (and again after `reload`).
pub fn shared() -> Arc<Geo> {
    if let Ok(g) = SHARED.read()
        && let Some(g) = g.as_ref()
    {
        return g.clone();
    }
    let g = Arc::new(Geo::load());
    if let Ok(mut w) = SHARED.write() {
        *w = Some(g.clone());
    }
    g
}

/// Load the databases again (after an update or a removal).
pub fn reload() {
    if let Ok(mut w) = SHARED.write() {
        *w = None;
    }
    GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// "2026-12" and the month before it.
fn months(now: i64) -> [String; 2] {
    // SAFETY: tm is plain data, filled by gmtime_r from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t: libc::time_t = now;
    // SAFETY: both pointers are valid for the call.
    unsafe { libc::gmtime_r(&t, &mut tm) };
    let (y, m) = (tm.tm_year + 1900, tm.tm_mon + 1);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
}

/// curl's arguments to download `url` to `to`. -q first: no ~/.curlrc (one in a HOME sudo kept
/// could change what root's curl trusts or where it writes).
fn curl_argv<'a>(url: &'a str, to: &'a str) -> [&'a str; 14] {
    ["curl", "-q", "-fsS", "--proto", "=https", "--proto-redir", "=https", "--max-filesize", "200000000", "--max-time", "300", "-o", to, url]
}

/// Download DB-IP's free Country and ASN Lite databases into GEO_DIR (this month's, or last
/// month's early in a month), each checked by opening it before it replaces the one there, and both
/// put in place at the end: given up on before that, nothing has changed. Root.
pub fn update() -> Result<String, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if !crate::util::is_root() {
        return Err("downloading GeoIP databases to /var/lib/ctrlpanel-net/geoip needs root".into());
    }
    for tool in ["curl", "gzip"] {
        if !crate::util::which(tool) {
            return Err(format!("{tool} isn't installed: the download needs it"));
        }
    }
    let dir = Path::new(GEO_DIR);
    if !dir.exists() {
        crate::sys::netmon::state_subdir("geoip", 0o755)?;
    }
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{GEO_DIR}: {e}"))?;
    if !m.is_dir() || m.uid() != 0 || m.permissions().mode() & 0o022 != 0 {
        return Err(format!("{GEO_DIR} isn't a directory of root's that only root may write to"));
    }
    // (the checked file, where it goes, what it is), and why one is missing
    let (mut ready, mut missing) = (Vec::new(), None);
    for (kind, want) in [("country", "country"), ("asn", "asn")] {
        let mut last_err = String::new();
        let mut got = None;
        for ym in months(crate::util::now_epoch() as i64) {
            if crate::progress::cancelled() {
                break;
            }
            let url = format!("{DBIP_URL}/dbip-{kind}-lite-{ym}.mmdb.gz");
            let gz = dir.join(format!(".dbip-{kind}.mmdb.gz.new"));
            let raw = dir.join(format!(".dbip-{kind}.mmdb.new"));
            let _ = std::fs::remove_file(&gz);
            let _ = std::fs::remove_file(&raw);
            let gz_s = gz.display().to_string();
            let out = crate::util::run_timeout(&curl_argv(&url, &gz_s), std::time::Duration::from_secs(320));
            if out.code != 0 {
                last_err = format!("{url}: {}", out.err.trim().lines().last().unwrap_or("download failed"));
                let _ = std::fs::remove_file(&gz);
                continue;
            }
            // gzip -dc into a new file of our own (never through a link), at most what the reader
            // takes: a file that inflates past it is stopped, not written to the end of the disk
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&raw).map_err(|e| format!("{}: {e}", raw.display()))?;
            let mut child = std::process::Command::new("gzip").args(["-dc", &gz_s]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().map_err(|e| format!("gzip: {e}"))?;
            let copied = child.stdout.take().map(|o| std::io::copy(&mut std::io::Read::take(o, crate::sys::mmdb::FILE_MAX + 1), &mut f));
            let too_big = matches!(copied, Some(Ok(n)) if n > crate::sys::mmdb::FILE_MAX);
            if too_big {
                let _ = child.kill();
            }
            let st = child.wait().map_err(|e| format!("gzip: {e}"))?;
            drop(f);
            let _ = std::fs::remove_file(&gz);
            if too_big || !st.success() || !matches!(copied, Some(Ok(_))) {
                let _ = std::fs::remove_file(&raw);
                last_err = if too_big { format!("{url}: larger than 1 GB uncompressed: not used") } else { format!("{url}: not a gzip file") };
                continue;
            }
            match Db::open(&raw) {
                Ok(db) if kind_of(&db.database_type) == want || (want == "country" && kind_of(&db.database_type) == "city") => {
                    let to = dir.join(format!("dbip-{kind}-lite.mmdb"));
                    let what = format!("{} ({ym}, {})", to.display(), db.database_type);
                    got = Some((raw, to, what));
                    break;
                }
                Ok(db) => {
                    let _ = std::fs::remove_file(&raw);
                    last_err = format!("{url}: a {} database, not a {want} one", crate::util::sanitize(&db.database_type));
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&raw);
                    last_err = e;
                }
            }
        }
        match got {
            Some(g) => ready.push(g),
            None => {
                missing = Some(last_err);
                break;
            }
        }
    }
    if !crate::progress::seal() {
        for (raw, ..) in &ready {
            let _ = std::fs::remove_file(raw);
        }
        return Err("cancelled: the databases are as they were".into());
    }
    let mut done = Vec::new();
    for (raw, to, what) in ready {
        std::fs::rename(&raw, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        done.push(what);
    }
    if !done.is_empty() {
        reload();
    }
    match missing {
        None => Ok(format!("{} (IP geolocation by DB-IP, CC BY 4.0)", done.join("; "))),
        Some(e) if done.is_empty() => Err(e),
        Some(e) => Err(format!("{} updated, but {e}", done.join(", "))),
    }
}

/// Remove the panel's own databases (others' are left alone). Root.
pub fn remove() -> Result<String, String> {
    if !crate::util::is_root() {
        return Err("removing the panel's GeoIP databases needs root".into());
    }
    if !crate::progress::seal() {
        return Err("cancelled: nothing was removed".into());
    }
    let mut gone = vec![];
    for f in ["dbip-country-lite.mmdb", "dbip-asn-lite.mmdb"] {
        let p = Path::new(GEO_DIR).join(f);
        if std::fs::symlink_metadata(&p).is_ok() {
            std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            gone.push(p.display().to_string());
        }
    }
    reload();
    if gone.is_empty() { Err(format!("there are no databases of the panel's in {GEO_DIR}")) } else { Ok(format!("removed {}", gone.join(", "))) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::mmdb::writer::build;

    #[test]
    fn special_addresses() {
        for (a, want) in [
            ("10.1.2.3", Some("private")),
            ("172.31.0.1", Some("private")),
            ("172.32.0.1", None),
            ("192.168.1.1", Some("private")),
            ("100.64.0.1", Some("shared (CGNAT)")),
            ("100.128.0.1", None),
            ("127.0.0.53", Some("loopback")),
            ("169.254.169.254", Some("link-local")),
            ("192.0.2.10", Some("documentation")),
            ("198.51.100.1", Some("documentation")),
            ("203.0.113.9", Some("documentation")),
            ("198.18.0.1", Some("benchmarking")),
            ("224.0.0.251", Some("multicast")),
            ("255.255.255.255", Some("broadcast")),
            ("240.0.0.1", Some("reserved")),
            ("8.8.8.8", None),
            ("::1", Some("loopback")),
            ("fd00::1", Some("unique local")),
            ("fe80::1", Some("link-local")),
            ("ff02::fb", Some("multicast")),
            ("2001:db8::1", Some("documentation")),
            ("::ffff:10.0.0.1", Some("private")),
            ("::ffff:8.8.8.8", None),
            ("2606:4700::1111", None),
        ] {
            assert_eq!(special(a.parse().unwrap()), want, "{a}");
        }
        assert_eq!(inner("64:ff9b::808:808".parse().unwrap()), "8.8.8.8".parse::<IpAddr>().unwrap());
        for (e, want) in [("8.8.8.8", Some("8.8.8.8")), ("8.8.8.8:53", Some("8.8.8.8")), ("[2001:db8::1]:443", Some("2001:db8::1")), ("tcp 1.1.1.1:443", Some("1.1.1.1")), ("udp [::1]:53", Some("::1")), ("2606:4700::1111", Some("2606:4700::1111")), ("host:x", None), ("", None)] {
            assert_eq!(addr_in(e), want.map(|w| w.parse().unwrap()), "{e}");
        }
        assert_eq!(inner("::ffff:1.1.1.1".parse().unwrap()), "1.1.1.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn country_and_asn_combined() {
        let c = Value::Map(vec![("country".into(), Value::Map(vec![("iso_code".into(), Value::Str("US".into())), ("names".into(), Value::Map(vec![("en".into(), Value::Str("United States".into()))]))]))]);
        let a = Value::Map(vec![("autonomous_system_number".into(), Value::Uint(15169)), ("autonomous_system_organization".into(), Value::Str("Google LLC\u{1b}[31m".into()))]);
        let country = Db::from_bytes(build(&[("8.8.8.0".parse().unwrap(), 24, c)], 24, 6, "DBIP-Country-Lite")).unwrap();
        let asn = Db::from_bytes(build(&[("8.8.0.0".parse().unwrap(), 16, a)], 28, 6, "DBIP-ASN-Lite (compat=GeoLite2-ASN)")).unwrap();
        let f = |t: &str| Found { path: String::new(), database_type: t.into(), build_epoch: 1, size: 0, kind: kind_of(t) };
        let g = Geo { country: Some((country, f("DBIP-Country-Lite"))), asn: Some((asn, f("DBIP-ASN-Lite (compat=GeoLite2-ASN)"))) };
        let p = g.lookup("8.8.8.8".parse().unwrap());
        // the network shown is the AS's (where the routing changes), not the country's
        assert_eq!((p.country.as_str(), p.country_name.as_str(), p.asn, p.network.as_str()), ("US", "United States", Some(15169), "8.8.0.0/16"));
        // text from a database is shown escaped
        assert!(!p.org.contains('\u{1b}'), "{}", p.org);
        assert!(p.label().starts_with("US AS15169 Google LLC"));
        // an IPv4-mapped and a NAT64 form of the same address: the same place
        assert_eq!(g.lookup("::ffff:8.8.8.8".parse().unwrap()).country, "US");
        assert_eq!(g.lookup("64:ff9b::808:808".parse().unwrap()).asn, Some(15169));
        // only the AS database knows 8.8.4.4; a special address is never looked up
        let q = g.lookup("8.8.4.4".parse().unwrap());
        assert_eq!((q.country.as_str(), q.asn, q.network.as_str()), ("", Some(15169), "8.8.0.0/16"));
        assert_eq!(g.lookup("192.168.0.1".parse().unwrap()).label(), "private");
        assert_eq!(g.credit().as_deref(), Some("IP geolocation by DB-IP (db-ip.com, CC BY 4.0)"));
        assert_eq!((kind_of("GeoLite2-City"), kind_of("GeoLite2-ASN"), kind_of("ipinfo lite.mmdb"), kind_of("Foo")), ("city", "asn", "both", ""));
        assert_eq!(curl_argv("https://x/a.gz", "/d/a.gz")[..2], ["curl", "-q"], "curl reads -q only as its first argument");
        assert_eq!(months(1_766_000_000), ["2025-12".to_string(), "2025-11".to_string()]);
        assert_eq!(months(1_767_225_600)[1], "2025-12");
    }
}
