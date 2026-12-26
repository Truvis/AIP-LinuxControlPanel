// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Directory accounts: where the system looks users and groups up (/etc/nsswitch.conf), and
//! SSSD as an LDAP client. The panel shows the sources, SSSD's domains and how they reach the
//! server, the PAM wiring (pam_sss, home directories made at first login), and nslcd's settings
//! where nss-pam-ldapd is used instead; it joins an LDAP directory through SSSD and leaves one.
//!
//! Joining, as each family documents it:
//! - the packages (sssd-ldap and sssd-tools; on RHEL also oddjob-mkhomedir for home
//!   directories). On Debian and Ubuntu, sssd-common pulls libnss-sss and libpam-sss, whose
//!   install adds `sss` to nsswitch.conf and pam_sss to the common-* PAM files;
//! - the domain in /etc/sssd/sssd.conf (root's only, 0600: sssd.conf(5); SSSD 2.10 builds that
//!   run as the sssd user change the group themselves at start), with the TLS choice written out,
//!   since StartTLS's default changed in SSSD 2.10;
//! - NSS and PAM: `authselect select sssd [with-mkhomedir]` on RHEL (with oddjobd for the home
//!   directories), `pam-auth-update --enable mkhomedir` on Debian and Ubuntu;
//! - sssd started (or restarted), `sss_cache -E`.
//!
//! PAM changes decide who can log in, so the change waits to be kept: a new session should log in
//! before it is. SSSD sends passwords only over TLS (StartTLS or ldaps): "none" makes a domain that
//! looks users up but can't log them in.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{Plan, Step};
use crate::security::Ctx;
use crate::sys::keep::{self, sq, Touched};
use crate::sys::systemd;

/// SSSD's main configuration file.
pub const SSSD_CONF: &str = "/etc/sssd/sssd.conf";
/// Where NSS looks accounts up.
const NSSWITCH: &str = "/etc/nsswitch.conf";
/// nss-pam-ldapd's configuration.
const NSLCD_CONF: &str = "/etc/nslcd.conf";

/// How an LDAP domain reaches its server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Transport {
    /// ldap:// with StartTLS.
    StartTls,
    /// ldaps://, TLS from the start.
    Ldaps,
    /// No encryption: lookups in the clear, and no logins (SSSD refuses passwords without TLS).
    None,
}

/// One SSSD domain, as its sections and keys say.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Domain {
    /// The name after domain/.
    pub name: String,
    /// id_provider (ldap, ipa, ad, files...).
    pub id_provider: String,
    /// auth_provider; empty means the same as id_provider.
    pub auth_provider: String,
    /// ldap_uri.
    pub uri: String,
    /// ldap_search_base.
    pub base: String,
    /// ldap_id_use_start_tls, when set.
    pub start_tls: Option<bool>,
    /// ldap_tls_reqcert (hard when unset).
    pub reqcert: String,
    /// ldap_tls_cacert.
    pub cacert: String,
    /// cache_credentials.
    pub cache_credentials: bool,
    /// Listed in [sssd] domains (or enabled = true): SSSD uses it.
    pub enabled: bool,
}

impl Domain {
    /// How it reaches the server, given whether this SSSD starts TLS by default (2.10 and later).
    pub fn tls(&self, starttls_default: bool) -> Transport {
        if self.uri.split([',', ' ']).filter(|u| !u.is_empty()).all(|u| u.trim().starts_with("ldaps://")) && !self.uri.trim().is_empty() {
            Transport::Ldaps
        } else if self.start_tls.unwrap_or(starttls_default) {
            Transport::StartTls
        } else {
            Transport::None
        }
    }

    /// Whether the server's certificate is checked (ldap_tls_reqcert demand or hard, the default).
    pub fn verifies(&self) -> bool {
        matches!(self.reqcert.as_str(), "" | "demand" | "hard")
    }
}

/// Where accounts come from and how the directory client is set up.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// nsswitch.conf's sources for passwd, group and shadow.
    pub passwd: Vec<String>,
    /// For group.
    pub group: Vec<String>,
    /// For shadow.
    pub shadow: Vec<String>,
    /// sssd is installed.
    pub sssd: bool,
    /// Its version, (major, minor); (0, 0) when unknown.
    pub sssd_version: (u32, u32),
    /// systemctl is-active sssd.
    pub sssd_active: String,
    /// sssd.conf exists.
    pub conf_exists: bool,
    /// sssd.conf can be read (it is root's only).
    pub conf_readable: bool,
    /// The SSSD domains, from sssd.conf and conf.d.
    pub domains: Vec<Domain>,
    /// authselect's current profile and features, on systems that use it.
    pub authselect: Option<(String, Vec<String>)>,
    /// pam_sss is in the PAM stack.
    pub pam_sss: bool,
    /// Home directories are made at first login (pam_mkhomedir or pam_oddjob_mkhomedir).
    pub mkhomedir: bool,
    /// nslcd's uri and base, when nss-pam-ldapd is configured.
    pub nslcd: Option<(String, String)>,
    /// nslcd's TLS settings: ssl (start_tls, on, off) and tls_reqcert.
    pub nslcd_tls: (String, String),
}

impl State {
    /// SSSD 2.10 and later start TLS on ldap:// by default.
    pub fn starttls_default(&self) -> bool {
        self.sssd_version >= (2, 10)
    }

    /// Whether NSS asks SSSD.
    pub fn nss_sss(&self) -> bool {
        self.passwd.iter().any(|s| s == "sss") && self.group.iter().any(|s| s == "sss")
    }
}

/// The sources of each database in nsswitch.conf (actions in brackets left out).
fn nsswitch(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("");
        if let Some((db, src)) = l.split_once(':') {
            let v: Vec<String> = src.split_whitespace().filter(|w| !w.starts_with('[')).map(str::to_string).collect();
            m.insert(db.trim().to_string(), v);
        }
    }
    m
}

/// The sources that nsswitch.conf names for `db` (passwd, or sudo's own sudoers) and that may know somebody
/// this machine's files don't.
pub fn elsewhere(ctx: &Ctx, db: &str) -> Vec<String> {
    let mut v = nsswitch(&ctx.file(NSSWITCH).unwrap_or_default()).remove(db).unwrap_or_default();
    v.retain(|s| !matches!(s.as_str(), "files" | "compat" | "systemd" | "altfiles" | "db" | "extrausers") && (s != "sss" || sssd_answers(ctx)));
    v
}

/// Whether SSSD has a domain to answer from, other than one of this machine's own accounts. The
/// nsswitch.conf that comes with glibc on EL 8 and 9 names sss first, with no SSSD there. One whose
/// configuration can't be read may have.
pub fn sssd_answers(ctx: &Ctx) -> bool {
    let files: Vec<Option<String>> = [vec![SSSD_CONF.to_string()], ctx.glob("/etc/sssd/conf.d/*.conf")].concat().iter().filter(|f| ctx.exists(f)).map(|f| ctx.file(f)).collect();
    let own = |p: &str| matches!(p, "" | "files" | "none");
    files.iter().any(Option::is_none) || domains(&files.into_iter().flatten().collect::<Vec<_>>()).iter().any(|d| d.enabled && !(d.id_provider == "files" && own(&d.auth_provider)))
}

/// An ini file's sections: name to (key, value) pairs, in order. Comments start with # or ;.
fn ini(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            out.push((t[1..t.len() - 1].trim().to_string(), Vec::new()));
        } else if let Some((k, v)) = t.split_once('=')
            && let Some(sec) = out.last_mut()
        {
            sec.1.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// The domains of sssd.conf and its conf.d snippets (later files override keys).
pub fn domains(files: &[String]) -> Vec<Domain> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for t in files {
        for (name, kv) in ini(t) {
            if !order.contains(&name) {
                order.push(name.clone());
            }
            sections.entry(name).or_default().extend(kv);
        }
    }
    let listed: Vec<String> = sections.get("sssd").and_then(|s| s.get("domains")).map(|d| d.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    order
        .iter()
        .filter_map(|s| s.strip_prefix("domain/").map(|n| (n.to_string(), &sections[s])))
        .map(|(name, kv)| {
            let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
            let flag = |k: &str| kv.get(k).map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "1"));
            Domain {
                enabled: listed.contains(&name) || flag("enabled") == Some(true),
                id_provider: get("id_provider"),
                auth_provider: get("auth_provider"),
                uri: get("ldap_uri"),
                base: get("ldap_search_base"),
                start_tls: flag("ldap_id_use_start_tls"),
                reqcert: get("ldap_tls_reqcert").to_ascii_lowercase(),
                cacert: get("ldap_tls_cacert"),
                cache_credentials: flag("cache_credentials") == Some(true),
                name,
            }
        })
        .collect()
}

/// authselect current: (profile, features); None when authselect isn't used.
fn authselect(ctx: &Ctx) -> Option<(String, Vec<String>)> {
    if !ctx.have("authselect") {
        return None;
    }
    let o = ctx.cmd(&["authselect", "current", "--raw"]);
    if !o.ok() {
        // installed, but nothing selected (the files are the administrator's own)
        return Some((String::new(), vec![]));
    }
    let mut w = o.out.split_whitespace().map(str::to_string);
    let profile = w.next().unwrap_or_default();
    Some((profile, w.collect()))
}

/// Read where accounts come from and the directory client's setup.
pub fn read(ctx: &Ctx) -> State {
    let mut st = State::default();
    let ns = nsswitch(&ctx.file(NSSWITCH).unwrap_or_default());
    st.passwd = ns.get("passwd").cloned().unwrap_or_default();
    st.group = ns.get("group").cloned().unwrap_or_default();
    st.shadow = ns.get("shadow").cloned().unwrap_or_default();
    st.sssd = ctx.have("sssd");
    if st.sssd {
        let v = ctx.cmd(&["sssd", "--version"]).out;
        let n: Vec<u32> = v.trim().split(['.', '-']).filter_map(|x| x.parse().ok()).collect();
        st.sssd_version = if n.len() >= 2 { (n[0], n[1]) } else { (0, 0) };
        st.sssd_active = ctx.cmd(&["systemctl", "is-active", "sssd"]).out.trim().to_string();
    }
    st.conf_exists = ctx.exists(SSSD_CONF);
    let main = ctx.file(SSSD_CONF);
    st.conf_readable = main.is_some();
    let mut files: Vec<String> = main.into_iter().collect();
    files.extend(ctx.glob("/etc/sssd/conf.d/*.conf").iter().filter_map(|f| ctx.file(f)));
    st.domains = domains(&files);
    st.authselect = authselect(ctx);
    let pam = ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth"].iter().filter_map(|f| ctx.file(f)).collect::<Vec<_>>().join("\n");
    st.pam_sss = pam.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("pam_sss.so"));
    let session = ["/etc/pam.d/common-session", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth"].iter().filter_map(|f| ctx.file(f)).collect::<Vec<_>>().join("\n");
    st.mkhomedir = session.lines().any(|l| !l.trim_start().starts_with('#') && (l.contains("pam_mkhomedir.so") || l.contains("pam_oddjob_mkhomedir.so")));
    if let Some(t) = ctx.file(NSLCD_CONF) {
        let get = |k: &str| t.lines().map(str::trim).filter(|l| !l.starts_with('#')).find_map(|l| l.strip_prefix(k).filter(|r| r.starts_with([' ', '\t'])).map(|r| r.trim().to_string())).unwrap_or_default();
        st.nslcd = Some((get("uri"), get("base")));
        st.nslcd_tls = (get("ssl"), get("tls_reqcert"));
    }
    st
}

/// The state as lines for the panel and the command line.
pub fn describe(st: &State) -> Vec<String> {
    let mut v = vec!["Where accounts come from (/etc/nsswitch.conf)".to_string()];
    v.push(format!("  passwd: {}", st.passwd.join(" ")));
    v.push(format!("  group:  {}", st.group.join(" ")));
    v.push(format!("  shadow: {}", st.shadow.join(" ")));
    v.push(String::new());
    if !st.sssd {
        v.push("SSSD: not installed (joining a directory installs it)".into());
    } else {
        v.push(format!("SSSD {}.{}: {}", st.sssd_version.0, st.sssd_version.1, if st.sssd_active.is_empty() { "?" } else { &st.sssd_active }));
        if st.conf_exists && !st.conf_readable {
            v.push(format!("  {SSSD_CONF} is root's only: run as root to see the domains"));
        }
        if st.domains.is_empty() && st.conf_readable {
            v.push("  no domain".into());
        }
        for d in &st.domains {
            v.push(format!("  domain {}{}: {}", d.name, if d.enabled { "" } else { " (not enabled)" }, if d.id_provider.is_empty() { "-" } else { &d.id_provider }));
            if d.id_provider == "ldap" {
                let tls = match d.tls(st.starttls_default()) {
                    Transport::Ldaps => "ldaps",
                    Transport::StartTls => "StartTLS",
                    Transport::None => "no encryption: lookups in the clear, logins refused",
                };
                v.push(format!("    server {}  ({tls})", if d.uri.is_empty() { "found by DNS" } else { &d.uri }));
                v.push(format!("    base {}", if d.base.is_empty() { "the server's default" } else { &d.base }));
                v.push(format!("    certificate {}{}", if d.verifies() { "checked" } else { "NOT checked" }, if d.cacert.is_empty() { String::new() } else { format!(" against {}", d.cacert) }));
                if d.cache_credentials {
                    v.push("    logins work offline with cached credentials".into());
                }
            }
        }
    }
    v.push(String::new());
    match &st.authselect {
        Some((p, f)) if !p.is_empty() => v.push(format!("PAM and NSS: authselect profile {p}{}", if f.is_empty() { String::new() } else { format!(" ({})", f.join(", ")) })),
        Some(_) => v.push("PAM and NSS: authselect is installed but no profile is selected (the files are hand-made)".into()),
        None => {}
    }
    v.push(format!("  pam_sss {}; home directories {}", if st.pam_sss { "in the PAM stack" } else { "not in the PAM stack" }, if st.mkhomedir { "made at first login" } else { "not made at first login" }));
    if let Some((uri, base)) = &st.nslcd {
        v.push(String::new());
        v.push(format!("nslcd (nss-pam-ldapd): {uri} {base}  ssl {}  tls_reqcert {}", if st.nslcd_tls.0.is_empty() { "off" } else { &st.nslcd_tls.0 }, if st.nslcd_tls.1.is_empty() { "demand" } else { &st.nslcd_tls.1 }));
    }
    v
}

/// A directory to join.
#[derive(Clone, Debug)]
pub struct Join {
    /// The SSSD domain name.
    pub name: String,
    /// ldap_uri.
    pub uri: String,
    /// ldap_search_base.
    pub base: String,
    /// How it reaches the server.
    pub tls: Transport,
    /// The CA certificate file; empty for the system's trust store.
    pub cacert: String,
    /// Make home directories at first login.
    pub mkhomedir: bool,
    /// Keep credentials for logins while the server is away.
    pub cache_credentials: bool,
}

/// A DN of attr=value parts (dc=example,dc=org), nothing that would break the file.
fn valid_dn(s: &str) -> bool {
    !s.is_empty() && s.split(',').all(|p| p.split_once('=').is_some_and(|(a, v)| !a.trim().is_empty() && !v.trim().is_empty())) && !s.contains(['\n', '\r', '[', ']', '#', ';'])
}

/// A host name or address, with an optional port.
fn valid_host(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

/// The yes-or-no choices of a join.
#[derive(Clone, Copy, Debug)]
pub struct JoinOpts {
    /// Make home directories at first login.
    pub mkhomedir: bool,
    /// Cache credentials for offline logins.
    pub cache_credentials: bool,
}

/// Check what the form or the command line gives: the server (a host, host:port, or an
/// ldap:// or ldaps:// URI), the search base, the TLS choice, the CA file, the domain name (empty:
/// made from the base, example.org for dc=example,dc=org).
pub fn join(st: &State, server: &str, base: &str, tls: &str, cacert: &str, name: &str, opts: JoinOpts) -> Result<Join, String> {
    let JoinOpts { mkhomedir, cache_credentials } = opts;
    let tls = match tls.trim().to_ascii_lowercase().as_str() {
        "" | "starttls" | "start_tls" => Transport::StartTls,
        "ldaps" | "ssl" => Transport::Ldaps,
        "none" | "no" | "off" => Transport::None,
        t => return Err(format!("TLS is starttls, ldaps or none, not {}", crate::util::sanitize(t))),
    };
    let server = server.trim();
    let uri = match server.split_once("://") {
        Some((scheme, rest)) => {
            let host = rest.trim_end_matches('/');
            if !valid_host(host) {
                return Err(format!("{}: a host name or address", crate::util::sanitize(server)));
            }
            match (scheme, tls) {
                ("ldaps", Transport::Ldaps) | ("ldap", Transport::StartTls | Transport::None) => format!("{scheme}://{host}"),
                ("ldaps", _) => return Err("an ldaps:// server goes with TLS ldaps".into()),
                ("ldap", _) => return Err("an ldap:// server goes with StartTLS or none; ldaps needs ldaps://".into()),
                _ => return Err(format!("{scheme}:// isn't LDAP: ldap:// or ldaps://")),
            }
        }
        None if valid_host(server) => format!("{}://{server}", if tls == Transport::Ldaps { "ldaps" } else { "ldap" }),
        None if server.trim().is_empty() => return Err("Server: the directory server's host name or address, or an ldap:// URI".into()),
        None => return Err(format!("{}: the server's host name or address, or an ldap:// URI", crate::util::sanitize(server))),
    };
    let base = base.trim().to_string();
    if !valid_dn(&base) {
        return Err("Search base: a DN such as dc=example,dc=org".into());
    }
    let cacert = cacert.trim().to_string();
    if !cacert.is_empty() && (!cacert.starts_with('/') || cacert.contains(['\n', ' '])) {
        return Err("CA certificate: an absolute path, or empty for the system's trust store".into());
    }
    let name = match name.trim() {
        "" => {
            let dc: Vec<&str> = base.split(',').filter_map(|p| p.trim().split_once('=')).filter(|(a, _)| a.trim().eq_ignore_ascii_case("dc")).map(|(_, v)| v.trim()).collect();
            if dc.is_empty() { "ldap".to_string() } else { dc.join(".") }
        }
        n => n.to_string(),
    };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err(format!("{}: a domain name of letters, digits, . _ and -", crate::util::sanitize(&name)));
    }
    if st.domains.iter().any(|d| d.name == name) {
        return Err(format!("SSSD has a domain {name} already"));
    }
    Ok(Join { name, uri, base, tls, cacert, mkhomedir, cache_credentials })
}

/// The domain's section of sssd.conf.
pub fn domain_text(j: &Join) -> String {
    let mut s = format!("[domain/{}]\nid_provider = ldap\nauth_provider = ldap\nldap_uri = {}\nldap_search_base = {}\n", j.name, j.uri, j.base);
    // written out either way: the default changed in SSSD 2.10
    s.push_str(&format!("ldap_id_use_start_tls = {}\n", j.tls == Transport::StartTls));
    s.push_str("ldap_tls_reqcert = demand\n");
    if !j.cacert.is_empty() {
        s.push_str(&format!("ldap_tls_cacert = {}\n", j.cacert));
    }
    s.push_str(&format!("cache_credentials = {}\n", j.cache_credentials));
    s
}

/// sssd.conf with the domain added: a new file, or the domain's section appended and its name
/// added to [sssd] domains.
pub fn conf_with(text: Option<&str>, j: &Join, services: bool) -> String {
    match text {
        // no config_file_version: SSSD 2 doesn't need it, and 2.11's validator rejects it
        None => format!("[sssd]\n{}domains = {}\n\n{}", if services { "services = nss, pam\n" } else { "" }, j.name, domain_text(j)),
        Some(t) => {
            let mut out: Vec<String> = Vec::new();
            let mut sec = String::new();
            let mut done = false;
            let lines: Vec<&str> = t.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                let tr = l.trim();
                if tr.starts_with('[') && tr.ends_with(']') {
                    // leaving [sssd] without a domains line: add one
                    if sec == "sssd" && !done {
                        out.push(format!("domains = {}", j.name));
                        done = true;
                    }
                    sec = tr[1..tr.len() - 1].trim().to_string();
                }
                if sec == "sssd" && !done && let Some((k, v)) = tr.split_once('=') && k.trim() == "domains" {
                    let mut names: Vec<&str> = v.split(',').map(str::trim).filter(|x| !x.is_empty()).collect();
                    names.push(&j.name);
                    out.push(format!("domains = {}", names.join(", ")));
                    done = true;
                    continue;
                }
                out.push(l.to_string());
                if i + 1 == lines.len() && sec == "sssd" && !done {
                    out.push(format!("domains = {}", j.name));
                    done = true;
                }
            }
            if !done {
                out.insert(0, format!("[sssd]\ndomains = {}\n", j.name));
            }
            let mut s = out.join("\n");
            while s.ends_with('\n') {
                s.pop();
            }
            format!("{s}\n\n{}", domain_text(j))
        }
    }
}

/// sssd.conf without the domain: its section gone and its name out of [sssd] domains. The second
/// value says whether any domain is left.
pub fn conf_without(text: &str, name: &str) -> (String, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut sec = String::new();
    let mut left = false;
    let target = format!("domain/{name}");
    for l in text.lines() {
        let tr = l.trim();
        if tr.starts_with('[') && tr.ends_with(']') {
            sec = tr[1..tr.len() - 1].trim().to_string();
        }
        if sec == target {
            continue;
        }
        if sec == "sssd" && let Some((k, v)) = tr.split_once('=') && k.trim() == "domains" {
            let names: Vec<&str> = v.split(',').map(str::trim).filter(|x| !x.is_empty() && *x != name).collect();
            left = !names.is_empty();
            if left {
                out.push(format!("domains = {}", names.join(", ")));
            }
            continue;
        }
        out.push(l.to_string());
    }
    let mut s = out.join("\n");
    while s.ends_with("\n\n") || s.ends_with('\n') {
        s.pop();
    }
    (s + "\n", left)
}

/// Whether a package is installed.
fn pkg_installed(ctx: &Ctx, family: Family, pkg: &str) -> bool {
    match family {
        Family::Debian => ctx.cmd(&["dpkg-query", "-W", "-f", "${db:Status-Abbrev}", pkg]).out.chars().nth(1) == Some('i'),
        Family::Rhel => ctx.cmd(&["rpm", "-q", pkg]).ok(),
        _ => false,
    }
}

/// The packages a join needs that aren't installed.
fn missing_packages(ctx: &Ctx, family: Family, mkhomedir: bool) -> Result<Vec<&'static str>, String> {
    let want: Vec<&'static str> = match family {
        Family::Debian => vec!["sssd-ldap", "sssd-tools"],
        Family::Rhel => {
            let mut v = vec!["sssd-ldap", "sssd-tools"];
            if mkhomedir {
                v.push("oddjob-mkhomedir");
            }
            v
        }
        _ => return Err("joining a directory is done here on Debian, Ubuntu and RHEL-family systems; elsewhere set up SSSD by hand".into()),
    };
    Ok(want.into_iter().filter(|p| !pkg_installed(ctx, family, p)).collect())
}

/// `sources` with sss added after files (or at the end).
fn with_sss(line: &str) -> String {
    let (db, src) = line.split_once(':').unwrap_or((line, ""));
    let mut words: Vec<&str> = src.split_whitespace().collect();
    if words.contains(&"sss") {
        return line.to_string();
    }
    let at = words.iter().position(|w| *w == "files").map(|p| p + 1).unwrap_or(words.len());
    words.insert(at, "sss");
    format!("{db}:{}{}", if src.starts_with('\t') { "\t" } else { "         " }, words.join(" ")).replace(":          ", ":         ")
}

/// nsswitch.conf with sss for passwd, group and shadow.
pub fn nsswitch_with_sss(text: &str) -> String {
    let mut out: Vec<String> = text
        .lines()
        .map(|l| {
            let db = l.split(':').next().unwrap_or("").trim();
            if matches!(db, "passwd" | "group" | "shadow") && !l.trim_start().starts_with('#') { with_sss(l) } else { l.to_string() }
        })
        .collect();
    for db in ["passwd", "group", "shadow"] {
        if !out.iter().any(|l| l.split(':').next().map(str::trim) == Some(db)) {
            out.push(format!("{db}:         files sss"));
        }
    }
    out.join("\n") + "\n"
}

/// A name for authselect's backup, unique to this change.
fn backup_name() -> String {
    format!("ctrlpanel-{}", crate::util::now_epoch())
}

/// `systemctl restart sssd` around the steps that write its configuration: the first goes before them and
/// the second after. SSSD reads the file as it starts, so a rollback, which runs backwards, has to
/// restart it once they are undone: the first does nothing until then.
fn restarts() -> (Step, Step) {
    let restart = ["systemctl", "restart", "sssd"];
    (Step::run_undo(&["true"], &restart), Step::run_undo(&restart, &["true"]))
}

/// Start `unit`, at boot too: the step, and the command the keep timer undoes it with.
fn start(plan: &mut Plan, unit: &str, now: systemd::Now) -> String {
    let step = systemd::start_step(unit, now);
    let back = if let Step::Run { undo: Some(u), .. } = &step { keep::line(u) } else { "true".into() };
    plan.steps.push(step);
    back
}

/// Turns a PAM profile ($1) off again. Not with --disable: it came with pam 1.5.2-6 (Debian 12), and Ubuntu
/// 22.04's pam-auth-update skips an option it doesn't know and says it went well. --remove is older;
/// it forgets that the profile was seen, which would turn one on by default (sss) back on at the next
/// run, so that is noted as --disable does.
const PAM_OFF: &str = "pam-auth-update --package --remove \"$1\" && { grep -qxF -- \"$1\" /var/lib/pam/seen || echo \"$1\" >> /var/lib/pam/seen; }";

/// Turn a PAM profile on (pam-auth-update): the step, and the command the keep timer undoes it with.
pub(crate) fn pam_on(plan: &mut Plan, profile: &str) -> String {
    let undo = crate::engine::owned(&["sh", "-c", PAM_OFF, "sh", profile]);
    let back = keep::line(&undo);
    plan.steps.push(Step::Run { argv: crate::engine::owned(&["pam-auth-update", "--enable", profile]), undo: Some(undo) });
    back
}

/// Join an LDAP directory through SSSD: packages, sssd.conf, NSS and PAM, sssd started. The
/// change waits to be kept (a new login should work first); the keep timer puts the files back,
/// restores authselect's backup or turns pam_mkhomedir off again, and stops or restarts sssd.
pub fn join_plan(ctx: &Ctx, st: &State, j: &Join, systemd: bool) -> Result<Plan, String> {
    if !ctx.is_root && !ctx.is_fake() {
        return Err("joining a directory needs root".into());
    }
    if st.conf_exists && !st.conf_readable {
        return Err(format!("{SSSD_CONF} can't be read (run as root)"));
    }
    if !j.cacert.is_empty() && !ctx.exists(&j.cacert) {
        return Err(format!("{} doesn't exist", j.cacert));
    }
    let family = ctx.family;
    let missing = missing_packages(ctx, family, j.mkhomedir)?;
    let mut plan = Plan::new(format!("Join the LDAP directory {} ({}) as SSSD domain {}", j.uri, j.base, j.name), "directory");
    let mut touched: Vec<Touched> = Vec::new();
    let mut revert: Vec<String> = Vec::new();
    if !missing.is_empty() {
        let inst = crate::sys::packages::install_argv(family, &missing).ok_or("no supported package manager")?;
        let rm = crate::sys::packages::remove_argv(family, &missing).ok_or("no supported package manager")?;
        plan.steps.push(Step::Run { argv: inst, undo: Some(rm) });
        plan.notes.push(format!("installs {}{}", missing.join(", "), if family == Family::Debian { " (with libnss-sss and libpam-sss, which add sss to nsswitch.conf and pam_sss to PAM)" } else { "" }));
    }
    let running = (st.sssd_active == "active").then(restarts);
    let (before, after) = running.unzip();
    plan.steps.extend(before);
    // sssd.conf: socket-activated responders must not be listed in services (sssd.conf(5))
    let sockets = ctx.cmd(&["systemctl", "is-enabled", "sssd-nss.socket"]).out.trim() == "enabled";
    let old = ctx.file(SSSD_CONF);
    let conf = conf_with(old.as_deref(), j, !sockets);
    touched.push(Touched { path: SSSD_CONF.into(), new: Some(conf.clone()), existed: old.is_some() });
    plan.steps.push(Step::Mkdir { path: "/etc/sssd".into(), mode: 0o711 });
    plan.steps.push(Step::Write { path: SSSD_CONF.into(), content: conf, mode: 0o600 });
    // an existing file keeps its mode: make sure it is root's only
    if old.is_some() {
        plan.steps.push(Step::Chmod { path: SSSD_CONF.into(), mode: 0o600 });
    }
    plan.steps.push(Step::check(&["sssctl", "config-check"]));
    // NSS and PAM
    match &st.authselect {
        Some((profile, features)) if family == Family::Rhel => {
            let mut f: Vec<String> = if profile == "sssd" || profile == "local" || profile.is_empty() { features.clone() } else { vec![] };
            if j.mkhomedir && !f.iter().any(|x| x == "with-mkhomedir") {
                f.push("with-mkhomedir".into());
            }
            let backup = backup_name();
            let mut argv = vec!["authselect".to_string(), "select".into(), "sssd".into()];
            argv.extend(f.iter().cloned());
            argv.extend(["--force".to_string(), format!("--backup={backup}")]);
            plan.steps.push(Step::Run { argv, undo: Some(vec!["authselect".into(), "backup-restore".into(), backup.clone()]) });
            revert.push(format!("authselect backup-restore {}", sq(&backup)));
            if j.mkhomedir {
                let now = systemd::unit_now(&|a| ctx.cmd(a), "oddjobd.service");
                if !now.active {
                    revert.push(start(&mut plan, "oddjobd", now));
                }
            }
            if profile != "sssd" && !profile.is_empty() {
                plan.notes.push(format!("authselect switches from the {profile} profile to sssd (its backup puts the old one back)"));
            }
        }
        _ if family == Family::Rhel => return Err("authselect isn't installed: install it, or set up NSS and PAM for SSSD by hand".into()),
        _ => {
            // Debian, Ubuntu: libnss-sss adds sss when it is installed; add it when it is already
            // installed and the line lacks it
            if missing.is_empty() && !st.nss_sss() {
                let text = ctx.file(NSSWITCH).unwrap_or_default();
                let new = nsswitch_with_sss(&text);
                touched.push(Touched { path: NSSWITCH.into(), new: Some(new.clone()), existed: true });
                plan.steps.push(Step::Write { path: NSSWITCH.into(), content: new, mode: 0o644 });
            }
            if missing.is_empty() && !st.pam_sss {
                revert.push(pam_on(&mut plan, "sss"));
            }
            if j.mkhomedir && !st.mkhomedir {
                revert.push(pam_on(&mut plan, "mkhomedir"));
            }
        }
    }
    // sssd: restarted when running (it reads its configuration at start), else enabled and started
    if let Some(restart) = after {
        plan.steps.push(restart);
        revert.push("systemctl restart sssd".into());
    } else {
        revert.push(start(&mut plan, "sssd", systemd::unit_now(&|a| ctx.cmd(a), "sssd.service")));
    }
    plan.after.push(vec!["sh".into(), "-c".into(), "sss_cache -E >/dev/null 2>&1; exit 0".into()]);
    keep::files(&mut plan, &format!("ldap-{}", j.name), &touched, &revert, &format!("joining {}", j.uri), systemd);
    if j.tls == Transport::None {
        plan.notes.insert(0, "no TLS: users and groups are looked up in the clear, and SSSD refuses logins (it sends passwords only over TLS)".into());
    }
    if j.cacert.is_empty() && j.tls != Transport::None {
        plan.notes.push("the server's certificate is checked against the system's trust store: give the CA file if a private CA signed it".into());
    }
    plan.notes.push("PAM changes decide who can log in: before you keep it, log in as a directory user in a new session (or check with getent passwd USER)".into());
    Ok(plan)
}

/// Leave an SSSD domain: its section goes from sssd.conf, and the file with the last one; sssd restarts
/// while another domain is turned on (in any of its files), else it is stopped and disabled. NSS and
/// PAM stay as they are (SSSD with no
/// domain answers nothing); authselect's profile too.
pub fn leave_plan(ctx: &Ctx, st: &State, name: &str, systemd: bool) -> Result<Plan, String> {
    if st.conf_exists && !st.conf_readable {
        return Err(format!("{SSSD_CONF} can't be read (run as root)"));
    }
    let d = st.domains.iter().find(|d| d.name == name).ok_or_else(|| format!("SSSD has no domain {}", crate::util::sanitize(name)))?;
    let text = ctx.file(SSSD_CONF).unwrap_or_default();
    if !text.contains(&format!("[domain/{}]", d.name)) {
        return Err(format!("the domain {} is in a conf.d snippet: remove it there", d.name));
    }
    let (left_text, _) = conf_without(&text, &d.name);
    // listed in [sssd] domains or enabled = true, here or in conf.d
    let others_on = st.domains.iter().any(|x| x.name != d.name && x.enabled);
    let others_here = ini(&left_text).iter().any(|(s, _)| s.starts_with("domain/"));
    let mut plan = Plan::new(format!("Leave the directory domain {}{}", d.name, if d.uri.is_empty() { String::new() } else { format!(" ({})", d.uri) }), "directory");
    let mut revert: Vec<String> = Vec::new();
    let touched = vec![Touched { path: SSSD_CONF.into(), new: (others_on || others_here).then(|| left_text.clone()), existed: true }];
    let write = Step::Write { path: SSSD_CONF.into(), content: left_text, mode: 0o600 };
    if others_on {
        let (before, after) = restarts();
        plan.steps.extend([before, write, Step::check(&["sssctl", "config-check"]), after]);
        revert.push("systemctl restart sssd".into());
    } else {
        // stopped first, while its configuration is still there
        if st.sssd_active == "active" {
            let step = systemd::stop_step("sssd", systemd::Now { active: true, ..systemd::unit_now(&|a| ctx.cmd(a), "sssd.service") });
            if let Step::Run { undo: Some(u), .. } = &step {
                revert.push(keep::line(u));
            }
            plan.steps.push(step);
        }
        plan.steps.push(if others_here { write } else { Step::Remove { path: SSSD_CONF.into() } });
        plan.notes.push(format!("no domain {}: sssd stops and is disabled; nsswitch.conf and PAM keep sss, which answers nothing", if others_here { "that is turned on is left (the others stay in sssd.conf)" } else { "is left" }));
    }
    plan.after.push(vec!["sh".into(), "-c".into(), "sss_cache -E >/dev/null 2>&1; exit 0".into()]);
    keep::files(&mut plan, &format!("ldap-{}", d.name), &touched, &revert, &format!("leaving {}", d.name), systemd);
    plan.notes.push(format!("{}'s users can't log in once it is kept; their files and home directories stay", d.name));
    Ok(plan)
}

/// Throw SSSD's cached users and groups away, so the next lookup asks the server.
pub fn flush_plan() -> Plan {
    Plan::new("Clear SSSD's cache (sss_cache -E)", "directory").step(Step::Run { argv: vec!["sss_cache".into(), "-E".into()], undo: Some(vec!["true".into()]) })
}

/// Look a user up the way logins do (getent passwd, id), saying where the account comes from.
pub fn lookup(ctx: &Ctx, user: &str) -> Result<Vec<String>, String> {
    let user = user.trim();
    if user.is_empty() || !user.chars().all(|c| c.is_ascii_alphanumeric() || "._-@$".contains(c)) {
        return Err("a user name".into());
    }
    let pw = ctx.cmd(&["getent", "passwd", user]);
    if !pw.ok() || pw.out.trim().is_empty() {
        return Ok(vec![format!("{user}: no such user (getent passwd found nothing in {})", if ctx.file(NSSWITCH).is_some() { "the sources nsswitch.conf names" } else { "any source" })]);
    }
    let local = ctx.file("/etc/passwd").unwrap_or_default().lines().any(|l| l.split(':').next() == Some(user));
    let f: Vec<&str> = pw.out.trim().split(':').collect();
    let mut v = vec![format!("{user}: {}", if local { "a local account (/etc/passwd)" } else { "from the directory" })];
    if f.len() >= 7 {
        v.push(format!("  uid {}  gid {}  home {}  shell {}", f[2], f[3], f[5], f[6]));
        if !f[4].is_empty() {
            v.push(format!("  name {}", f[4]));
        }
    }
    let id = ctx.cmd(&["id", user]);
    if id.ok() {
        v.push(format!("  {}", id.out.trim()));
    }
    Ok(v)
}

/// Security check: directory lookups and logins encrypted, and the server's certificate checked.
pub fn tls_problems(st: &State) -> (Vec<String>, Vec<String>) {
    let (mut bad, mut warn) = (Vec::new(), Vec::new());
    for d in st.domains.iter().filter(|d| d.enabled && d.id_provider == "ldap") {
        match d.tls(st.starttls_default()) {
            Transport::None => bad.push(format!("SSSD domain {}: {} without StartTLS or ldaps (users and groups in the clear)", d.name, d.uri)),
            _ if !d.verifies() => bad.push(format!("SSSD domain {}: ldap_tls_reqcert = {} (the server isn't verified: anyone in the path can answer for it)", d.name, d.reqcert)),
            _ => {}
        }
        if d.reqcert == "try" {
            warn.push(format!("SSSD domain {}: ldap_tls_reqcert = try", d.name));
        }
    }
    if let Some((uri, _)) = &st.nslcd {
        let (ssl, req) = (&st.nslcd_tls.0, &st.nslcd_tls.1);
        if !uri.contains("ldaps://") && !matches!(ssl.as_str(), "start_tls" | "on") {
            bad.push(format!("nslcd: {uri} without ssl start_tls (users, groups and passwords in the clear)"));
        } else if matches!(req.as_str(), "never" | "allow") {
            bad.push(format!("nslcd: tls_reqcert {req} (the server isn't verified)"));
        }
    }
    (bad, warn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(mkhomedir: bool, cache_credentials: bool) -> JoinOpts {
        JoinOpts { mkhomedir, cache_credentials }
    }

    fn st() -> State {
        State { sssd_version: (2, 8), ..Default::default() }
    }

    /// The form's values: a host becomes a URI of the TLS choice's scheme, a URI must match it,
    /// the base must be a DN, the name comes from the base's dc parts.
    #[test]
    fn join_values() {
        let j = join(&st(), "172.30.0.10", "dc=example,dc=test", "starttls", "/etc/ssl/ca.crt", "", o(true, true)).unwrap();
        assert_eq!((j.uri.as_str(), j.name.as_str(), j.tls), ("ldap://172.30.0.10", "example.test", Transport::StartTls));
        let j = join(&st(), "ldap.example.org:636", "ou=x,dc=example,dc=org", "ldaps", "", "corp", o(false, false)).unwrap();
        assert_eq!((j.uri.as_str(), j.name.as_str()), ("ldaps://ldap.example.org:636", "corp"));
        assert_eq!(join(&st(), "ldaps://h", "dc=a", "ldaps", "", "", o(false, false)).unwrap().uri, "ldaps://h");
        for (s, b, t, c, n) in [("ldaps://h", "dc=a", "starttls", "", ""), ("ldap://h", "dc=a", "ldaps", "", ""), ("http://h", "dc=a", "starttls", "", ""), ("h; rm", "dc=a", "", "", ""), ("h", "example", "", "", ""), ("h", "dc=a\n[sssd]", "", "", ""), ("h", "dc=a", "tls1.3", "", ""), ("h", "dc=a", "", "ca.crt", ""), ("h", "dc=a", "", "", "bad name")] {
            assert!(join(&st(), s, b, t, c, n, o(false, false)).is_err(), "{s} {b} {t} {c} {n}");
        }
        let mut s = st();
        s.domains.push(Domain { name: "example.test".into(), ..Default::default() });
        assert!(join(&s, "h", "dc=example,dc=test", "", "", "", o(false, false)).unwrap_err().contains("already"));
    }

    /// The domain section writes the TLS choice out (its default changed in SSSD 2.10), checks the
    /// certificate, and names the CA file when given.
    #[test]
    fn domain_section() {
        let j = join(&st(), "h", "dc=example,dc=test", "starttls", "/ldap/ca.crt", "", o(false, true)).unwrap();
        let t = domain_text(&j);
        assert_eq!(t, "[domain/example.test]\nid_provider = ldap\nauth_provider = ldap\nldap_uri = ldap://h\nldap_search_base = dc=example,dc=test\nldap_id_use_start_tls = true\nldap_tls_reqcert = demand\nldap_tls_cacert = /ldap/ca.crt\ncache_credentials = true\n");
        let j = join(&st(), "h", "dc=a", "none", "", "", o(false, false)).unwrap();
        assert!(domain_text(&j).contains("ldap_id_use_start_tls = false") && !domain_text(&j).contains("cacert"));
    }

    /// A new sssd.conf lists services unless sockets activate them; an existing one gets the
    /// domain appended and its name added to domains (or a domains line where there was none);
    /// leaving takes both away again, and says whether a domain is left.
    #[test]
    fn conf_edits() {
        let j = join(&st(), "h", "dc=example,dc=test", "", "", "", o(false, false)).unwrap();
        let new = conf_with(None, &j, true);
        assert!(new.starts_with("[sssd]\nservices = nss, pam\ndomains = example.test\n\n[domain/example.test]\n"), "{new}");
        assert!(!conf_with(None, &j, false).contains("services"));
        let old = "[sssd]\nconfig_file_version = 2\nservices = nss, pam\ndomains = corp\n\n[domain/corp]\nid_provider = files\n";
        let both = conf_with(Some(old), &j, true);
        assert!(both.contains("domains = corp, example.test\n") && both.contains("[domain/corp]\nid_provider = files\n\n[domain/example.test]\n"), "{both}");
        let parsed = domains(std::slice::from_ref(&both));
        assert_eq!(parsed.iter().map(|d| (d.name.as_str(), d.enabled)).collect::<Vec<_>>(), vec![("corp", true), ("example.test", true)]);
        let (back, left) = conf_without(&both, "example.test");
        assert!(left);
        assert_eq!(back, old);
        let (none, left) = conf_without(&new, "example.test");
        assert!(!left && !none.contains("domain/") && !none.contains("domains"), "{none}");
        let nodomains = conf_with(Some("[sssd]\nconfig_file_version = 2\n"), &j, true);
        assert!(nodomains.contains("[sssd]\nconfig_file_version = 2\ndomains = example.test\n"), "{nodomains}");
    }

    /// Parsing: domains listed or enabled, a snippet overriding a key, the TLS a domain ends up
    /// with by SSSD version, an unverified certificate.
    #[test]
    fn domains_and_tls() {
        let main = "[sssd]\ndomains = a\n[domain/a]\nid_provider = ldap\nldap_uri = ldap://h\n[domain/b]\nid_provider = ldap\nldap_uri = ldaps://h2\nenabled = true\nldap_tls_reqcert = never\n[domain/c]\nid_provider = ldap\n";
        let snip = "[domain/a]\nldap_id_use_start_tls = false\n".to_string();
        let d = domains(&[main.to_string(), snip]);
        assert_eq!(d.iter().map(|x| (x.name.as_str(), x.enabled)).collect::<Vec<_>>(), vec![("a", true), ("b", true), ("c", false)]);
        assert_eq!(d[0].tls(true), Transport::None);
        assert_eq!(d[1].tls(false), Transport::Ldaps);
        assert!(!d[1].verifies() && d[0].verifies());
        let only = domains(&["[domain/x]\nid_provider = ldap\nldap_uri = ldap://h\n".to_string()]);
        assert_eq!((only[0].tls(false), only[0].tls(true)), (Transport::None, Transport::StartTls));
        let s = State { domains: d, sssd_version: (2, 8), ..Default::default() };
        let (bad, _) = tls_problems(&s);
        assert_eq!(bad.len(), 2, "{bad:?}");
        assert!(bad[0].contains("domain a") && bad[1].contains("reqcert = never"));
        let n = State { nslcd: Some(("ldap://h".into(), "dc=a".into())), nslcd_tls: ("".into(), "".into()), ..Default::default() };
        assert_eq!(tls_problems(&n).0.len(), 1);
        let n = State { nslcd: Some(("ldap://h".into(), "dc=a".into())), nslcd_tls: ("start_tls".into(), "".into()), ..Default::default() };
        assert!(tls_problems(&n).0.is_empty());
    }

    /// sssd.conf with these domains, joined (sssd running), as [`read`] sees it.
    fn joined(tag: &str, conf: &str, snippets: &[(&str, &str)], cmds: &[(&str, i32, &str)]) -> (Ctx, State) {
        let root = crate::fsys::Root(std::env::temp_dir().join(format!("ctrlpanel-directory-{tag}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&root.0);
        for (f, t) in [(SSSD_CONF, conf)].iter().chain(snippets) {
            root.write_atomic(f, t.as_bytes(), 0o600, None).unwrap();
        }
        let all: Vec<(&str, i32, &str)> = [("sssd --version", 0, "2.9.4\n"), ("systemctl is-active sssd", 0, "active\n")].iter().chain(cmds).copied().collect();
        let ctx = Ctx::fake(root, Family::Debian, &all);
        let st = read(&ctx);
        (ctx, st)
    }

    /// What a rollback does, in its order: the files put back and the commands run.
    fn rolled_back(p: &Plan) -> Vec<String> {
        p.steps.iter().rev().filter_map(|s| match s {
            Step::Write { path, .. } | Step::Remove { path } => Some(format!("restore {path}")),
            Step::Run { undo: Some(u), .. } if u[0] != "true" => Some(u.join(" ")),
            _ => None,
        }).collect()
    }

    const TWO: &str = "[sssd]\ndomains = corp.example, lab.example\n\n[domain/corp.example]\nid_provider = ldap\nldap_uri = ldaps://a\n\n[domain/lab.example]\nid_provider = ldap\nldap_uri = ldaps://b\n";

    /// A rollback restarts SSSD after its configuration is back, not before: a restart that reads the file
    /// still without the domain left its users locked out of a change that said it was undone.
    #[test]
    fn a_rollback_restarts_sssd_on_the_old_configuration() {
        let (ctx, st) = joined("order", TWO, &[], &[("dpkg-query -W -f ${db:Status-Abbrev} sssd-ldap", 0, "ii "), ("dpkg-query -W -f ${db:Status-Abbrev} sssd-tools", 0, "ii ")]);
        let j = join(&st, "h", "dc=new,dc=test", "", "", "", o(false, false)).unwrap();
        // no sssd.conf at all: root was told to run it as root
        assert_eq!(leave_plan(&ctx, &State::default(), "corp.example", false).unwrap_err(), "SSSD has no domain corp.example");
        for p in [leave_plan(&ctx, &st, "corp.example", false).unwrap(), join_plan(&ctx, &st, &j, false).unwrap()] {
            let back = rolled_back(&p);
            let at = |w: &str| back.iter().rposition(|l| l == w).unwrap_or_else(|| panic!("{w} in {back:?}"));
            assert!(at("systemctl restart sssd") > at(&format!("restore {SSSD_CONF}")), "{}: {back:?}", p.title);
            let runs = p.steps.iter().filter(|s| matches!(s, Step::Run { argv, .. } if argv.join(" ") == "systemctl restart sssd")).count();
            assert_eq!(runs, 1, "and once when it is applied");
        }
        let _ = std::fs::remove_dir_all(&ctx.root.0);
    }

    /// PAM's part of a join undone in a way every pam-auth-update knows: --disable came with pam 1.5.2-6
    /// (Debian 12), and Ubuntu 22.04's 1.4.0 ignores it and says it went well.
    #[test]
    fn pam_is_undone_on_every_release() {
        let (ctx, st) = joined("pam", TWO, &[], &[("dpkg-query -W -f ${db:Status-Abbrev} sssd-ldap", 0, "ii "), ("dpkg-query -W -f ${db:Status-Abbrev} sssd-tools", 0, "ii ")]);
        let j = join(&st, "h", "dc=new,dc=test", "", "", "", o(true, false)).unwrap();
        let p = join_plan(&ctx, &st, &j, true).unwrap();
        for profile in ["sss", "mkhomedir"] {
            let undo = p.steps.iter().find_map(|s| match s { Step::Run { argv, undo } if argv.join(" ") == format!("pam-auth-update --enable {profile}") => undo.clone(), _ => None }).unwrap_or_else(|| panic!("{profile}"));
            assert_eq!(undo, crate::engine::owned(&["sh", "-c", PAM_OFF, "sh", profile]));
            let guard = p.steps.iter().find_map(|s| if let Step::Guard { argv } = s { argv.last() } else { None }).unwrap();
            assert!(guard.contains(&keep::line(&undo)) && !guard.contains("--disable"), "{guard}");
        }
        assert!(PAM_OFF.contains("--package --remove") && !PAM_OFF.contains("${"), "systemd would fill ${{}} in itself");
        let _ = std::fs::remove_dir_all(&ctx.root.0);
    }

    /// Leaving a domain leaves the others: whether they are listed in [sssd] domains, turned on with
    /// enabled = true, in a snippet, or off for now. Only with none left does sssd.conf go, and sssd stop
    /// for good only with none turned on.
    #[test]
    fn leaving_one_domain_keeps_the_others() {
        let on = |n: &str, e: &str| format!("[domain/{n}]\n{e}id_provider = ldap\nldap_uri = ldaps://{n}\n");
        let both_enabled = format!("[sssd]\nservices = nss, pam\n\n{}\n{}", on("corp.example", "enabled = true\n"), on("lab.example", "enabled = true\n"));
        let alone = format!("[sssd]\ndomains = lab.example\n\n{}", on("lab.example", ""));
        let one_off = format!("[sssd]\ndomains = lab.example\n\n{}\n{}", on("corp.example", ""), on("lab.example", ""));
        let snippet = on("corp.example", "enabled = true\n");
        let cases: [(&str, &str, &[(&str, &str)], bool, bool); 5] = [
            ("listed", TWO, &[], true, true),
            ("enabled", &both_enabled, &[], true, true),
            ("snippet", &alone, &[("/etc/sssd/conf.d/corp.conf", &snippet)], true, true),
            ("off", &one_off, &[], true, false),
            ("last", &alone, &[], false, false),
        ];
        for (tag, conf, snippets, file_stays, runs_on) in cases {
            let (ctx, st) = joined(tag, conf, snippets, &[]);
            let p = leave_plan(&ctx, &st, "lab.example", false).unwrap();
            let written = p.steps.iter().find_map(|s| if let Step::Write { path, content, .. } = s { (path == SSSD_CONF).then_some(content) } else { None });
            assert_eq!(written.is_some(), file_stays, "{tag}: {:?}", p.steps);
            assert_eq!(p.steps.iter().any(|s| matches!(s, Step::Remove { path } if path == SSSD_CONF)), !file_stays, "{tag}");
            assert!(written.is_none_or(|t| !t.contains("lab.example") && (snippets.len() == 1 || t.contains("[domain/corp.example]"))), "{tag}: {written:?}");
            let has = |w: &str| p.steps.iter().any(|s| matches!(s, Step::Run { argv, .. } if argv.join(" ") == w));
            assert_eq!((has("systemctl restart sssd"), has("systemctl disable --now sssd")), (runs_on, !runs_on), "{tag}: {:?}", p.steps);
            let _ = std::fs::remove_dir_all(&ctx.root.0);
        }
    }

    /// nsswitch: sources read without actions; sss added after files to passwd, group and shadow,
    /// once.
    #[test]
    fn nsswitch_sss() {
        let t = "passwd:         files systemd\ngroup:          files [SUCCESS=merge] systemd\nshadow:         files\nhosts:          files dns\n";
        let m = nsswitch(t);
        assert_eq!(m["group"], vec!["files", "systemd"]);
        let n = nsswitch_with_sss(t);
        let m2 = nsswitch(&n);
        assert_eq!(m2["passwd"], vec!["files", "sss", "systemd"]);
        assert_eq!(m2["shadow"], vec!["files", "sss"]);
        assert_eq!(m2["hosts"], vec!["files", "dns"]);
        assert_eq!(nsswitch_with_sss(&n), n);
    }
}
