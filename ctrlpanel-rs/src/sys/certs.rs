// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! TLS certificates on this machine: what each one is, when it expires and whether its chain
//! verifies, found where administrators keep them; and the certificate authorities added to
//! the system's trust store, which can be added and removed.
//!
//! | Found in | How | Reference |
//! |---|---|---|
//! | nginx `ssl_certificate`, Apache `SSLCertificateFile`, Postfix `smtpd_tls_cert_file`, HAProxy `crt`, Dovecot `ssl_cert = <` | the configuration files under /etc | each server's documentation |
//! | Let's Encrypt | /etc/letsencrypt/live/NAME/fullchain.pem | certbot(1) |
//! | a TLS port listening here | `openssl s_client -connect 127.0.0.1:PORT -showcerts` | openssl-s_client(1) |
//! | CAs added to the trust store | /usr/local/share/ca-certificates (Debian), /etc/pki/ca-trust/source/anchors (RHEL), /etc/ca-certificates/trust-source/anchors (Arch) | update-ca-certificates(8), update-ca-trust(8) |
//!
//! Each certificate is read with `openssl x509 -text`; nothing here parses ASN.1 itself.
//! Private keys are never read.

use crate::engine::{Plan, Step};
use crate::util::{run, run_timeout};
use std::time::Duration;

/// One certificate and where it was found.
#[derive(Clone, Debug, PartialEq)]
pub struct Cert {
    /// The common name, or the whole subject when it has none.
    pub name: String,
    /// The full subject (RFC 2253).
    pub subject: String,
    /// The issuer (RFC 2253).
    pub issuer: String,
    /// The DNS names and addresses it is for.
    pub sans: Vec<String>,
    /// When it expires, as openssl prints it ("Dec 28 16:22:03 2026 GMT").
    pub not_after: String,
    /// Seconds since 1970 of `not_after` (0 when it couldn't be read).
    pub expires: i64,
    /// "RSA 2048", "EC 256"...
    pub key: String,
    /// SHA-256 fingerprint, colon-separated hex.
    pub fingerprint: String,
    /// A certificate authority (basic constraints CA:TRUE).
    pub ca: bool,
    /// Issued by itself.
    pub self_signed: bool,
    /// Whether the chain verifies against the system's trust store: Ok, or why not.
    pub chain: Result<(), String>,
    /// Where it was found: the file or "port 443", and what uses it ("nginx", "Let's Encrypt").
    pub found: Vec<(String, String)>,
}

impl Default for Cert {
    /// Nothing read yet; the chain counts as fine until checked.
    fn default() -> Cert {
        Cert { name: String::new(), subject: String::new(), issuer: String::new(), sans: Vec::new(), not_after: String::new(), expires: 0, key: String::new(), fingerprint: String::new(), ca: false, self_signed: false, chain: Ok(()), found: Vec::new() }
    }
}

impl Cert {
    /// Whole days until it expires, from `now` (negative: expired).
    pub fn days_left(&self, now: i64) -> i64 {
        (self.expires - now).div_euclid(86_400)
    }
}

/// Seconds since 1970 of openssl's "Dec 28 16:22:03 2026 GMT".
pub fn parse_date(s: &str) -> Option<i64> {
    let w: Vec<&str> = s.split_whitespace().collect();
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| Some(x) == w.first())? as i64 + 1;
    let d: i64 = w.get(1)?.parse().ok()?;
    let t: Vec<i64> = w.get(2)?.split(':').filter_map(|x| x.parse().ok()).collect();
    let y: i64 = w.get(3)?.parse().ok()?;
    if t.len() != 3 {
        return None;
    }
    let day = crate::sys::aging::date_to_day(&format!("{y:04}-{m:02}-{d:02}"))?;
    Some(day * 86_400 + t[0] * 3600 + t[1] * 60 + t[2])
}

/// A certificate from `openssl x509 -noout -text -fingerprint -sha256 -nameopt RFC2253`.
pub fn parse_text(text: &str) -> Cert {
    let mut c = Cert::default();
    let mut lines = text.lines().map(str::trim).peekable();
    let mut algo = String::new();
    while let Some(l) = lines.next() {
        if let Some(v) = l.strip_prefix("Subject: ") {
            c.subject = v.to_string();
        } else if let Some(v) = l.strip_prefix("Issuer: ") {
            c.issuer = v.to_string();
        } else if let Some(v) = l.strip_prefix("Not After : ") {
            c.not_after = v.to_string();
            c.expires = parse_date(v).unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("Public Key Algorithm: ") {
            algo = match v {
                "rsaEncryption" => "RSA".into(),
                "id-ecPublicKey" => "EC".into(),
                "ED25519" => "Ed25519".into(),
                other => other.to_string(),
            };
        } else if let Some(v) = l.strip_prefix("Public-Key: (") {
            let bits = v.split(' ').next().unwrap_or("");
            c.key = format!("{algo} {bits}");
        } else if l == "CA:TRUE" || l.starts_with("CA:TRUE,") {
            c.ca = true;
        } else if l.starts_with("X509v3 Subject Alternative Name") {
            if let Some(next) = lines.peek() {
                c.sans = next.split(", ").map(|s| s.trim_start_matches("DNS:").trim_start_matches("IP Address:").to_string()).collect();
            }
        } else if let Some(v) = l.strip_prefix("sha256 Fingerprint=") {
            c.fingerprint = v.to_string();
        }
    }
    if c.key.is_empty() {
        c.key = algo;
    }
    c.name = c.subject.split(',').find_map(|p| p.strip_prefix("CN=")).unwrap_or(&c.subject).to_string();
    c.self_signed = !c.subject.is_empty() && c.subject == c.issuer;
    c
}

/// Read the certificate in `path` (the first, when it holds a chain) and check its chain.
pub fn inspect(path: &str) -> Result<Cert, String> {
    let o = run(&["openssl", "x509", "-in", path, "-noout", "-text", "-fingerprint", "-sha256", "-nameopt", "RFC2253"]);
    if !o.ok() {
        return Err(format!("{path}: not a certificate openssl can read ({})", o.reason()));
    }
    let mut c = parse_text(&o.out);
    // the file's own later certificates are the intermediates, as servers send them
    let v = run(&["openssl", "verify", "-untrusted", path, path]);
    c.chain = if v.ok() {
        Ok(())
    } else {
        let why = v.out.lines().chain(v.err.lines()).find(|l| l.starts_with("error ")).map(|l| l.split(": ").skip(1).collect::<Vec<_>>().join(": ")).unwrap_or_else(|| "doesn't verify".into());
        Err(if c.self_signed { "self-signed".into() } else { why })
    };
    Ok(c)
}

/// The TLS ports worth probing when something listens on them: HTTPS and its alternates,
/// SMTPS, IMAPS, POP3S, LDAPS, DNS over TLS, WinRM, Kubernetes, Docker, MQTT, SIP.
pub const TLS_PORTS: [u16; 15] = [443, 8443, 9443, 4443, 465, 993, 995, 636, 853, 5986, 6443, 10250, 2376, 8883, 5061];

/// The first PEM certificate in `text`.
pub fn first_pem(text: &str) -> Option<String> {
    let a = text.find("-----BEGIN CERTIFICATE-----")?;
    let b = text[a..].find("-----END CERTIFICATE-----")? + a + "-----END CERTIFICATE-----".len();
    Some(format!("{}\n", &text[a..b]))
}

/// The certificate a TLS port on this machine sends, with the server's own verdict on the chain.
fn probe(port: u16) -> Option<Cert> {
    let target = format!("127.0.0.1:{port}");
    let o = run_timeout(&["openssl", "s_client", "-connect", &target, "-servername", "localhost", "-showcerts"], Duration::from_secs(5));
    let pem = first_pem(&o.out)?;
    // in a directory of its own: a name in /tmp worked out from the PID could be somebody's link
    let dir = crate::fsys::PrivateDir::new("probe").ok()?;
    let tmp = dir.path().join("cert.pem");
    std::fs::write(&tmp, &pem).ok()?;
    let t = run(&["openssl", "x509", "-in", &tmp.to_string_lossy(), "-noout", "-text", "-fingerprint", "-sha256", "-nameopt", "RFC2253"]);
    drop(dir);
    if !t.ok() {
        return None;
    }
    let mut c = parse_text(&t.out);
    // s_client's own check of what the server sent: "Verify return code: 0 (ok)"
    let code = o.out.lines().find_map(|l| l.trim().strip_prefix("Verify return code: ")).unwrap_or("");
    c.chain = if code.starts_with("0 ") { Ok(()) } else if c.self_signed { Err("self-signed".into()) } else { Err(code.split_once(' ').map_or(code, |x| x.1).trim_matches(|ch| ch == '(' || ch == ')').to_string()) };
    c.found.push((format!("port {port}"), "listening here".into()));
    Some(c)
}

/// The certificate files a server's configuration names: (file, server).
pub fn configured(text: &str, server: &str) -> Vec<String> {
    let mut v = Vec::new();
    for l in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let val = match server {
            "nginx" if w.first() == Some(&"ssl_certificate") => w.get(1).copied(),
            "Apache" if w.first().is_some_and(|x| x.eq_ignore_ascii_case("SSLCertificateFile")) => w.get(1).copied(),
            "Postfix" if l.starts_with("smtpd_tls_cert_file") || l.starts_with("smtp_tls_cert_file") => l.split_once('=').map(|x| x.1.trim()),
            "Dovecot" if l.starts_with("ssl_cert ") || l.starts_with("ssl_cert=") => l.split_once('<').map(|x| x.1.trim()),
            "HAProxy" if w.first() == Some(&"bind") => w.iter().position(|x| *x == "crt").and_then(|i| w.get(i + 1).copied()),
            _ => None,
        };
        if let Some(p) = val.map(|p| p.trim_end_matches(';').trim_matches('"')).filter(|p| p.starts_with('/')) {
            v.push(p.to_string());
        }
    }
    v
}

/// Where each server keeps its configuration.
const SERVERS: [(&str, &str); 6] = [("/etc/nginx", "nginx"), ("/etc/apache2", "Apache"), ("/etc/httpd", "Apache"), ("/etc/postfix", "Postfix"), ("/etc/dovecot", "Dovecot"), ("/etc/haproxy", "HAProxy")];

/// Every text file under `dir` (two levels down), small enough to be a configuration file.
fn conf_files(dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_string(), 0)];
    while let Some((d, depth)) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path().to_string_lossy().into_owned();
            match std::fs::metadata(&p) {
                Ok(m) if m.is_dir() && depth < 2 => stack.push((p, depth + 1)),
                Ok(m) if m.is_file() && m.len() < 1 << 20 => out.push(p),
                _ => {}
            }
        }
    }
    out
}

/// The trust store's directory for CAs an administrator adds, by family, and the command that
/// rebuilds the bundle from it.
pub fn trust_dir(fam: crate::distro::Family) -> (&'static str, Vec<String>) {
    match fam {
        crate::distro::Family::Debian => ("/usr/local/share/ca-certificates", vec!["update-ca-certificates".into()]),
        // (update-ca-trust(8) reads another directory there: a CA in the RHEL family's was never trusted)
        crate::distro::Family::Arch => ("/etc/ca-certificates/trust-source/anchors", vec!["update-ca-trust".into(), "extract".into()]),
        _ => ("/etc/pki/ca-trust/source/anchors", vec!["update-ca-trust".into(), "extract".into()]),
    }
}

/// Every certificate found, one row per certificate (merged by fingerprint), soonest expiry
/// first. Probes listening TLS ports, so it takes a few seconds: run it off the UI thread.
pub fn collect(fam: crate::distro::Family, listening: &[u16]) -> Vec<Cert> {
    let mut files: Vec<(String, String)> = Vec::new();
    for (dir, server) in SERVERS {
        for f in conf_files(dir) {
            if let Ok(t) = std::fs::read_to_string(&f) {
                for p in configured(&t, server) {
                    files.push((p, server.to_string()));
                }
            }
        }
    }
    for e in std::fs::read_dir("/etc/letsencrypt/live").into_iter().flatten().flatten() {
        let p = e.path().join("fullchain.pem");
        if p.exists() {
            files.push((p.to_string_lossy().into_owned(), "Let's Encrypt".into()));
        }
    }
    let (trust, _) = trust_dir(fam);
    for f in conf_files(trust) {
        files.push((f, "trusted CA (added here)".into()));
    }
    let mut out: Vec<Cert> = Vec::new();
    let add = |c: Cert, out: &mut Vec<Cert>| match out.iter_mut().find(|x| !c.fingerprint.is_empty() && x.fingerprint == c.fingerprint) {
        Some(x) => x.found.extend(c.found),
        None => out.push(c),
    };
    files.sort();
    files.dedup();
    for (f, what) in files {
        // a HAProxy crt may name a directory of certificates
        let paths = if std::path::Path::new(&f).is_dir() { conf_files(&f) } else { vec![f] };
        for p in paths {
            if let Ok(mut c) = inspect(&p) {
                c.found.push((p, what.clone()));
                add(c, &mut out);
            }
        }
    }
    if crate::util::which("openssl") {
        for port in listening.iter().filter(|p| TLS_PORTS.contains(p)) {
            if let Some(c) = probe(*port) {
                add(c, &mut out);
            }
        }
    }
    out.sort_by_key(|c| c.expires);
    out
}

/// The plan that adds the CA in `file` to the system trust store as NAME.crt. Refused when the
/// file isn't a CA certificate.
pub fn trust_plan(fam: crate::distro::Family, file: &str, c: &Cert) -> Result<Plan, String> {
    if !c.ca {
        return Err(format!("{file} isn't a certificate authority (no CA:TRUE): trust the CA that issued it instead"));
    }
    let pem = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let pem = first_pem(&pem).ok_or_else(|| format!("{file} isn't PEM text (convert it: openssl x509 -inform der -in FILE -out FILE.pem)"))?;
    let (dir, refresh) = trust_dir(fam);
    let base: String = c.name.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' { ch } else { '-' }).collect::<String>().trim_matches('-').to_string();
    let path = format!("{dir}/{}.crt", if base.is_empty() { "ctrlpanel-ca".into() } else { base });
    let mut p = Plan::new(format!("Trust the certificate authority {}", c.name), "certificates").step(Step::Write { path, content: pem, mode: 0o644 });
    p.after = vec![refresh];
    p.notes.push(format!("SHA-256 fingerprint {}: check it with whoever runs this CA", c.fingerprint));
    p.notes.push("a trusted CA can issue a certificate for any site: programs on this machine will believe them all".into());
    Ok(p)
}

/// The plan that takes a CA added here out of the trust store.
pub fn untrust_plan(fam: crate::distro::Family, path: &str, name: &str) -> Plan {
    let (_, refresh) = trust_dir(fam);
    let mut p = Plan::new(format!("Stop trusting {name}"), "certificates").step(Step::Remove { path: path.to_string() });
    p.after = vec![refresh];
    p.notes.push("connections to sites with certificates from this CA fail from now on".into());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    // `openssl x509 -noout -text -fingerprint -sha256 -nameopt RFC2253` of a self-signed test
    // certificate (OpenSSL 3.0.13), trimmed to the lines read
    const TEXT: &str = "Certificate:
    Data:
        Issuer: O=Demo,CN=www.example.test
        Validity
            Not Before: Dec  8 16:22:03 2026 GMT
            Not After : Dec 28 16:22:03 2026 GMT
        Subject: O=Demo,CN=www.example.test
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE
            X509v3 Subject Alternative Name:
                DNS:www.example.test, DNS:example.test
sha256 Fingerprint=C0:C9:CB:16:B1:29:73:5B:72:07:A1:36:AB:74:47:6A:63:1A:D7:B3:6D:74:18:87:46:E6:EB:EF:16:3A:83:91
";

    /// Each family's own directory: update-ca-trust reads another one on Arch, where a CA in the RHEL
    /// family's was called trusted and wasn't.
    #[test]
    fn each_familys_trust_store() {
        use crate::distro::Family;
        let dirs = [Family::Debian, Family::Rhel, Family::Arch].map(|f| trust_dir(f).0);
        assert_eq!(dirs, ["/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors", "/etc/ca-certificates/trust-source/anchors"]);
    }

    /// Reading openssl's text.
    #[test]
    fn parses_openssl_text() {
        let c = parse_text(TEXT);
        assert_eq!(c.name, "www.example.test");
        assert_eq!(c.key, "RSA 2048");
        assert_eq!(c.sans, ["www.example.test", "example.test"]);
        assert!(c.ca && c.self_signed);
        assert!(c.fingerprint.starts_with("C0:C9"));
        // 2026-12-28 16:22:03 UTC
        assert_eq!(c.expires, 1_798_474_923);
        assert_eq!(c.days_left(1_798_474_923 - 86_400 * 20), 20);
        assert_eq!(parse_date("Feb 29 00:00:00 2028 GMT"), Some(1_835_395_200));
        assert!(parse_date("nonsense").is_none());
    }

    /// The certificate files each server's configuration names.
    #[test]
    fn finds_configured_files() {
        assert_eq!(configured("server {\n  ssl_certificate /etc/ssl/a.pem;\n  ssl_certificate_key /etc/ssl/a.key;\n}\n", "nginx"), ["/etc/ssl/a.pem"]);
        assert_eq!(configured("  SSLCertificateFile \"/etc/ssl/b.crt\"\n#SSLCertificateFile /old\n", "Apache"), ["/etc/ssl/b.crt"]);
        assert_eq!(configured("smtpd_tls_cert_file = /etc/ssl/m.pem\n", "Postfix"), ["/etc/ssl/m.pem"]);
        assert_eq!(configured("ssl_cert = </etc/dovecot/d.pem\n", "Dovecot"), ["/etc/dovecot/d.pem"]);
        assert_eq!(configured("  bind :443 ssl crt /etc/haproxy/certs/ alpn h2\n", "HAProxy"), ["/etc/haproxy/certs/"]);
        assert_eq!(first_pem("junk\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\nmore").unwrap(), "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n");
    }
}
