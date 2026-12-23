// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Logs sent off the host: every way they leave (rsyslog and syslog-ng network rules, the
//! journal's uploader, auditd's remote plugin, log-shipping agents), and forwarding set up by
//! the panel: an rsyslog action, or systemd-journal-upload.
//!
//! rsyslog (rsyslog's docs, docs.rsyslog.com; checked on 8.2102, 8.2112, 8.2302 and 8.2604):
//! - A drop-in in /etc/rsyslog.d (every distribution's rsyslog.conf includes it) with one
//!   `omfwd` action for all messages. TCP and TLS get the "reliable forwarding" queue from the
//!   tutorial: `action.resumeRetryCount="-1"` (retry for ever), a LinkedList queue with a
//!   `queue.filename` (disk-assisted: it spills to rsyslog's work directory while the collector
//!   is unreachable), `queue.saveOnShutdown="on"`; plus `queue.maxDiskSpace` so an unreachable
//!   collector can't fill the disk. No two actions may share a queue file, so each destination
//!   has its own. UDP has nothing to retry: a datagram is sent or lost.
//! - TLS is `StreamDriver="gtls"` with `StreamDriverMode="1"` (a driver name alone doesn't turn
//!   TLS on), `StreamDriverAuthMode="x509/name"` and the collector's name as the permitted
//!   peer. The CA file goes on the action (`StreamDriver.CAFile`, from 8.2108.0); older
//!   rsyslog (RHEL 8's 8.2102) only has `global(DefaultNetstreamDriverCAFile=)`, which can be
//!   set once, so the panel sets it only where nothing else does.
//! - `rsyslogd -N1` checks the whole configuration (exit 1 on an error, 0 otherwise) before
//!   rsyslog restarts; a failure undoes the change.
//! - Tested against a collector (tests/e2e/e2e-logfwd.sh, rsyslog 8.2302, 8.2310 and 8.2312):
//!   messages logged while it is down all arrive once it is back; across a restart of rsyslog
//!   the queued ones are saved and arrive, but the one the suspended action was retrying is lost
//!   (a message held by a worker at shutdown, the case rsyslog PR #7773 deals with for a full
//!   queue).
//!
//! systemd-journal-upload (journal-upload.conf(5); the binary reads
//! /etc/systemd/journal-upload.conf.d/*.conf on systemd 239 and later): `URL=`, and for https
//! `ServerKeyFile=`, `ServerCertificateFile=` and `TrustedCertificateFile=`. The service runs
//! as a dynamic user, so the key must be readable by it.

use serde::Serialize;

use crate::distro::Family;
use crate::engine::{owned, Plan, Step};
use crate::security::checks::systemd_conf_value;
use crate::security::Ctx;
use crate::sys::logging::{self, Kind};
use crate::sys::systemd::{self, Now};

/// Where the panel's rsyslog forwards go.
pub const RSYSLOG_DIR: &str = "/etc/rsyslog.d";
/// Their file names start with this.
pub const PREFIX: &str = "60-ctrlpanel-forward-";
/// The panel's journal-upload drop-in.
pub const UPLOAD_DROPIN: &str = "/etc/systemd/journal-upload.conf.d/60-ctrlpanel.conf";
/// The uploader's unit.
pub const UPLOAD_UNIT: &str = "systemd-journal-upload.service";
/// The most a destination's queue keeps on disk while its collector is unreachable.
pub const QUEUE_MAX: &str = "1g";

/// How an rsyslog forward travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Proto {
    Udp,
    Tcp,
    Tls,
}

impl Proto {
    /// From a word: udp, tcp, tls.
    pub fn parse(s: &str) -> Option<Proto> {
        match s.to_ascii_lowercase().as_str() {
            "udp" => Some(Proto::Udp),
            "tcp" => Some(Proto::Tcp),
            "tls" => Some(Proto::Tls),
            _ => None,
        }
    }

    /// The port a collector listens on by default: 514 for plain syslog, 6514 for syslog over
    /// TLS (RFC 5425).
    pub fn default_port(self) -> u16 {
        if self == Proto::Tls { 6514 } else { 514 }
    }

    /// Its name.
    pub fn label(self) -> &'static str {
        match self {
            Proto::Udp => "UDP",
            Proto::Tcp => "TCP",
            Proto::Tls => "TLS",
        }
    }
}

/// One way logs leave the host.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Forward {
    /// What sends them: rsyslog, syslog-ng, journal-upload, auditd, or an agent's unit.
    pub via: String,
    /// Where to: host[:port], a URL, or what the agent is configured with.
    pub target: String,
    /// How: the protocol, queued, running or not.
    pub how: String,
    /// Where it is set: file and line, or the unit.
    pub place: String,
    /// The file to edit to change it (empty for an agent).
    pub file: String,
    /// The panel wrote it (and can remove it).
    pub ours: bool,
}

/// What forwards logs here, and what the panel can use to.
#[derive(Clone, Debug, Default, Serialize)]
pub struct State {
    /// Every way logs leave.
    pub forwards: Vec<Forward>,
    /// rsyslogd is installed.
    pub rsyslog: bool,
    /// rsyslog.service is running.
    pub rsyslog_active: bool,
    /// rsyslog's version, (8, 2102).
    pub rsyslog_version: Option<(u32, u32)>,
    /// rsyslog sees the journal: imjournal, or imuxsock with journald's ForwardToSyslog=yes.
    pub gets_journal: bool,
    /// rsyslog's TLS driver (rsyslog-gnutls) is installed.
    pub gtls: bool,
    /// The file that sets global(DefaultNetstreamDriverCAFile=), and the CA file it names (the
    /// panel's own forwards included): rsyslog before 8.2108 takes the CA only there, once.
    pub global_ca: Option<(String, String)>,
    /// systemd-journal-upload is installed.
    pub upload: bool,
    /// It runs.
    pub upload_active: bool,
    /// It starts at boot.
    #[serde(skip)]
    pub upload_enabled: bool,
    /// Its URL, and the file that sets it.
    pub upload_url: Option<(String, String)>,
    /// systemd runs the machine.
    pub systemd: bool,
}

/// A host name or address: letters, digits, dots, dashes, colons (IPv6), not starting with a dash.
pub fn valid_host(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c))
}

/// A file path the panel may write into a configuration: absolute, no quote, backslash or control
/// character (a newline would start a line of its own in journal-upload.conf, a quote would end
/// rsyslog's string).
fn safe_path(p: &str) -> bool {
    p.starts_with('/') && !p.chars().any(|c| c == '"' || c == '\\' || c.is_control())
}

/// A host as a file name and queue name part.
fn slug(host: &str) -> String {
    host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '-' }).collect()
}

/// The panel's file for a destination.
pub fn forward_file(host: &str) -> String {
    format!("{RSYSLOG_DIR}/{PREFIX}{}.conf", slug(host))
}

/// rsyslog's version from `rsyslogd -v`: "rsyslogd  8.2102.0-15.el8_10.5 (aka 2021.02) ...".
pub fn parse_version(v: &str) -> Option<(u32, u32)> {
    let word = v.lines().next()?.split_whitespace().nth(1)?;
    let mut it = word.split(['.', '-']);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// The TLS driver's module, where the distributions put rsyslog's modules.
fn has_gtls(ctx: &Ctx) -> bool {
    ["/usr/lib64/rsyslog/lmnsd_gtls.so", "/usr/lib/rsyslog/lmnsd_gtls.so"].iter().any(|p| ctx.exists(p))
        || ctx.glob("/usr/lib/*-linux-gnu*").iter().any(|d| ctx.exists(&format!("{d}/rsyslog/lmnsd_gtls.so")))
}

/// What forwards logs here now.
pub fn read(ctx: &Ctx) -> State {
    let mut st = State { systemd: ctx.exists("/run/systemd/system"), ..Default::default() };
    st.rsyslog = ctx.have("rsyslogd");
    st.rsyslog_version = if st.rsyslog { parse_version(&ctx.cmd(&["rsyslogd", "-v"]).out) } else { None };
    st.gtls = has_gtls(ctx);
    let units = crate::security::unit_states(ctx, &["rsyslog.service", UPLOAD_UNIT]);
    let active = |n: &str| units.iter().any(|u| u.name == n && u.active == "active");
    st.rsyslog_active = active("rsyslog.service");
    st.upload = units.iter().any(|u| u.name == UPLOAD_UNIT);
    st.upload_active = active(UPLOAD_UNIT);
    st.upload_enabled = units.iter().any(|u| u.name == UPLOAD_UNIT && u.enabled == "enabled");
    let conf = logging::rsyslog(ctx);
    let forward_to_syslog = logging::journal(ctx, None).get("ForwardToSyslog") == "yes";
    st.gets_journal = conf.imjournal || (conf.imuxsock && forward_to_syslog);
    st.global_ca = conf.files.iter().find_map(|f| global_ca_in(&ctx.file(f)?).map(|ca| (f.clone(), ca)));
    for r in conf.rules.iter().filter(|r| r.dest.kind == Kind::Remote) {
        let ours = r.file.starts_with(&format!("{RSYSLOG_DIR}/{PREFIX}"));
        let queued = ctx.file(&r.file).is_some_and(|t| t.contains("queue.filename"));
        st.forwards.push(Forward { via: "rsyslog".into(), target: r.dest.target.clone(), how: format!("{}{}", r.dest.note, if queued { ", queued on disk" } else { "" }), place: r.place.clone(), file: r.file.clone(), ours });
    }
    for r in logging::syslog_ng(ctx).0.iter().filter(|r| r.dest.kind == Kind::Remote) {
        st.forwards.push(Forward { via: "syslog-ng".into(), target: r.dest.target.clone(), how: r.dest.note.clone(), place: r.place.clone(), file: r.file.clone(), ours: false });
    }
    st.upload_url = systemd_conf_value(ctx, "systemd/journal-upload.conf", "Upload", "URL").filter(|(v, _)| !v.is_empty());
    if let Some((url, file)) = &st.upload_url {
        let how = if st.upload_active { "the whole journal, running" } else { "the whole journal, not running" };
        st.forwards.push(Forward { via: "journal-upload".into(), target: url.clone(), how: how.into(), place: file.clone(), file: file.clone(), ours: file == UPLOAD_DROPIN });
    }
    let au_file = ["/etc/audit/plugins.d/au-remote.conf", "/etc/audisp/plugins.d/au-remote.conf"].into_iter().find(|f| ctx.exists(f));
    if let Some(f) = au_file
        && ctx.file(f).is_some_and(|t| t.lines().any(|l| l.split_once('=').is_some_and(|(k, v)| k.trim() == "active" && v.trim() == "yes")))
    {
        let rc = ["/etc/audit/audisp-remote.conf", "/etc/audisp/audisp-remote.conf"].into_iter().find_map(|p| ctx.file(p)).unwrap_or_default();
        let val = |k: &str| rc.lines().find_map(|l| l.split_once('=').filter(|(a, _)| a.trim() == k).map(|(_, v)| v.trim().to_string())).unwrap_or_default();
        st.forwards.push(Forward { via: "auditd".into(), target: format!("{}:{}", val("remote_server"), val("port")), how: "audit records (au-remote)".into(), place: f.into(), file: f.into(), ours: false });
    }
    for u in crate::security::unit_states(ctx, &crate::security::pro::LOG_SHIPPERS) {
        if u.name != UPLOAD_UNIT && u.active == "active" {
            st.forwards.push(Forward { via: u.name.trim_end_matches(".service").into(), target: "(its own configuration)".into(), how: "a log-shipping agent, running".into(), place: u.name.clone(), file: String::new(), ours: false });
        }
    }
    st
}

/// The CA file a configuration sets with global(DefaultNetstreamDriverCAFile="..."), outside
/// comments.
fn global_ca_in(text: &str) -> Option<String> {
    text.lines().filter(|l| !l.trim_start().starts_with('#')).find_map(|l| {
        let i = l.to_ascii_lowercase().find("defaultnetstreamdrivercafile")?;
        let v = l[i..].split_once('=')?.1.trim_start().strip_prefix('"')?;
        Some(v.split('"').next()?.to_string())
    })
}

/// Where a TLS forward's CA file is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaAt {
    /// On the action (StreamDriver.CAFile, rsyslog 8.2108 and later).
    Action,
    /// In global(), written with the forward (older rsyslog, nothing sets it yet).
    Global,
    /// Already in global(), set elsewhere to the same file: nothing to write.
    Inherited,
}

/// The rsyslog drop-in for a destination; `at`: where its CA file is set (TLS).
pub fn forward_conf(host: &str, port: u16, proto: Proto, ca: &str, at: CaAt) -> String {
    let q = slug(host);
    let mut s = format!("# written by ctrlpanel: a copy of every message to {host}:{port} over {}", proto.label());
    if proto == Proto::Udp {
        s.push_str(" (no queue: a datagram is sent or lost)\n");
    } else {
        s.push_str(&format!(",\n# kept in a queue on disk (ctrlpanel-fwd-{q}.* in rsyslog's work directory, at most {QUEUE_MAX}) while {host} can't be reached\n"));
    }
    if proto == Proto::Tls && at == CaAt::Global {
        s.push_str(&format!("global(DefaultNetstreamDriverCAFile=\"{ca}\")\n"));
    }
    s.push_str(&format!("*.* action(type=\"omfwd\" target=\"{host}\" port=\"{port}\" protocol=\"{}\"", if proto == Proto::Udp { "udp" } else { "tcp" }));
    if proto == Proto::Tls {
        s.push_str(&format!("\n    StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\" StreamDriverPermittedPeers=\"{host}\""));
        if at == CaAt::Action {
            s.push_str(&format!(" StreamDriver.CAFile=\"{ca}\""));
        }
    }
    if proto != Proto::Udp {
        s.push_str(&format!("\n    action.resumeRetryCount=\"-1\"\n    queue.type=\"LinkedList\" queue.filename=\"ctrlpanel-fwd-{q}\" queue.maxDiskSpace=\"{QUEUE_MAX}\" queue.saveOnShutdown=\"on\""));
    }
    s.push_str(")\n");
    s
}

/// The steps that install packages, undone by removing them.
fn install_step(family: Family, pkgs: &[&str]) -> Result<Step, String> {
    let inst = crate::sys::packages::install_argv(family, pkgs).ok_or("no supported package manager here")?;
    let rm = crate::sys::packages::remove_argv(family, pkgs).ok_or("no supported package manager here")?;
    Ok(Step::Run { argv: inst, undo: Some(rm) })
}

/// Forward every message to `host` with rsyslog.
pub fn add_plan(ctx: &Ctx, st: &State, host: &str, port: Option<u16>, proto: Proto, ca: &str) -> Result<Plan, String> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if !valid_host(host) {
        return Err("Collector: a host name or an IP address".into());
    }
    let port = port.unwrap_or(proto.default_port());
    if port == 0 {
        return Err("Port: a number from 1 to 65535".into());
    }
    let file = forward_file(host);
    if ctx.exists(&file) {
        return Err(format!("logs go to {host} already ({file}): remove that first"));
    }
    let ca = ca.trim();
    if proto == Proto::Tls && (!safe_path(ca) || !ctx.exists(ca)) {
        return Err(format!("CA file: the certificate that signed {host}'s (a PEM file that exists here)"));
    }
    let family = ctx.family;
    if !st.rsyslog && family == Family::Arch {
        return Err("rsyslog isn't in Arch's repositories: use systemd's journal-upload instead".into());
    }
    let mut plan = Plan::new(format!("Send a copy of every log message to {host}:{port} over {} (rsyslog)", proto.label()), "logfwd");
    let mut pkgs: Vec<&str> = Vec::new();
    if !st.rsyslog {
        pkgs.push("rsyslog");
    }
    if proto == Proto::Tls && !st.gtls {
        pkgs.push("rsyslog-gnutls");
    }
    if !pkgs.is_empty() {
        plan.steps.push(install_step(family, &pkgs)?);
        plan.notes.push(format!("installs {}", pkgs.join(" and ")));
    }
    // the CA on the action from 8.2108; before, in global(), which may be set only once: a
    // second TLS forward shares the CA that is there, or is refused
    let at = match (st.rsyslog_version.is_none_or(|v| v >= (8, 2108)), &st.global_ca) {
        (true, _) => CaAt::Action,
        (false, None) => CaAt::Global,
        (false, Some((_, set))) if set == ca => CaAt::Inherited,
        (false, Some((f, set))) => {
            let (a, b) = st.rsyslog_version.unwrap_or_default();
            return Err(format!("rsyslog {a}.{b} takes one CA file for every TLS forward, in global(): {f} sets {set}. Use that CA (or one file holding both), or update rsyslog to 8.2108 or later"));
        }
    };
    if proto == Proto::Tls && at == CaAt::Inherited
        && let Some((f, _)) = &st.global_ca
    {
        plan.notes.push(format!("rsyslog takes one CA file for every TLS forward before 8.2108: this one uses {ca}, as set in {f}"));
    }
    if !ctx.exists(RSYSLOG_DIR) {
        plan.steps.push(Step::Mkdir { path: RSYSLOG_DIR.into(), mode: 0o755 });
    }
    plan.steps.push(Step::Write { path: file, content: forward_conf(host, port, proto, ca, at), mode: 0o644 });
    plan.steps.push(Step::check(&["rsyslogd", "-N1"]));
    if st.rsyslog_active {
        plan.after.push(owned(&["systemctl", "restart", "rsyslog.service"]));
    } else if st.systemd {
        plan.steps.push(systemd::start_step("rsyslog.service", systemd::unit_now(&|a| ctx.cmd(a), "rsyslog.service")));
        plan.notes.push("rsyslog wasn't running: it is started, and at boot".into());
    } else {
        plan.notes.push("rsyslog isn't running, and nothing here starts it".into());
    }
    match proto {
        Proto::Udp => plan.notes.push("UDP: a message the network or the collector drops is gone, and nothing proves who sent it; TCP queues and retries".into()),
        Proto::Tcp => plan.notes.push("TCP in the clear: anyone on the path can read the messages; TLS encrypts them".into()),
        Proto::Tls => plan.notes.push(format!("the collector's certificate must name {host} (x509/name) and be signed by {ca}; it listens with TLS on {port}")),
    }
    if proto != Proto::Udp {
        plan.notes.push(format!("while {host} can't be reached, messages wait in a queue, kept on disk in rsyslog's work directory when rsyslog stops (up to {QUEUE_MAX}), and go when it is back. Still lost: the one message rsyslog is retrying if rsyslog restarts meanwhile, and what is in memory at a crash or power loss"));
    }
    if st.rsyslog && !st.gets_journal {
        plan.notes.push("rsyslog doesn't read the journal here (no imjournal, and journald's ForwardToSyslog isn't yes): only what programs send to syslog themselves is forwarded".into());
    }
    if let Some(f) = st.forwards.iter().find(|f| f.target.split(':').next() == Some(host)) {
        plan.notes.push(format!("{} sends to {} already ({}): the collector gets those messages twice", f.via, f.target, f.place));
    }
    Ok(plan)
}

/// Stop a forward the panel set up: rsyslog's to `host`, or journal-upload ("journal").
pub fn remove_plan(st: &State, what: &str) -> Result<Plan, String> {
    let what = what.trim();
    if what == "journal" || what == "journal-upload" || st.upload_url.as_ref().is_some_and(|(u, _)| u == what) {
        return upload_off_plan(st);
    }
    // a row's whole target ("logs.example.net:514", "[2001:db8::5]:514"), or a host name
    let host = what.split(':').next().unwrap_or(what).trim_start_matches('[').trim_end_matches(']');
    let Some(f) = st.forwards.iter().find(|f| f.via == "rsyslog" && f.ours && (f.target == what || f.target.split(':').next() == Some(host))) else {
        return match st.forwards.iter().find(|f| f.target.split(':').next() == Some(host)) {
            Some(f) => Err(format!("{} sends to {} from {}, which the panel didn't write: edit it there", f.via, f.target, f.place)),
            None => Err(format!("no forward to {}", crate::util::sanitize(what))),
        };
    };
    // before 8.2108 the panel's first TLS forward holds the CA for the others in its global()
    if st.global_ca.as_ref().is_some_and(|(g, _)| *g == f.file)
        && let Some(other) = st.forwards.iter().find(|o| o.ours && o.file != f.file && o.how.contains("TLS"))
    {
        return Err(format!("{} sets the CA file that the TLS forward to {} uses too (rsyslog before 8.2108 takes it once, in global()): remove that one first", f.file, other.target));
    }
    let mut plan = Plan::new(format!("Stop sending log messages to {} (rsyslog)", f.target), "logfwd").step(Step::Remove { path: f.file.clone() }).step(Step::check(&["rsyslogd", "-N1"]));
    if st.rsyslog_active {
        plan.after.push(owned(&["systemctl", "restart", "rsyslog.service"]));
    }
    plan.notes.push(format!("messages still queued for {host} stay in rsyslog's work directory (ctrlpanel-fwd-{}.*) and aren't sent", slug(host)));
    Ok(plan)
}

/// A URL for journal-upload: http(s)://host[:port][/path].
fn valid_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")) else { return false };
    let host = rest.split('/').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.rsplit_once(':').map_or(host, |(h, p)| if p.parse::<u16>().is_ok() { h } else { "" }) };
    valid_host(host) && rest.chars().all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
}

/// Upload the journal to `url` with systemd-journal-upload; for https, the client key and
/// certificate and the CA that signed the collector's.
pub fn upload_plan(ctx: &Ctx, st: &State, url: &str, key: &str, cert: &str, ca: &str) -> Result<Plan, String> {
    let url = url.trim();
    if !valid_url(url) {
        return Err("URL: http://HOST:19532 or https://HOST:19532 (systemd-journal-remote's port)".into());
    }
    if let Some((u, f)) = &st.upload_url
        && f != UPLOAD_DROPIN
    {
        return Err(format!("{f} uploads to {u} already: change it there"));
    }
    if st.upload_url.as_ref().is_some_and(|(u, _)| u == url) {
        return Err(format!("the journal goes to {url} already"));
    }
    let https = url.starts_with("https://");
    let mut conf = format!("# written by ctrlpanel: upload the journal to {url} (systemd-journal-remote there)\n[Upload]\nURL={url}\n");
    if https {
        for (what, path, key_name) in [("Client key", key, "ServerKeyFile"), ("Client certificate", cert, "ServerCertificateFile"), ("CA file", ca, "TrustedCertificateFile")] {
            let path = path.trim();
            if !safe_path(path) || !ctx.exists(path) {
                return Err(format!("{what}: a PEM file that exists here (https needs this machine's key and certificate, and the CA that signed the collector's)"));
            }
            conf.push_str(&format!("{key_name}={path}\n"));
        }
    }
    if !st.upload && ctx.family == Family::Arch {
        return Err("systemd-journal-upload isn't here (it comes with Arch's systemd package)".into());
    }
    if !st.systemd {
        return Err("systemd doesn't run this machine: journal-upload is a systemd service".into());
    }
    let mut plan = Plan::new(format!("Upload the journal to {url} (systemd-journal-upload)"), "logfwd");
    if !st.upload {
        plan.steps.push(install_step(ctx.family, &["systemd-journal-remote"])?);
        plan.notes.push("installs systemd-journal-remote (it holds the uploader)".into());
    }
    plan.steps.push(Step::Mkdir { path: "/etc/systemd/journal-upload.conf.d".into(), mode: 0o755 });
    plan.steps.push(Step::Write { path: UPLOAD_DROPIN.into(), content: conf, mode: 0o644 });
    if st.upload_active {
        plan.after.push(owned(&["systemctl", "restart", UPLOAD_UNIT]));
    } else {
        plan.steps.push(systemd::start_step(UPLOAD_UNIT, Now { enabled: st.upload_enabled, active: false }));
    }
    plan.notes.push("it sends the journal from its start the first time, then follows it; where it got to is kept in /var/lib/systemd/journal-upload/state".into());
    if https {
        plan.notes.push("the service runs as a dynamic user (systemd-journal-upload): the key file must be readable by it".into());
    } else {
        plan.notes.push("http: the entries cross the network unencrypted; https needs this machine's key and certificate".into());
    }
    Ok(plan)
}

/// Stop uploading the journal (the panel's drop-in).
pub fn upload_off_plan(st: &State) -> Result<Plan, String> {
    match &st.upload_url {
        None => return Err("the journal isn't uploaded".into()),
        Some((u, f)) if f != UPLOAD_DROPIN => return Err(format!("{f} sets the upload to {u}, not the panel: change it there")),
        _ => {}
    }
    let mut plan = Plan::new("Stop uploading the journal (systemd-journal-upload)", "logfwd");
    // before its URL goes, so that a rollback, which runs backwards, starts it with the URL back
    if st.upload_active {
        plan.steps.push(systemd::stop_step(UPLOAD_UNIT, Now { enabled: st.upload_enabled, active: true }));
    }
    plan.steps.push(Step::Remove { path: UPLOAD_DROPIN.into() });
    Ok(plan)
}

/// Log a test message (user.notice, tag ctrlpanel) with a marker to look for on the collector:
/// "ctrlpanel test 1797040000-4242 from HOST". It goes the way every program's messages go, so
/// it reaches each forward that takes user.notice.
pub fn send_test() -> Result<String, String> {
    let host = crate::util::read("/proc/sys/kernel/hostname").trim().to_string();
    let msg = format!("ctrlpanel test {}-{} from {host}", crate::util::now_epoch(), std::process::id());
    let o = crate::util::run(&["logger", "-t", "ctrlpanel", "-p", "user.notice", &msg]);
    if o.ok() { Ok(msg) } else { Err(format!("logger failed: {}", o.reason())) }
}

/// rsyslog and journal-upload in a few words: "rsyslog 8.2302 running, reads the journal;
/// journal-upload not installed".
pub fn summary(st: &State) -> String {
    let r = match (st.rsyslog, st.rsyslog_active, st.rsyslog_version) {
        (false, _, _) => "rsyslog not installed".to_string(),
        (true, a, v) => format!("rsyslog {} {}{}", v.map_or("?".into(), |(a, b)| format!("{a}.{b}")), if a { "running" } else { "not running" }, if st.gets_journal { ", reads the journal" } else { ", doesn't read the journal" }),
    };
    let u = if st.upload { if st.upload_active { "journal-upload running" } else { "journal-upload installed" } } else { "journal-upload not installed" };
    format!("{r}; {u}")
}

/// One line per forward, for the command line.
pub fn describe(st: &State) -> Vec<String> {
    let mut v = Vec::new();
    if st.forwards.is_empty() {
        v.push("logs stay on this machine: nothing sends them anywhere".into());
    }
    for f in &st.forwards {
        v.push(format!("{:<16} {:<28} {:<36} {}{}", f.via, f.target, f.how, f.place, if f.ours { "  (ctrlpanel)" } else { "" }));
    }
    let r = match (st.rsyslog, st.rsyslog_active, st.rsyslog_version) {
        (false, _, _) => "rsyslog: not installed".to_string(),
        (true, a, v) => format!("rsyslog {}: {}{}", v.map_or("?".into(), |(a, b)| format!("{a}.{b}")), if a { "running" } else { "not running" }, if st.gets_journal { ", reads the journal" } else { ", doesn't read the journal" }),
    };
    v.push(r);
    v.push(format!("journal-upload: {}", if st.upload { if st.upload_active { "installed, running" } else { "installed" } } else { "not installed" }));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsys::Root;

    fn root(files: &[(&str, &str)]) -> Root {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = Root(std::env::temp_dir().join(format!("ctrlpanel-lf-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::SeqCst))));
        for (p, c) in files {
            root.write_atomic(p, c.as_bytes(), 0o644, None).unwrap();
        }
        root
    }

    #[test]
    fn versions_and_names() {
        assert_eq!(parse_version("rsyslogd  8.2102.0-15.el8_10.5 (aka 2021.02) compiled with:\n"), Some((8, 2102)));
        assert_eq!(parse_version("rsyslogd  8.2604.0 (aka 2026.04) compiled with:"), Some((8, 2604)));
        assert_eq!(parse_version(""), None);
        assert_eq!(forward_file("logs.example.net"), "/etc/rsyslog.d/60-ctrlpanel-forward-logs.example.net.conf");
        assert_eq!(forward_file("2001:db8::5"), "/etc/rsyslog.d/60-ctrlpanel-forward-2001-db8--5.conf");
        assert!(valid_host("10.0.0.5") && valid_host("logs.example.net") && valid_host("2001:db8::5"));
        assert!(!valid_host("") && !valid_host("-oProxy") && !valid_host("a b") && !valid_host("x\"y"));
        assert!(valid_url("http://collector:19532") && valid_url("https://logs.example.net:19532/upload") && valid_url("http://[2001:db8::5]:19532"));
        assert!(!valid_url("ftp://x") && !valid_url("http://") && !valid_url("http://a b") && !valid_url("http://x:port"));
        assert!(safe_path("/etc/pki/ca.pem") && !safe_path("ca.pem") && !safe_path("/x\"y") && !safe_path("/x\nURL=http://evil") && !safe_path("/x\\y"));
    }

    /// TCP: the reliable-forwarding queue; UDP: none; TLS: the driver, the mode that turns it on,
    /// the peer's name, and the CA on the action or in global() by version.
    #[test]
    fn drop_ins() {
        let tcp = forward_conf("logs.example.net", 514, Proto::Tcp, "", CaAt::Action);
        assert!(tcp.contains("*.* action(type=\"omfwd\" target=\"logs.example.net\" port=\"514\" protocol=\"tcp\""));
        for p in ["action.resumeRetryCount=\"-1\"", "queue.type=\"LinkedList\"", "queue.filename=\"ctrlpanel-fwd-logs.example.net\"", "queue.maxDiskSpace=\"1g\"", "queue.saveOnShutdown=\"on\""] {
            assert!(tcp.contains(p), "{p}: {tcp}");
        }
        assert!(!tcp.contains("StreamDriver"));
        let udp = forward_conf("10.0.0.5", 514, Proto::Udp, "", CaAt::Action);
        assert!(udp.contains("protocol=\"udp\")") && !udp.contains("queue."), "{udp}");
        let tls = forward_conf("logs.example.net", 6514, Proto::Tls, "/etc/pki/ca.pem", CaAt::Action);
        assert!(tls.contains("protocol=\"tcp\"") && tls.contains("StreamDriver=\"gtls\" StreamDriverMode=\"1\" StreamDriverAuthMode=\"x509/name\" StreamDriverPermittedPeers=\"logs.example.net\" StreamDriver.CAFile=\"/etc/pki/ca.pem\""), "{tls}");
        assert!(!tls.contains("global("));
        let old = forward_conf("logs.example.net", 6514, Proto::Tls, "/etc/pki/ca.pem", CaAt::Global);
        assert!(old.contains("global(DefaultNetstreamDriverCAFile=\"/etc/pki/ca.pem\")\n*.* action(") && !old.contains("StreamDriver.CAFile"), "{old}");
        assert_eq!(global_ca_in(&old).as_deref(), Some("/etc/pki/ca.pem"));
        assert_eq!(global_ca_in("# global(DefaultNetstreamDriverCAFile=\"/x\")\n"), None);
        let shared = forward_conf("b.example.net", 6514, Proto::Tls, "/etc/pki/ca.pem", CaAt::Inherited);
        assert!(!shared.contains("global(") && !shared.contains("CAFile") && shared.contains("StreamDriver=\"gtls\""), "{shared}");
        // what the panel writes reads back as a forward, through the same parser as the Logs section
        let back = |conf: &str| logging::parse_action(conf.lines().filter(|l| !l.starts_with('#') && !l.starts_with("global(")).collect::<Vec<_>>().join(" ").trim_start_matches("*.* "));
        let d = back(&tcp);
        assert_eq!((d.kind, d.target.as_str(), d.note.as_str()), (Kind::Remote, "logs.example.net:514", "TCP"));
        assert_eq!(back(&tls).note, "TLS");
        assert_eq!(back(&old).note, "TLS");
        assert_eq!(back(&udp).note, "UDP");
    }

    fn st(rsyslog: bool, version: Option<(u32, u32)>, gtls: bool) -> State {
        State { rsyslog, rsyslog_version: version, gtls, rsyslog_active: rsyslog, gets_journal: true, systemd: true, ..Default::default() }
    }

    #[test]
    fn add_and_refuse() {
        let r = root(&[("/etc/rsyslog.d/50-default.conf", ""), ("/etc/pki/ca.pem", "x")]);
        let ctx = Ctx::fake(r.clone(), Family::Debian, &[]);
        let p = add_plan(&ctx, &st(true, Some((8, 2302)), true), "logs.example.net", None, Proto::Tcp, "").unwrap();
        assert!(matches!(&p.steps[..], [Step::Write { path, .. }, Step::Check { .. }] if path == "/etc/rsyslog.d/60-ctrlpanel-forward-logs.example.net.conf"), "{:?}", p.steps);
        assert!(p.after.iter().any(|a| a.join(" ") == "systemctl restart rsyslog.service"));
        assert!(p.title.contains(":514 over TCP"));
        // TLS: the CA must exist; without the driver it is installed first
        assert!(add_plan(&ctx, &st(true, Some((8, 2302)), true), "logs.example.net", None, Proto::Tls, "/nope.pem").unwrap_err().contains("CA file"));
        let p = add_plan(&ctx, &st(true, Some((8, 2302)), false), "logs.example.net", None, Proto::Tls, "/etc/pki/ca.pem").unwrap();
        assert!(matches!(&p.steps[0], Step::Run { argv, .. } if argv.join(" ") == "apt-get -y install rsyslog-gnutls"), "{:?}", p.steps[0]);
        assert!(p.title.contains(":6514 over TLS"));
        // RHEL 8's rsyslog: the CA in global(), unless another file sets it
        let p = add_plan(&ctx, &st(true, Some((8, 2102)), true), "logs.example.net", None, Proto::Tls, "/etc/pki/ca.pem").unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { content, .. } if content.contains("global(DefaultNetstreamDriverCAFile"))));
        let mut taken = st(true, Some((8, 2102)), true);
        taken.global_ca = Some(("/etc/rsyslog.conf".into(), "/etc/pki/other.pem".into()));
        assert!(add_plan(&ctx, &taken, "logs.example.net", None, Proto::Tls, "/etc/pki/ca.pem").unwrap_err().contains("one CA file for every TLS forward"));
        // the same CA as global() already names: shared, nothing written to global()
        taken.global_ca = Some(("/etc/rsyslog.conf".into(), "/etc/pki/ca.pem".into()));
        let p = add_plan(&ctx, &taken, "logs.example.net", None, Proto::Tls, "/etc/pki/ca.pem").unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { content, .. } if !content.contains("global(") && !content.contains("CAFile"))));
        assert!(p.notes.iter().any(|n| n.contains("as set in /etc/rsyslog.conf")));
        // and the forward that holds it can't go first
        let mut two = st(true, Some((8, 2102)), true);
        two.global_ca = Some((forward_file("a.example.net"), "/etc/pki/ca.pem".into()));
        two.forwards = vec![
            Forward { via: "rsyslog".into(), target: "a.example.net:6514".into(), how: "TCP, TLS".into(), file: forward_file("a.example.net"), ours: true, ..Default::default() },
            Forward { via: "rsyslog".into(), target: "b.example.net:6514".into(), how: "TCP, TLS".into(), file: forward_file("b.example.net"), ours: true, ..Default::default() },
        ];
        assert!(remove_plan(&two, "a.example.net").unwrap_err().contains("remove that one first"));
        assert!(remove_plan(&two, "b.example.net").is_ok());
        // no rsyslog: installed and started; on Arch: refused
        let p = add_plan(&ctx, &State { rsyslog_active: false, ..st(false, None, false) }, "10.0.0.5", Some(1514), Proto::Udp, "").unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|s| match s { Step::Run { argv, .. } => Some(argv.join(" ")), _ => None }).collect();
        assert_eq!(runs, ["apt-get -y install rsyslog", "systemctl enable --now rsyslog.service"]);
        let arch = Ctx::fake(r.clone(), Family::Arch, &[]);
        assert!(add_plan(&arch, &st(false, None, false), "10.0.0.5", None, Proto::Tcp, "").unwrap_err().contains("journal-upload"));
        assert!(add_plan(&ctx, &st(true, None, true), "-x", None, Proto::Tcp, "").is_err());
        assert!(add_plan(&ctx, &st(true, None, true), "h", Some(0), Proto::Tcp, "").is_err());
        let _ = std::fs::remove_dir_all(&r.0);
    }

    #[test]
    fn remove_only_ours() {
        let mut s = st(true, Some((8, 2302)), true);
        s.forwards = vec![
            Forward { via: "rsyslog".into(), target: "logs.example.net:514".into(), file: forward_file("logs.example.net"), ours: true, ..Default::default() },
            Forward { via: "rsyslog".into(), target: "siem.example:6514".into(), place: "/etc/rsyslog.conf:40".into(), file: "/etc/rsyslog.conf".into(), ours: false, ..Default::default() },
        ];
        let p = remove_plan(&s, "logs.example.net").unwrap();
        assert!(matches!(&p.steps[0], Step::Remove { path } if path.ends_with("60-ctrlpanel-forward-logs.example.net.conf")));
        assert!(remove_plan(&s, "siem.example").unwrap_err().contains("didn't write"));
        assert!(remove_plan(&s, "nowhere").unwrap_err().contains("no forward"));
        assert!(remove_plan(&s, "journal").unwrap_err().contains("isn't uploaded"));
    }

    #[test]
    fn upload() {
        let r = root(&[("/etc/ssl/k.pem", "k"), ("/etc/ssl/c.pem", "c"), ("/etc/ssl/ca.pem", "ca")]);
        let ctx = Ctx::fake(r.clone(), Family::Rhel, &[]);
        let s = State { upload: false, systemd: true, ..Default::default() };
        let p = upload_plan(&ctx, &s, "http://collector:19532", "", "", "").unwrap();
        let runs: Vec<String> = p.steps.iter().filter_map(|s| match s { Step::Run { argv, .. } => Some(argv.join(" ")), _ => None }).collect();
        assert_eq!(runs, ["dnf -y install systemd-journal-remote", "systemctl enable --now systemd-journal-upload.service"]);
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { path, content, .. } if path == UPLOAD_DROPIN && content.contains("[Upload]\nURL=http://collector:19532\n"))));
        assert!(upload_plan(&ctx, &s, "https://collector:19532", "/etc/ssl/k.pem", "/nope", "/etc/ssl/ca.pem").unwrap_err().contains("Client certificate"));
        let p = upload_plan(&ctx, &s, "https://collector:19532", "/etc/ssl/k.pem", "/etc/ssl/c.pem", "/etc/ssl/ca.pem").unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::Write { content, .. } if content.contains("ServerKeyFile=/etc/ssl/k.pem\nServerCertificateFile=/etc/ssl/c.pem\nTrustedCertificateFile=/etc/ssl/ca.pem\n"))));
        let other = State { upload_url: Some(("http://x:19532".into(), "/etc/systemd/journal-upload.conf".into())), ..s.clone() };
        assert!(upload_plan(&ctx, &other, "http://collector:19532", "", "", "").unwrap_err().contains("change it there"));
        assert!(upload_off_plan(&other).unwrap_err().contains("not the panel"));
        let ours = State { upload_url: Some(("http://collector:19532".into(), UPLOAD_DROPIN.into())), upload_active: true, upload_enabled: true, ..s.clone() };
        let off = upload_off_plan(&ours).unwrap();
        // stopped before its URL goes, so that a rollback starts it with the URL back: without one it fails
        assert!(matches!(&off.steps[..], [Step::Run { argv, .. }, Step::Remove { .. }] if argv.join(" ") == "systemctl disable --now systemd-journal-upload.service"), "{:?}", off.steps);
        assert!(matches!(&off.steps[0], Step::Run { undo: Some(u), .. } if u.join(" ") == "systemctl enable --now systemd-journal-upload.service"));
        assert!(upload_plan(&ctx, &s, "ftp://x", "", "", "").is_err());
        let _ = std::fs::remove_dir_all(&r.0);
    }
}
