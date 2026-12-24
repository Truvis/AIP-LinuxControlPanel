// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The network monitor's data for Prometheus, in its text exposition format (text/plain;
//! version=0.0.4: `# HELP` and `# TYPE` once per metric before its samples, label values with
//! `\`, `"` and line feeds escaped, no timestamps), named the way Prometheus asks: one prefix
//! (ctrlpanel_net_), base units (bytes, seconds), `_total` on counters.
//!
//! Two ways out, neither a resident daemon:
//! - an endpoint: a systemd socket (ctrlpanel-metrics.socket, `Accept=yes`) that starts
//!   ctrlpanel-metrics@.service for each scrape with the connection as its standard input and
//!   output; the service runs `ctrlpanel net metrics --http` as a dynamic user with no
//!   capabilities (DynamicUser= implies ProtectSystem=strict), reads what any user may read and
//!   answers. The socket listens on 127.0.0.1 unless told otherwise, and IPAddressAllow= /
//!   IPAddressDeny= on it refuse every other address (systemd 235 and later).
//! - a textfile: each sample also writes DIR/ctrlpanel_net.prom (a new file renamed over the old,
//!   as node_exporter's textfile collector asks), for a node_exporter already scraped.
//!
//! The port: Prometheus keeps a list of exporters' default ports and asks projects without a
//! published exporter not to take one; nothing in its 9100-9999 range is free. The endpoint
//! listens on 127.0.0.1:19100 unless another is given, outside that range, and the plan refuses a
//! port something already listens on.

use std::io::{Read, Write};
use std::path::Path;

use crate::engine::{owned, Plan, Step};
use crate::security::Ctx;
use crate::sys::netmon::{self as nm, LinkState};

/// The socket unit.
pub const SOCKET: &str = "/etc/systemd/system/ctrlpanel-metrics.socket";
/// The per-scrape service template.
pub const SERVICE: &str = "/etc/systemd/system/ctrlpanel-metrics@.service";
/// The socket unit's name.
pub const SOCKET_UNIT: &str = "ctrlpanel-metrics.socket";
/// Where the endpoint listens unless told otherwise.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:19100";

/// A label value as the text format wants it.
fn esc(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// The metrics being written: each family's HELP and TYPE once, then its samples.
#[derive(Default)]
struct Out {
    text: String,
}

impl Out {
    fn family(&mut self, name: &str, kind: &str, help: &str, samples: &[(Vec<(&str, String)>, f64)]) {
        self.text.push_str(&format!("# HELP {name} {}\n# TYPE {name} {kind}\n", help.replace('\\', "\\\\").replace('\n', "\\n")));
        for (labels, v) in samples {
            let l = if labels.is_empty() { String::new() } else { format!("{{{}}}", labels.iter().map(|(k, v)| format!("{k}=\"{}\"", esc(v))).collect::<Vec<_>>().join(",")) };
            // integers without a fraction, so counters read exactly
            let val = if v.fract() == 0.0 && v.abs() < 9.0e15 { format!("{}", *v as i64) } else { format!("{v}") };
            self.text.push_str(&format!("{name}{l} {val}\n"));
        }
    }
}

/// Every metric, from /sys (`sys`), the monitor's data (`data`) and its ignore patterns.
pub fn render(sys: &Path, data: &Path, ignore: &[String]) -> String {
    let mut o = Out::default();
    let ifs = nm::read_ifaces(sys, ignore);
    let per = |f: &dyn Fn(&nm::IfRead) -> f64| -> Vec<(Vec<(&str, String)>, f64)> { ifs.iter().map(|i| (vec![("interface", i.name.clone())], f(i))).collect() };
    o.family("ctrlpanel_build_info", "gauge", "The panel's version.", &[(vec![("version", env!("CARGO_PKG_VERSION").to_string())], 1.0)]);
    o.family("ctrlpanel_net_receive_bytes_total", "counter", "Bytes received (/sys/class/net/IFACE/statistics/rx_bytes).", &per(&|i| i.c.rx as f64));
    o.family("ctrlpanel_net_transmit_bytes_total", "counter", "Bytes sent (tx_bytes).", &per(&|i| i.c.tx as f64));
    o.family("ctrlpanel_net_receive_packets_total", "counter", "Packets received (rx_packets).", &per(&|i| i.c.rxp as f64));
    o.family("ctrlpanel_net_transmit_packets_total", "counter", "Packets sent (tx_packets).", &per(&|i| i.c.txp as f64));
    o.family("ctrlpanel_net_receive_errors_total", "counter", "Receive errors (rx_errors).", &per(&|i| i.c.rxe as f64));
    o.family("ctrlpanel_net_transmit_errors_total", "counter", "Send errors (tx_errors).", &per(&|i| i.c.txe as f64));
    o.family("ctrlpanel_net_receive_drop_total", "counter", "Received packets dropped (rx_dropped).", &per(&|i| i.c.rxd as f64));
    o.family("ctrlpanel_net_transmit_drop_total", "counter", "Packets dropped on the way out (tx_dropped).", &per(&|i| i.c.txd as f64));
    o.family("ctrlpanel_net_carrier_changes_total", "counter", "Times the link went down or up (carrier_changes).", &per(&|i| i.c.flaps as f64));
    o.family("ctrlpanel_net_up", "gauge", "1 when the interface is up with a carrier, 0 when it is set down or has none.", &per(&|i| if i.state == LinkState::Up { 1.0 } else { 0.0 }));
    let speeds: Vec<(Vec<(&str, String)>, f64)> = ifs.iter().filter_map(|i| i.speed.map(|s| (vec![("interface", i.name.clone())], s as f64 * 125_000.0))).collect();
    o.family("ctrlpanel_net_speed_bytes", "gauge", "The link's speed in bytes a second, where the driver reports one.", &speeds);
    let st = nm::load_state(data);
    if st.t > 0 {
        o.family("ctrlpanel_net_monitor_last_sample_timestamp_seconds", "gauge", "When the monitor last took a sample.", &[(vec![], st.t as f64)]);
    }
    let active: Vec<(Vec<(&str, String)>, f64)> = st.alerts.values().filter(|a| !a.rule.starts_with("egress ")).map(|a| (vec![("rule", a.rule.clone()), ("interface", a.iface.clone())], if a.firing { 1.0 } else { 0.0 })).collect();
    o.family("ctrlpanel_net_alert_active", "gauge", "1 while the alert rule holds (for each interface it checks), 0 when it doesn't.", &active);
    o.family("ctrlpanel_net_alerts_started_total", "counter", "Alerts started (egress ones included) since monitoring began.", &[(vec![], st.started_total as f64)]);
    o.family("ctrlpanel_net_alerts_ended_total", "counter", "Alerts ended since monitoring began.", &[(vec![], st.ended_total as f64)]);
    let eg = &st.egress;
    if eg.started > 0 {
        o.family("ctrlpanel_net_egress_programs", "gauge", "Programs in the egress profile.", &[(vec![], eg.programs.len() as f64)]);
        let mut dests = Vec::new();
        let mut conns = Vec::new();
        for (p, (unit, d, n)) in &eg.programs {
            dests.push((vec![("program", p.clone()), ("unit", unit.clone())], f64::from(*d)));
            conns.push((vec![("program", p.clone()), ("unit", unit.clone())], f64::from(*n)));
        }
        o.family("ctrlpanel_net_egress_destinations", "gauge", "Addresses and ports a program has connected out to, in the days kept.", &dests);
        o.family("ctrlpanel_net_egress_connections", "gauge", "A program's connections out in the last sample.", &conns);
        o.family("ctrlpanel_net_egress_unattributed_connections", "gauge", "Connections out in the last sample with no process to name.", &[(vec![], f64::from(eg.unnamed))]);
    }
    o.text
}

/// The metrics of this system.
pub fn render_system() -> String {
    let ignore = match nm::trusted_rules(Path::new(nm::RULES)) {
        Ok(Some(t)) => nm::parse_config(&t).settings.ignore,
        _ => nm::Settings::default().ignore,
    };
    render(Path::new("/sys/class/net"), Path::new(nm::DATA_DIR), &ignore)
}

/// Answer one HTTP request on `input`/`output` (the scrape's connection, from systemd): GET or
/// HEAD of /metrics gets the metrics, / a pointer to them, anything else 404 or 405. The request
/// is read for 5 seconds at most, 8 KiB at most.
pub fn http(input: &mut dyn Read, output: &mut dyn Write, body: &dyn Fn() -> String) -> std::io::Result<()> {
    let mut req = Vec::new();
    let mut buf = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") && !req.windows(2).any(|w| w == b"\n\n") && req.len() < 8192 {
        match input.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let line = String::from_utf8_lossy(&req).lines().next().unwrap_or("").to_string();
    let mut w = line.split_whitespace();
    let (method, path) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
    let path = path.split('?').next().unwrap_or("");
    let (status, ctype, text) = match (method, path) {
        ("GET" | "HEAD", "/metrics") => ("200 OK", "text/plain; version=0.0.4; charset=utf-8", body()),
        ("GET" | "HEAD", "/") => ("200 OK", "text/plain; charset=utf-8", "ctrlpanel network metrics: /metrics\n".to_string()),
        ("GET" | "HEAD", _) => ("404 Not Found", "text/plain; charset=utf-8", "not found: /metrics\n".to_string()),
        _ => ("405 Method Not Allowed", "text/plain; charset=utf-8", "GET /metrics\n".to_string()),
    };
    let head = format!("HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", text.len());
    output.write_all(head.as_bytes())?;
    if method != "HEAD" {
        output.write_all(text.as_bytes())?;
    }
    output.flush()
}

/// Serve the scrape on standard input and output (ctrlpanel-metrics@.service).
pub fn serve_stdio() -> std::io::Result<()> {
    // a peer that sends nothing doesn't hold the service: 5 seconds for the request
    let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
    // SAFETY: fd 0 is the connection systemd passed; the option's value is a valid timeval.
    unsafe {
        libc::setsockopt(0, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as libc::socklen_t);
    }
    // a scraper that hangs up before the end isn't this scrape's failure: no SIGPIPE, and a
    // closed or reset connection ends it quietly (a failed instance would stay in systemctl --failed)
    // SAFETY: setting a signal disposition; this process runs no other thread.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let mut i = std::io::stdin().lock();
    let mut o = std::io::stdout().lock();
    match http(&mut i, &mut o, &render_system) {
        Err(e) if matches!(e.kind(), std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(()),
        r => r,
    }
}

/// "127.0.0.1:19100", "[::1]:19100", "0.0.0.0:19100": an address and port to listen on.
pub fn valid_listen(s: &str) -> bool {
    let Some((h, p)) = s.rsplit_once(':') else { return false };
    let port_ok = p.parse::<u16>().is_ok_and(|p| p > 0);
    let host_ok = match h.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => h.parse::<std::net::Ipv4Addr>().is_ok(),
    };
    port_ok && host_ok
}

/// An address or network IPAddressAllow= takes: 192.0.2.0/24, 2001:db8::/32, an address.
pub fn valid_cidr(s: &str) -> bool {
    let (a, len) = match s.split_once('/') {
        Some((a, l)) => (a, l.parse::<u8>().ok()),
        None => (s, Some(0)),
    };
    match (a.parse::<std::net::IpAddr>(), len) {
        (Ok(std::net::IpAddr::V4(_)), Some(l)) => l <= 32,
        (Ok(std::net::IpAddr::V6(_)), Some(l)) => l <= 128,
        _ => false,
    }
}

/// The socket unit: one service per connection, 16 at once and 4 from one address at most,
/// every address refused but loopback and `allow`.
pub fn socket_text(listen: &str, allow: &[String]) -> String {
    let mut allowed = vec!["localhost".to_string()];
    allowed.extend(allow.iter().cloned());
    format!(
        "# written by ctrlpanel: the network monitor's metrics for Prometheus (GET /metrics)
[Unit]
Description=ctrlpanel network metrics for Prometheus
Documentation=man:ctrlpanel(1)

[Socket]
ListenStream={listen}
Accept=yes
MaxConnections=16
MaxConnectionsPerSource=4
IPAddressDeny=any
IPAddressAllow={}

[Install]
WantedBy=sockets.target
",
        allowed.join(" ")
    )
}

/// The service each scrape starts: `net metrics --http` on the connection, as a dynamic user
/// with nothing it doesn't need.
pub fn service_text(exe: &str) -> String {
    format!(
        "# written by ctrlpanel: one scrape of the network monitor's metrics
[Unit]
Description=ctrlpanel network metrics, one scrape
Documentation=man:ctrlpanel(1)
ConditionFileIsExecutable={exe}

[Service]
ExecStart={exe} net metrics --http
StandardInput=socket
StandardOutput=socket
StandardError=journal
DynamicUser=yes
RuntimeMaxSec=15
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
IPAddressDeny=any
SystemCallArchitectures=native
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap
CapabilityBoundingSet=
"
    )
}

/// Whether the endpoint is set up, where it listens, whether it runs.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Endpoint {
    pub installed: bool,
    pub listen: String,
    pub allow: Vec<String>,
    pub enabled: bool,
    pub active: bool,
}

/// Read the endpoint's state.
pub fn endpoint(ctx: &Ctx) -> Endpoint {
    let Some(text) = ctx.file(SOCKET) else { return Endpoint::default() };
    let val = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default();
    let systemd = ctx.exists("/run/systemd/system");
    Endpoint {
        installed: true,
        listen: val("ListenStream="),
        allow: val("IPAddressAllow=").split_whitespace().filter(|a| *a != "localhost").map(String::from).collect(),
        enabled: systemd && ctx.cmd(&["systemctl", "is-enabled", SOCKET_UNIT]).out.trim() == "enabled",
        active: systemd && ctx.cmd(&["systemctl", "is-active", SOCKET_UNIT]).out.trim() == "active",
    }
}

/// The local ports something listens on (TCP), from `ss -tlnH`.
fn listening(ctx: &Ctx) -> Vec<u16> {
    ctx.cmd(&["ss", "-tlnH"]).out.lines().filter_map(|l| l.split_whitespace().nth(3).and_then(|a| a.rsplit_once(':')).and_then(|(_, p)| p.parse().ok())).collect()
}

/// Set up the endpoint (or move it): the socket and the scrape service, enabled and started.
pub fn endpoint_plan(ctx: &Ctx, listen: &str, allow: &[String]) -> Result<Plan, String> {
    if !ctx.exists("/run/systemd/system") {
        return Err("the endpoint is a systemd socket: systemd isn't running here (use the textfile for node_exporter, or `ctrlpanel net metrics` from your own server)".into());
    }
    if !valid_listen(listen) {
        return Err("listen: an address and port, like 127.0.0.1:19100 or [::1]:19100".into());
    }
    if let Some(bad) = allow.iter().find(|a| !valid_cidr(a)) {
        return Err(format!("allow {}: an address or network (192.0.2.10, 192.0.2.0/24, 2001:db8::/32)", crate::util::sanitize(bad)));
    }
    // Beyond loopback, only systemd's address filter keeps others out, and it needs eBPF on the
    // unified cgroup hierarchy: without it systemd skips the filter and says so only at debug
    // level (systemd.resource-control(5): "These settings will have no effect in that case").
    let local = listen.starts_with("127.") || listen.starts_with("[::1]");
    if !local && !ctx.exists("/sys/fs/cgroup/cgroup.controllers") && !ctx.exists("/sys/fs/cgroup/unified/cgroup.controllers") {
        return Err(format!(
            "listening on {listen} relies on systemd's address filter (IPAddressAllow=), which needs the unified cgroup hierarchy (cgroup v2): this system has none, and systemd would skip the filter without a word. Listen on 127.0.0.1 behind a proxy, or boot with systemd.unified_cgroup_hierarchy=1"
        ));
    }
    let exe = nm::trusted_exe()?;
    let cur = endpoint(ctx);
    let port: u16 = listen.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(0);
    let ours = cur.installed && cur.listen.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()) == Some(port) && cur.active;
    if !ours && listening(ctx).contains(&port) {
        return Err(format!("something already listens on port {port}: give another (listen ADDR:PORT)"));
    }
    let (sock, svc) = (socket_text(listen, allow), service_text(&exe));
    if cur.installed && ctx.file(SOCKET).as_deref() == Some(sock.as_str()) && ctx.file(SERVICE).as_deref() == Some(svc.as_str()) && cur.active {
        return Err(format!("the endpoint is on already, at http://{listen}/metrics"));
    }
    let mut plan = Plan::new(format!("Serve the network metrics for Prometheus at http://{listen}/metrics"), "netmon");
    plan.steps = endpoint_steps(&cur, sock, svc);
    plan.after.push(owned(&["systemctl", "daemon-reload"]));
    plan.notes.push(format!("each scrape starts `{exe} net metrics --http` as a dynamic user with no capabilities; no program stays running"));
    plan.notes.push(if local && allow.is_empty() {
        "only this machine can scrape it (loopback); a Prometheus elsewhere needs listen on an outside address and allow its address".to_string()
    } else {
        format!("addresses refused unless allowed: loopback{} (interface names, traffic, alert rules and program names are in the metrics)", allow.iter().map(|a| format!(", {a}")).collect::<String>())
    });
    if !local {
        plan.notes.push(format!("systemd drops other addresses with eBPF, which a kernel without cgroup BPF lacks silently: a firewall rule letting only your Prometheus reach port {port} is the second lock"));
    }
    plan.notes.push(format!("scrape config: - job_name: ctrlpanel  static_configs: [{{ targets: ['{listen}'] }}]"));
    Ok(plan)
}

/// The steps that write the socket and its service and have the socket listen as they say. A rollback
/// runs last to first, so the restart that brings the old address back is the undo of a step before the
/// writes: it comes once the files are back, and once systemd has read them.
fn endpoint_steps(cur: &Endpoint, sock: String, svc: String) -> Vec<Step> {
    let mut v = Vec::new();
    if cur.active {
        v.push(Step::run_undo(&["true"], &["sh", "-c", &format!("systemctl daemon-reload && systemctl restart {SOCKET_UNIT}")]));
    }
    v.push(Step::Write { path: SOCKET.into(), content: sock, mode: 0o644 });
    v.push(Step::Write { path: SERVICE.into(), content: svc, mode: 0o644 });
    v.push(Step::run_undo(&["systemctl", "daemon-reload"], &["true"]));
    v.push(if cur.active {
        Step::run_undo(&["systemctl", "restart", SOCKET_UNIT], &["true"])
    } else {
        crate::sys::systemd::start_step(SOCKET_UNIT, crate::sys::systemd::Now { enabled: cur.enabled, active: false })
    });
    v
}

/// Take the endpoint away.
pub fn endpoint_off_plan(ctx: &Ctx) -> Result<Plan, String> {
    let cur = endpoint(ctx);
    if !cur.installed {
        return Err("the metrics endpoint is off".into());
    }
    let mut plan = Plan::new("Stop serving the network metrics for Prometheus", "netmon");
    if cur.enabled || cur.active {
        plan.steps.push(crate::sys::systemd::stop_step(SOCKET_UNIT, crate::sys::systemd::Now { enabled: cur.enabled, active: cur.active }));
    }
    plan.steps.push(Step::Remove { path: SOCKET.into() });
    plan.steps.push(Step::Remove { path: SERVICE.into() });
    plan.after.push(owned(&["systemctl", "daemon-reload"]));
    Ok(plan)
}

/// node_exporter's textfile directory, read from its running command line
/// (`--collector.textfile.directory`).
pub fn node_exporter_dir(proc: &Path) -> Option<String> {
    for e in std::fs::read_dir(proc).ok()?.flatten() {
        if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok((raw, _)) = crate::sys::proc::strings(e.path().join("cmdline"), crate::sys::proc::ARGS_MAX) else { continue };
        let args: Vec<String> = raw.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        if !args.first().is_some_and(|a| a.contains("node_exporter") || a.contains("node-exporter")) {
            continue;
        }
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if let Some(d) = a.strip_prefix("--collector.textfile.directory=") {
                return Some(d.to_string());
            }
            if a == "--collector.textfile.directory" {
                return it.next().cloned();
            }
        }
    }
    None
}

/// Write the metrics to DIR/ctrlpanel_net.prom at each sample (the `textfile` line), or stop
/// (`dir` None); the sampler's service may then write there.
pub fn textfile_plan(ctx: &Ctx, st: &nm::Status, dir: Option<&str>) -> Result<Plan, String> {
    if let Some(d) = dir
        && !nm::valid_dir(d)
    {
        return Err("textfile DIR: an absolute directory of plain characters (node_exporter's --collector.textfile.directory)".into());
    }
    if dir.map(String::from) == st.config.settings.textfile {
        return Err(match dir {
            Some(d) => format!("the metrics go to {d} already"),
            None => "no textfile is written".into(),
        });
    }
    if let Some(d) = dir
        && !ctx.exists(d)
    {
        return Err(format!("{d} doesn't exist: node_exporter's textfile directory is made by its package, or by you"));
    }
    let text = ctx.file(nm::RULES).unwrap_or_else(|| nm::DEFAULT_RULES.into());
    let mut lines: Vec<String> = text.lines().filter(|l| l.split_whitespace().next() != Some("textfile")).map(String::from).collect();
    if let Some(d) = dir {
        lines.push(format!("textfile {d}"));
    }
    let mut plan = Plan::new(
        match dir {
            Some(d) => format!("Write the network metrics to {d}/ctrlpanel_net.prom at each sample (node_exporter)"),
            None => "Stop writing the network metrics for node_exporter".into(),
        },
        "netmon",
    );
    if !ctx.exists("/etc/ctrlpanel") {
        plan.steps.push(Step::Mkdir { path: "/etc/ctrlpanel".into(), mode: 0o755 });
    }
    plan.steps.push(Step::Write { path: nm::RULES.into(), content: lines.join("\n") + "\n", mode: 0o644 });
    // the sampler's sandbox: that directory writable, or no more
    if st.via == "timer" {
        plan.steps.push(Step::Write { path: nm::SERVICE.into(), content: nm::service_text(&nm::trusted_exe()?, dir), mode: 0o644 });
        plan.after.push(owned(&["systemctl", "daemon-reload"]));
    }
    if dir.is_none()
        && let Some(old) = &st.config.settings.textfile
    {
        plan.steps.push(Step::Remove { path: format!("{old}/ctrlpanel_net.prom") });
    }
    if st.via.is_empty() {
        plan.notes.push("monitoring is off: the file is written once it is on".into());
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposition_text_is_well_formed() {
        let root = std::env::temp_dir().join(format!("ctrlpanel-metrics-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let sys = root.join("sys");
        let d = sys.join("eth0").join("statistics");
        std::fs::create_dir_all(&d).unwrap();
        for (k, v) in [("rx_bytes", "1234567890123"), ("tx_bytes", "5"), ("rx_packets", "7"), ("tx_packets", "8"), ("rx_errors", "0"), ("tx_errors", "0"), ("rx_dropped", "1"), ("tx_dropped", "0")] {
            std::fs::write(d.join(k), v).unwrap();
        }
        std::fs::write(sys.join("eth0/flags"), "0x1003").unwrap();
        std::fs::write(sys.join("eth0/carrier"), "1").unwrap();
        std::fs::write(sys.join("eth0/speed"), "1000").unwrap();
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let mut st = nm::State { t: 1_798_000_000, started_total: 3, ..Default::default() };
        st.alerts.insert("x".into(), nm::Alert { rule: "rate * any above \"90%\" for 5".into(), iface: "eth0".into(), firing: true, ..Default::default() });
        st.egress.started = 1;
        st.egress.programs.insert("/usr/bin/python3 /opt/a\\b.py".into(), ("a.service".into(), 3, 1));
        std::fs::write(data.join("state.json"), serde_json::to_string(&st).unwrap()).unwrap();
        let t = render(&sys, &data, &[]);
        assert!(t.contains("ctrlpanel_net_receive_bytes_total{interface=\"eth0\"} 1234567890123\n"), "{t}");
        assert!(t.contains("ctrlpanel_net_up{interface=\"eth0\"} 1\n"));
        assert!(t.contains("ctrlpanel_net_speed_bytes{interface=\"eth0\"} 125000000\n"));
        assert!(t.contains("ctrlpanel_net_alert_active{rule=\"rate * any above \\\"90%\\\" for 5\",interface=\"eth0\"} 1\n"), "{t}");
        assert!(t.contains("ctrlpanel_net_egress_destinations{program=\"/usr/bin/python3 /opt/a\\\\b.py\",unit=\"a.service\"} 3\n"), "{t}");
        assert!(t.contains("ctrlpanel_net_monitor_last_sample_timestamp_seconds 1798000000\n"));
        // each family's HELP and TYPE once, before its samples; every sample line names a family
        let mut seen = std::collections::BTreeSet::new();
        let mut cur = String::new();
        for l in t.lines() {
            if let Some(r) = l.strip_prefix("# TYPE ") {
                cur = r.split(' ').next().unwrap().to_string();
                assert!(seen.insert(cur.clone()), "{cur} twice");
            } else if !l.starts_with('#') {
                assert!(l.starts_with(&cur), "{l} outside {cur}");
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn http_answers() {
        let body = || "m 1\n".to_string();
        let ask = |req: &str| {
            let mut out = Vec::new();
            http(&mut req.as_bytes(), &mut out, &body).unwrap();
            String::from_utf8(out).unwrap()
        };
        let r = ask("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(r.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: 4\r\n") && r.ends_with("\r\n\r\nm 1\n"), "{r}");
        assert!(ask("HEAD /metrics HTTP/1.0\r\n\r\n").ends_with("\r\n\r\n"));
        assert!(ask("GET /metrics?x=1 HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 200"));
        assert!(ask("GET /etc/passwd HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        assert!(ask("POST /metrics HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 405"));
        assert!(ask("").starts_with("HTTP/1.1 405"));
        assert!(ask(&"A".repeat(20_000)).starts_with("HTTP/1.1 405"));
    }

    #[test]
    fn listen_allow_and_units() {
        assert!(valid_listen("127.0.0.1:19100") && valid_listen("[::1]:19100") && valid_listen("0.0.0.0:9"));
        assert!(!valid_listen("localhost:19100") && !valid_listen("127.0.0.1:0") && !valid_listen("127.0.0.1") && !valid_listen("1.2.3.4:x") && !valid_listen("[::1:19100"));
        assert!(valid_cidr("192.0.2.0/24") && valid_cidr("2001:db8::/32") && valid_cidr("192.0.2.9"));
        assert!(!valid_cidr("192.0.2.0/33") && !valid_cidr("any") && !valid_cidr("1.2.3.4/x") && !valid_cidr("1.2.3.4 5.6.7.8"));
        let s = socket_text("0.0.0.0:19100", &["192.0.2.0/24".into()]);
        assert!(s.contains("\nListenStream=0.0.0.0:19100\nAccept=yes\n") && s.contains("\nIPAddressDeny=any\nIPAddressAllow=localhost 192.0.2.0/24\n"));
        let v = service_text("/usr/bin/ctrlpanel");
        assert!(v.contains("\nExecStart=/usr/bin/ctrlpanel net metrics --http\n") && v.contains("\nDynamicUser=yes\n") && v.contains("\nCapabilityBoundingSet=\n"));
    }

    /// Rolled back, a changed address: the socket was restarted before its file was back, and went on
    /// listening on the new one (0.0.0.0) while the panel showed the old (127.0.0.1).
    #[test]
    fn a_rollback_restarts_the_socket_once_its_file_is_back() {
        let on = Endpoint { installed: true, enabled: true, active: true, ..Default::default() };
        let steps = endpoint_steps(&on, "[Socket]\n".into(), "[Service]\n".into());
        // an undo runs last to first
        let undone: Vec<String> = steps.iter().rev().filter_map(|s| match s {
            Step::Write { path, .. } => Some(path.clone()),
            Step::Run { undo: Some(u), .. } if u.join(" ") != "true" => Some(u.join(" ")),
            _ => None,
        }).collect();
        assert_eq!(undone[..2], [SERVICE.to_string(), SOCKET.to_string()], "{undone:?}");
        assert!(undone.len() == 3 && undone[2].find("daemon-reload") < undone[2].find(&format!("restart {SOCKET_UNIT}")) && undone[2].contains("daemon-reload"), "{undone:?}");
        // and the change itself: written, read by systemd, restarted
        let done: Vec<String> = steps.iter().map(Step::describe).filter(|d| d != "true").collect();
        assert_eq!(done, [format!("write {SOCKET}"), format!("write {SERVICE}"), "systemctl daemon-reload".into(), format!("systemctl restart {SOCKET_UNIT}")]);
        // the first time there is nothing to restart: started, and stopped again
        let first = endpoint_steps(&Endpoint::default(), "[Socket]\n".into(), "[Service]\n".into());
        assert!(matches!(first.last(), Some(Step::Run { argv, .. }) if argv.join(" ") == format!("systemctl enable --now {SOCKET_UNIT}")));
    }
}
