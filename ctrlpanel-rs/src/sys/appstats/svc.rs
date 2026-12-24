// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! File, print and message servers: Samba, CUPS, RabbitMQ. All read as root with no password.
//!
//! | Source | Format | Reference |
//! |---|---|---|
//! | `smbstatus -j` (Samba 4.17+, built with Jansson) | {"sessions": {id: {username, groupname, remote_machine, hostname "ipv4:IP:port", session_dialect, encryption{cipher,degree}, signing{...}, server_id{pid}}}, "tcons": {id: {service, machine, connected_at, encryption, session_id}}, "open_files": {...}} | smbstatus(1) |
//! | `smbstatus -b` / `-S` (older Samba, or one built without JSON) | tables: PID Username Group Machine (hostname) Protocol Encryption Signing; Service pid Machine Connected-at Encryption Signing | smbstatus(1) |
//! | `smbcontrol smbd kill-client-ip IP`, `smbcontrol all close-share NAME` | disconnect a client's sessions; every connection to a share (`*` means all shares: refused) | smbcontrol(1) |
//! | `lpstat -o`, `-p`, `-a` (LANG=C) | "PRINTER-ID user size date"; "printer NAME is idle./now printing ID./disabled since ..." then an indented reason; "NAME accepting requests since" / "not accepting" | lpstat(1) |
//! | `cancel ID`, `lp -i ID -H hold\|resume`, `cupsdisable`/`cupsenable NAME` | | cancel(1), lp(1), cupsenable(8) |
//! | `rabbitmqctl list_queues -p VHOST --formatter json name messages messages_ready messages_unacknowledged consumers memory state` | a JSON array of objects | rabbitmqctl(8) |
//! | `rabbitmq-diagnostics -q alarms --formatter json`, `rabbitmqctl list_connections` | {"alarms": []}, or {"local": [...], "global": [...]} with one on; name, user, peer_host, state, channels | rabbitmq-diagnostics(8) |
//!
//! rabbitmqctl starts an Erlang VM each time (half a second, most of a core), so its answers
//! are kept for 10 seconds (alarms and connections 30).

use serde_json::Value;

use super::{Check, Level, Sample, Session, row};
use crate::engine::{Plan, Step};

// ------------------------------------------------------------------------------- Samba

/// One SMB session.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SmbSession {
    pub pid: String,
    pub user: String,
    pub group: String,
    /// The client's address (what kill-client-ip takes).
    pub ip: String,
    pub dialect: String,
    pub encryption: String,
    pub signing: String,
}

/// One connection to a share.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SmbTcon {
    pub share: String,
    pub pid: String,
    pub machine: String,
    pub since: String,
    pub encryption: String,
}

/// "ipv4:127.0.0.1:50032" or "ipv6:::1:445" -> the address.
fn ip_of(remote: &str, hostname: &str) -> String {
    if remote.parse::<std::net::IpAddr>().is_ok() {
        return remote.to_string();
    }
    hostname.strip_prefix("ipv4:").or_else(|| hostname.strip_prefix("ipv6:")).and_then(|r| r.rsplit_once(':')).map(|(a, _)| a.trim_matches(['[', ']']).to_string()).unwrap_or_else(|| remote.to_string())
}

/// `smbstatus -j`: sessions, share connections and how many files are open.
pub fn parse_smbstatus_json(t: &str) -> Option<(Vec<SmbSession>, Vec<SmbTcon>, usize)> {
    let v: Value = serde_json::from_str(t).ok()?;
    let s = |o: &Value, k: &str| o.get(k).map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).unwrap_or_default();
    let deg = |o: &Value, k: &str| {
        let e = o.get(k);
        let c = e.map(|e| s(e, "cipher")).unwrap_or_default();
        let d = e.map(|e| s(e, "degree")).unwrap_or_default();
        if d.is_empty() || d == "none" { "-".to_string() } else if c.is_empty() || c == "-" { d } else { format!("{d} ({c})") }
    };
    let mut sessions: Vec<SmbSession> = v.get("sessions")?.as_object()?.values().map(|o| SmbSession { pid: o.get("server_id").map(|i| s(i, "pid")).unwrap_or_default(), user: s(o, "username"), group: s(o, "groupname"), ip: ip_of(&s(o, "remote_machine"), &s(o, "hostname")), dialect: s(o, "session_dialect"), encryption: deg(o, "encryption"), signing: deg(o, "signing") }).collect();
    sessions.sort_by(|a, b| (&a.user, &a.ip).cmp(&(&b.user, &b.ip)));
    let mut tcons: Vec<SmbTcon> = v.get("tcons").and_then(|t| t.as_object()).map(|m| m.values().map(|o| SmbTcon { share: s(o, "service"), pid: o.get("server_id").map(|i| s(i, "pid")).unwrap_or_default(), machine: s(o, "machine"), since: s(o, "connected_at").split('.').next().unwrap_or("").replace('T', " "), encryption: deg(o, "encryption") }).collect()).unwrap_or_default();
    tcons.sort_by(|a, b| (&a.share, &a.machine).cmp(&(&b.share, &b.machine)));
    let files = v.get("open_files").and_then(|f| f.as_object()).map_or(0, |m| m.len());
    Some((sessions, tcons, files))
}

/// `smbstatus -b` and `-S` (Samba before 4.17, or built without JSON, which prints "JSON
/// support not available" and exits 0): the rows under each table's dashed line.
pub fn parse_smbstatus_text(b: &str, sh: &str) -> (Vec<SmbSession>, Vec<SmbTcon>) {
    let body = |t: &str| t.lines().skip_while(|l| !l.starts_with("---")).skip(1).filter(|l| !l.trim().is_empty()).map(str::to_string).collect::<Vec<_>>();
    let sessions = body(b)
        .iter()
        .filter_map(|l| {
            // PID Username Group Machine (hostname) Protocol Encryption Signing
            let (head, rest) = l.split_once(" (")?;
            let (host, tail) = rest.split_once(')')?;
            let h: Vec<&str> = head.split_whitespace().collect();
            let t: Vec<&str> = tail.split_whitespace().collect();
            (h.len() >= 4).then(|| SmbSession { pid: h[0].into(), user: h[1].into(), group: h[2].into(), ip: ip_of(h[3], host), dialect: t.first().unwrap_or(&"").to_string(), encryption: t.get(1).unwrap_or(&"-").to_string(), signing: t.get(2).unwrap_or(&"-").to_string() })
        })
        .collect();
    let tcons = body(sh)
        .iter()
        .filter_map(|l| {
            // Service pid Machine Connected-at (several words) Encryption Signing
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 5).then(|| SmbTcon { share: f[0].into(), pid: f[1].into(), machine: f[2].into(), since: f[3..f.len() - 2].join(" "), encryption: f[f.len() - 2].into() })
        })
        .collect();
    (sessions, tcons)
}

pub fn samba(x: &mut Sample) {
    let j = crate::util::run(&["smbstatus", "-j"]);
    let (sessions, tcons, files) = match parse_smbstatus_json(&j.out) {
        Some(v) => {
            x.sources.push("smbstatus -j".into());
            v
        }
        None => {
            let b = crate::util::run(&["smbstatus", "-b"]);
            if b.code != 0 {
                return x.errors.push(format!("smbstatus: {}", b.err.lines().next().unwrap_or("failed")));
            }
            let (s, t) = parse_smbstatus_text(&b.out, &crate::util::run(&["smbstatus", "-S"]).out);
            x.sources.push("smbstatus -b, -S".into());
            (s, t, crate::util::run(&["smbstatus", "-L"]).out.lines().skip_while(|l| !l.starts_with("---")).skip(1).filter(|l| !l.trim().is_empty()).count())
        }
    };
    let users: std::collections::BTreeSet<&str> = sessions.iter().map(|s| s.user.as_str()).collect();
    x.signal("sessions", "Sessions", sessions.len() as f64, format!("{} users, {} sessions", users.len(), sessions.len()));
    x.signal("shares", "Share connections", tcons.len() as f64, format!("{} connections to {} shares", tcons.len(), tcons.iter().map(|t| &t.share).collect::<std::collections::BTreeSet<_>>().len()));
    x.signal("files", "Open files", files as f64, format!("{files} files open"));
    let smb1 = sessions.iter().filter(|s| matches!(s.dialect.as_str(), "NT1" | "LANMAN1" | "LANMAN2" | "CORE" | "COREPLUS") || s.dialect.starts_with("SMB1")).count() as f64;
    x.checks.push(Check::new("smb1", smb1, format!("{smb1:.0} sessions use SMB1 (NT1)"), "any: Microsoft deprecated SMB1 and no longer installs it; Samba 4.11 turned it off by default (server min protocol = SMB2_02)", "SMB1 has no protection against tampering in transit and was the way in for WannaCry. Move the client to SMB2 or later, then remove `server min protocol = NT1` from smb.conf.").warn(1.0, 1.0));
    let rows = sessions
        .iter()
        .map(|s| {
            let mut r = row(s.ip.clone(), vec![s.user.clone(), s.group.clone(), s.ip.clone(), s.dialect.clone(), s.encryption.clone(), s.signing.clone(), s.pid.clone()]);
            r.level = if s.dialect == "NT1" { Level::Warn } else { Level::Ok };
            r
        })
        .collect();
    x.list("sessions", "Sessions", &["USER", "GROUP", "FROM", "DIALECT", "ENCRYPTION", "SIGNING", "PID"], rows);
    x.list("shares", "Share connections", &["SHARE", "FROM", "SINCE", "ENCRYPTION", "PID"], tcons.iter().map(|t| row(t.share.clone(), vec![t.share.clone(), t.machine.clone(), t.since.clone(), t.encryption.clone(), t.pid.clone()])).collect());
}

pub fn samba_action(act: &str, key: &str) -> Result<Plan, String> {
    match act {
        "kick" => {
            let ip: std::net::IpAddr = key.parse().map_err(|_| format!("{} isn't a client address", crate::util::sanitize(key)))?;
            let ip = ip.to_string();
            let mut p = Plan::new(format!("Disconnect SMB client {ip}"), "app:samba").step(Step::run(&["smbcontrol", "smbd", "kill-client-ip", &ip]));
            p.notes.push("every session from that address ends; files it had open are closed, and unsaved changes in them are lost. Clients usually reconnect on their own".into());
            Ok(p)
        }
        "close-share" => {
            if key.is_empty() || key.len() > 80 || key.contains(['*', '?']) || key.chars().any(char::is_control) {
                return Err(format!("{} isn't a share name", crate::util::sanitize(key)));
            }
            let mut p = Plan::new(format!("Close every connection to share {key}"), "app:samba").step(Step::run(&["smbcontrol", "all", "close-share", key]));
            p.notes.push("every client using the share is cut off from it, whoever they are; it stays shared, and clients can connect again".into());
            Ok(p)
        }
        _ => Err(format!("Samba clients can be disconnected (kick) or a share's connections closed, not {}", crate::util::sanitize(act))),
    }
}

// ------------------------------------------------------------------------------- CUPS

/// One print job (`lpstat -o`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Job {
    pub id: String,
    pub printer: String,
    pub user: String,
    pub size: String,
    /// Seconds since 1970 when it was queued; 0 when the date didn't parse.
    pub at: i64,
}

/// `lpstat -o`: "PRINTER-ID user size Sun Dec 13 02:40:46 2026" (local time, LANG=C).
pub fn parse_lpstat_o(t: &str) -> Vec<Job> {
    t.lines()
        .filter(|l| !l.starts_with(char::is_whitespace))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (printer, n) = f.first()?.rsplit_once('-')?;
            n.parse::<u64>().ok()?;
            Some(Job { id: f[0].to_string(), printer: printer.to_string(), user: f.get(1).unwrap_or(&"").to_string(), size: f.get(2).unwrap_or(&"").to_string(), at: crate::sys::users::parse_login_date(&f.get(3..).unwrap_or(&[]).join(" ")).unwrap_or(0) })
        })
        .collect()
}

/// One printer's state (`lpstat -p`, `-a`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Printer {
    pub name: String,
    /// idle, printing, disabled
    pub state: String,
    pub accepting: bool,
    /// The indented line under it: why it is stopped, or what the backend last said.
    pub message: String,
}

pub fn parse_lpstat_p(p: &str, a: &str) -> Vec<Printer> {
    let mut v: Vec<Printer> = Vec::new();
    for l in p.lines() {
        if let Some(rest) = l.strip_prefix("printer ") {
            let name = rest.split_whitespace().next().unwrap_or("").to_string();
            let state = if rest.contains("disabled") { "disabled" } else if rest.contains("now printing") { "printing" } else { "idle" };
            v.push(Printer { name, state: state.into(), accepting: true, message: String::new() });
        } else if let Some(pr) = v.last_mut()
            && l.starts_with(char::is_whitespace)
            && pr.message.is_empty()
        {
            pr.message = l.trim().to_string();
        }
    }
    for l in a.lines() {
        let mut w = l.split_whitespace();
        if let Some(n) = w.next()
            && let Some(pr) = v.iter_mut().find(|p| p.name == n)
        {
            pr.accepting = !l.contains("not accepting");
        }
    }
    v
}

pub fn cups(x: &mut Sample) {
    let env = [("LANG", "C"), ("LC_ALL", "C")];
    let run = |argv: &[&str]| crate::util::run_env_timeout(argv, &env, std::time::Duration::from_secs(10));
    let o = run(&["lpstat", "-o"]);
    let p = run(&["lpstat", "-p"]);
    if o.code != 0 && p.code != 0 {
        return x.errors.push(format!("lpstat: {}", p.err.lines().next().unwrap_or("failed (is cupsd running?)")));
    }
    let jobs = parse_lpstat_o(&o.out);
    let printers = parse_lpstat_p(&p.out, &run(&["lpstat", "-a"]).out);
    let now = x.at as i64;
    let oldest = jobs.iter().filter(|j| j.at > 0).map(|j| (now - j.at).max(0)).max().unwrap_or(0) as f64;
    x.gauge("jobs", jobs.len() as f64);
    x.signal("jobs", "Jobs waiting", jobs.len() as f64, if jobs.is_empty() { "none".into() } else { format!("{} jobs, the oldest {}", jobs.len(), super::age(oldest)) });
    let stopped = printers.iter().filter(|p| p.state == "disabled").count() as f64;
    let refusing = printers.iter().filter(|p| !p.accepting).count() as f64;
    x.signal("printers", "Printers", printers.len() as f64, format!("{} printers, {stopped:.0} stopped", printers.len()));
    x.checks.push(Check::new("stopped", stopped, format!("{stopped:.0} printers stopped"), "any, critical: Checkmk's cups_queues", "A stopped printer keeps its jobs but prints nothing (CUPS stops one after a backend error by default: ErrorPolicy stop-printer); its message says why. u starts it again.").crit(1.0, 1.0));
    x.checks.push(Check::new("refusing", refusing, format!("{refusing:.0} printers refuse new jobs"), "any: no common default (Checkmk reads only the enabled state)", "Someone ran cupsreject: jobs sent to it fail. cupsaccept NAME takes them again.").warn(1.0, 1.0));
    let per = printers.iter().map(|p| jobs.iter().filter(|j| j.printer == p.name).count()).max().unwrap_or(0) as f64;
    x.checks.push(Check::new("queued", per, format!("{per:.0} jobs waiting on the busiest printer"), "warn at 5 (clears at 4), critical at 10 (clears at 8): Checkmk's cups_queues", "Jobs pile up when a printer is slow, stopped or unreachable.").warn(5.0, 4.0).crit(10.0, 8.0));
    x.checks.push(Check::new("oldest", oldest, format!("the oldest job has waited {}", super::age(oldest)), "warn at 6 minutes, critical at 12: Checkmk's cups_queues defaults (360 s, 720 s)", "A job that waits this long is stuck: the printer is off, out of paper or unreachable (the printers list shows its message).").warn(360.0, 300.0).crit(720.0, 600.0));
    let jrows = jobs.iter().map(|j| row(j.id.clone(), vec![j.id.clone(), j.printer.clone(), j.user.clone(), j.size.clone(), if j.at > 0 { super::age((now - j.at).max(0) as f64) } else { "-".into() }])).collect();
    x.list("jobs", "Print jobs", &["JOB", "PRINTER", "USER", "SIZE", "WAITING"], jrows);
    let prows = printers
        .iter()
        .map(|p| {
            let mut r = row(p.name.clone(), vec![p.name.clone(), p.state.clone(), if p.accepting { "yes".into() } else { "no".into() }, jobs.iter().filter(|j| j.printer == p.name).count().to_string(), p.message.clone()]);
            r.level = if p.state == "disabled" || !p.accepting { Level::Warn } else { Level::Ok };
            r
        })
        .collect();
    x.list("printers", "Printers", &["PRINTER", "STATE", "ACCEPTING", "JOBS", "MESSAGE"], prows);
    x.sources.push("lpstat -o, -p, -a".into());
}

/// A printer name as CUPS allows them (no spaces, slashes or #) that can't be read as an option.
fn printer_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 127 && !n.starts_with('-') && n.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '/' | '#' | '\\' | '\'' | '"'))
}

pub fn cups_action(act: &str, key: &str) -> Result<Plan, String> {
    let job = || match key.rsplit_once('-') {
        Some((p, n)) if printer_name(p) && n.parse::<u64>().is_ok() => Ok(()),
        _ => Err(format!("{} isn't a print job id", crate::util::sanitize(key))),
    };
    let printer = || if printer_name(key) { Ok(()) } else { Err(format!("{} isn't a printer name", crate::util::sanitize(key))) };
    let (title, step, note) = match act {
        "cancel" => {
            job()?;
            (format!("Cancel print job {key}"), Step::run(&["cancel", key]), "one-way: the job is gone")
        }
        "hold" => {
            job()?;
            (format!("Hold print job {key}"), Step::run_undo(&["lp", "-i", key, "-H", "hold"], &["lp", "-i", key, "-H", "resume"]), "it stays queued and isn't printed until released; a rollback releases it")
        }
        "release" => {
            job()?;
            (format!("Release print job {key}"), Step::run_undo(&["lp", "-i", key, "-H", "resume"], &["lp", "-i", key, "-H", "hold"]), "printed in its turn")
        }
        "stop" => {
            printer()?;
            (format!("Stop printer {key}"), Step::run_undo(&["cupsdisable", key], &["cupsenable", key]), "it keeps taking jobs but prints none until started; a rollback starts it")
        }
        "start" => {
            printer()?;
            (format!("Start printer {key}"), Step::run_undo(&["cupsenable", key], &["cupsdisable", key]), "it prints what is queued for it; a rollback stops it again")
        }
        _ => return Err(format!("CUPS jobs can be cancelled, held or released, and printers stopped or started, not {}", crate::util::sanitize(act))),
    };
    let mut p = Plan::new(title, "app:cups").step(step);
    p.notes.push(note.into());
    Ok(p)
}

// ------------------------------------------------------------------------------- RabbitMQ

/// One queue.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Queue {
    pub vhost: String,
    pub name: String,
    pub messages: f64,
    pub ready: f64,
    pub unacked: f64,
    pub consumers: f64,
    pub memory: f64,
    pub state: String,
}

impl Queue {
    /// The row key and what `apps act rabbitmq purge` takes: the name in the default virtual
    /// host, VHOST/NAME in others.
    pub fn key(&self) -> String {
        if self.vhost == "/" { self.name.clone() } else { format!("{}/{}", self.vhost, self.name) }
    }
}

pub fn parse_queues(vhost: &str, t: &str) -> Vec<Queue> {
    let Ok(Value::Array(a)) = serde_json::from_str::<Value>(t) else { return Vec::new() };
    a.iter()
        .map(|q| {
            let n = |k: &str| q.get(k).and_then(Value::as_f64).unwrap_or(0.0);
            Queue { vhost: vhost.to_string(), name: q.get("name").and_then(Value::as_str).unwrap_or("").to_string(), messages: n("messages"), ready: n("messages_ready"), unacked: n("messages_unacknowledged"), consumers: n("consumers"), memory: n("memory"), state: q.get("state").and_then(Value::as_str).unwrap_or("").to_string() }
        })
        .collect()
}

/// The alarms in `rabbitmq-diagnostics -q alarms --formatter json`. Without any it says `"alarms": []`;
/// with some, that key isn't there, and they are under `local` (this node's) and `global` (the
/// cluster's), as lines (alarms_command.ex). None when it is neither: no answer is no all-clear.
pub fn parse_alarms(t: &str) -> Option<Vec<String>> {
    let v: Value = serde_json::from_str(t).ok()?;
    let lists: Vec<&Vec<Value>> = ["local", "global", "alarms"].iter().filter_map(|k| v.get(k)?.as_array()).collect();
    if lists.is_empty() {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    for a in lists.into_iter().flatten() {
        let a = a.as_str().or_else(|| a.get("resource")?.as_str()).map(str::to_string).unwrap_or_else(|| a.to_string());
        if !out.contains(&a) {
            out.push(a);
        }
    }
    Some(out)
}

/// rabbitmqctl's answer, kept for `ttl` seconds in the session.
fn ctl(s: &mut Session, now: f64, ttl: f64, argv: &[&str]) -> Result<String, String> {
    let key = format!("rmq:{}", argv.join(" "));
    let at: f64 = s.found.get(&format!("{key}@")).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    if now - at < ttl
        && let Some(v) = s.found.get(&key)
    {
        return Ok(v.clone());
    }
    let o = crate::util::run_timeout(argv, std::time::Duration::from_secs(20));
    if o.code != 0 {
        return Err(format!("{}: {}", argv[..2].join(" "), o.err.lines().chain(o.out.lines()).find(|l| !l.trim().is_empty()).unwrap_or("failed")));
    }
    s.found.insert(key.clone(), o.out.clone());
    s.found.insert(format!("{key}@"), now.to_string());
    Ok(o.out)
}

fn all_queues(s: &mut Session, now: f64) -> Result<Vec<Queue>, String> {
    let vh = ctl(s, now, 60.0, &["rabbitmqctl", "list_vhosts", "-q", "--formatter", "json", "name"])?;
    let vhosts: Vec<String> = serde_json::from_str::<Value>(&vh).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default().iter().filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_string)).collect();
    let mut qs = Vec::new();
    // each virtual host is a separate rabbitmqctl run: the first 8 only
    for v in vhosts.iter().take(8) {
        let o = ctl(s, now, 10.0, &["rabbitmqctl", "list_queues", "-q", "-p", v, "--formatter", "json", "name", "messages", "messages_ready", "messages_unacknowledged", "consumers", "memory", "state"])?;
        qs.extend(parse_queues(v, &o));
    }
    Ok(qs)
}

pub fn rabbitmq(s: &mut Session, x: &mut Sample) {
    let qs = match all_queues(s, x.at) {
        Ok(q) => q,
        Err(e) => return x.errors.push(e),
    };
    let total: f64 = qs.iter().map(|q| q.messages).sum();
    let ready: f64 = qs.iter().map(|q| q.ready).sum();
    let unacked: f64 = qs.iter().map(|q| q.unacked).sum();
    x.gauge("messages", total);
    x.signal("messages", "Messages", total, format!("{ready:.0} ready, {unacked:.0} being worked on, in {} queues", qs.len()));
    x.signal("consumers", "Consumers", qs.iter().map(|q| q.consumers).sum(), format!("{:.0} consumers", qs.iter().map(|q| q.consumers).sum::<f64>()));
    let orphan = qs.iter().filter(|q| q.ready > 0.0 && q.consumers == 0.0).count() as f64;
    x.checks.push(Check::new("no_consumer", orphan, format!("{orphan:.0} queues hold messages and have no consumer"), "any: Datadog's RabbitMQ monitor is critical for a queue with messages ready and no consumer", "Nothing is reading them, so they only grow: the worker that consumes them is down or pointed elsewhere.").warn(1.0, 1.0));
    let (deepest, dq) = qs.iter().map(|q| (q.ready, q.key())).fold((0.0, String::new()), |a, b| if b.0 > a.0 { b } else { a });
    x.checks.push(Check::new("backlog", deepest, format!("the longest queue{} holds {deepest:.0} ready messages", if dq.is_empty() { String::new() } else { format!(" ({dq})") }), "warn over 1000 ready messages in one queue (clears at 800): Zabbix's RabbitMQ template and awesome-prometheus-alerts", "Consumers aren't keeping up with publishers: add consumers or find what slows them. A backlog also costs memory, and can bring on the memory alarm.").warn(1000.0, 800.0));
    match ctl(s, x.at, 30.0, &["rabbitmq-diagnostics", "-q", "alarms", "--formatter", "json"]) {
        Ok(a) => match parse_alarms(&a) {
            None => x.errors.push("rabbitmq-diagnostics alarms: an answer that can't be read: whether an alarm is on isn't known".into()),
            Some(alarms) => x.checks.push(Check::new("alarms", alarms.len() as f64, if alarms.is_empty() { "no resource alarms".into() } else { format!("resource alarms: {}", alarms.join(", ")) }, "any, critical: awesome-prometheus-alerts (Netdata warns); RabbitMQ blocks every publishing connection while a memory or disk alarm is on (the RabbitMQ memory and disk alarm guides)", "Publishers are stopped until memory falls under vm_memory_high_watermark or free disk rises over disk_free_limit; consumers keep draining.").crit(1.0, 1.0)),
        },
        Err(e) => x.errors.push(e),
    }
    if let Ok(c) = ctl(s, x.at, 30.0, &["rabbitmqctl", "list_connections", "-q", "--formatter", "json", "user", "peer_host", "peer_port", "state", "channels"]) {
        let cs: Vec<Value> = serde_json::from_str::<Value>(&c).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
        let blocked = cs.iter().filter(|v| v.get("state").and_then(Value::as_str).is_some_and(|s| s.starts_with("block"))).count();
        x.signal("connections", "Connections", cs.len() as f64, format!("{} connections, {blocked} blocked", cs.len()));
        let g = |v: &Value, k: &str| v.get(k).map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).unwrap_or_default();
        x.list("connections", "Connections", &["USER", "FROM", "STATE", "CHANNELS"], cs.iter().map(|v| row(format!("{}:{}", g(v, "peer_host"), g(v, "peer_port")), vec![g(v, "user"), format!("{}:{}", g(v, "peer_host"), g(v, "peer_port")), g(v, "state"), g(v, "channels")])).collect());
    }
    let mut rows: Vec<super::Row> = qs
        .iter()
        .map(|q| {
            let mut r = row(q.key(), vec![q.vhost.clone(), q.name.clone(), format!("{:.0}", q.ready), format!("{:.0}", q.unacked), format!("{:.0}", q.consumers), crate::util::fmt_bytes(q.memory as u64), q.state.clone()]);
            r.level = if q.ready > 0.0 && q.consumers == 0.0 { Level::Note } else { Level::Ok };
            r
        })
        .collect();
    rows.sort_by(|a, b| b.cells[2].parse::<f64>().unwrap_or(0.0).total_cmp(&a.cells[2].parse::<f64>().unwrap_or(0.0)));
    x.list("queues", "Queues", &["VHOST", "QUEUE", "READY", "UNACKED", "CONSUMERS", "MEMORY", "STATE"], rows);
    x.sources.push("rabbitmqctl list_queues, list_connections; rabbitmq-diagnostics alarms (kept 10 to 30 s: each run starts an Erlang VM)".into());
}

pub fn rabbitmq_action(act: &str, key: &str) -> Result<Plan, String> {
    if act != "purge" {
        return Err(format!("RabbitMQ queues can be purged, not {}", crate::util::sanitize(act)));
    }
    // find the queue the key names, in every virtual host; a name that fits two is refused
    let mut s = Session::default();
    let qs = all_queues(&mut s, 0.0)?;
    let hits: Vec<&Queue> = qs.iter().filter(|q| q.key() == key).collect();
    let q = match hits.as_slice() {
        [q] => *q,
        [] => return Err(format!("RabbitMQ has no queue {}", crate::util::sanitize(key))),
        _ => return Err(format!("{} names more than one queue", crate::util::sanitize(key))),
    };
    let mut p = Plan::new(format!("Purge queue {} ({:.0} ready messages)", q.key(), q.ready), "app:rabbitmq").step(Step::run(&["rabbitmqctl", "purge_queue", "-p", &q.vhost, &q.name]));
    p.notes.push("one-way: every ready message in the queue is deleted; messages being worked on (unacknowledged) stay".into());
    Ok(p)
}

/// For tests: the queues' keys.
#[cfg(test)]
fn keys(q: &[Queue]) -> Vec<String> {
    q.iter().map(Queue::key).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx(n: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/appstats/{n}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn smbstatus_both_forms() {
        let (s, t, f) = parse_smbstatus_json(&fx("smbstatus.json")).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].user.as_str(), s[0].ip.as_str(), s[0].dialect.as_str(), s[0].encryption.as_str(), s[0].signing.as_str()), ("labuser", "127.0.0.1", "SMB3_11", "-", "partial (AES-128-GMAC)"));
        assert!(s[0].pid.parse::<u32>().is_ok() && s[0].pid == t[0].pid);
        assert_eq!((t.len(), t[0].share.as_str(), t[0].since.len(), f), (1, "lab", "2026-12-13 02:40:46".len(), 0));
        let (s2, t2) = parse_smbstatus_text(&fx("smbstatus-b.txt"), &fx("smbstatus-S.txt"));
        assert_eq!((s2[0].user.as_str(), s2[0].ip.as_str(), s2[0].dialect.as_str(), s2[0].signing.as_str()), ("labuser", "127.0.0.1", "SMB3_11", "partial(AES-128-GMAC)"));
        assert_eq!((t2[0].share.as_str(), t2[0].machine.as_str(), t2[0].pid.as_str()), ("lab", "127.0.0.1", s2[0].pid.as_str()));
        assert!(t2[0].since.starts_with("Sun Dec 13 ") && t2[0].since.ends_with(" 2026 UTC"));
        assert_eq!(ip_of("WS01", "ipv6:fe80::1:50032"), "fe80::1");
        assert!(samba_action("kick", "127.0.0.1;reboot").is_err() && samba_action("close-share", "*").is_err());
        assert!(samba_action("kick", "::1").is_ok() && samba_action("close-share", "lab").is_ok());
    }

    #[test]
    fn lpstat() {
        let j = parse_lpstat_o(&fx("lpstat-o.txt"));
        assert_eq!(j.len(), 3);
        assert_eq!((j[0].id.as_str(), j[0].printer.as_str(), j[0].user.as_str(), j[0].size.as_str()), ("lab-1", "lab", "root", "1024"));
        assert!(j[0].at > 1_700_000_000);
        let p = parse_lpstat_p("printer lab now printing lab-1.  enabled since Sun Dec 13 02:40:46 2026\n\tThe printer may not exist or is unavailable at this time.\nprinter off disabled since Sun Dec 13 02:40:46 2026 -\n\tPaused\n", "lab accepting requests since Sun Dec 13 2026\noff not accepting requests since Sun Dec 13 2026 -\n");
        assert_eq!((p[0].state.as_str(), p[0].accepting, p[0].message.as_str()), ("printing", true, "The printer may not exist or is unavailable at this time."));
        assert_eq!((p[1].state.as_str(), p[1].accepting, p[1].message.as_str()), ("disabled", false, "Paused"));
        assert!(cups_action("cancel", "lab-1").is_ok() && cups_action("cancel", "-x-1").is_err() && cups_action("cancel", "lab").is_err() && cups_action("stop", "lab/x").is_err());
    }

    #[test]
    fn queues() {
        let q = parse_queues("/", &fx("rabbitmq-queues.json"));
        assert_eq!((q[0].name.as_str(), q[0].consumers, q[0].state.as_str()), ("lab.jobs", 0.0, "running"));
        assert!(q[0].ready > 0.0 && q[0].ready == q[0].messages);
        let mut q2 = q.clone();
        q2[0].vhost = "shop".into();
        assert_eq!(keys(&[q[0].clone(), q2[0].clone()]), vec!["lab.jobs".to_string(), "shop/lab.jobs".to_string()]);
    }

    /// `alarms --formatter json` (alarms_command.ex, the same from 3.8 to 4.2): the key is `alarms` only
    /// when there are none; with one on they are under `local` and `global`, which read as none.
    #[test]
    fn alarms() {
        let on = r#"{"global":["Memory alarm on node rabbit@a","Free disk space alarm on node rabbit@b"],"local":["Memory alarm on node rabbit@a"],"message":"Node rabbit@a reported alarms","result":"ok"}"#;
        assert_eq!(parse_alarms(on), Some(vec!["Memory alarm on node rabbit@a".to_string(), "Free disk space alarm on node rabbit@b".to_string()]));
        assert_eq!(parse_alarms(r#"{"alarms":[],"node":"rabbit@a","result":"ok"}"#), Some(vec![]));
        assert_eq!(parse_alarms("Error: unable to perform an operation on node"), None, "not an answer: not an all-clear");
        assert_eq!(parse_alarms(r#"{"result":"error"}"#), None);
    }
}
